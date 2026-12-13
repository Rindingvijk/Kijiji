/// Interactive Profiles Settings Sheet (Personal Profile & Separate Shop Profile).
///
/// Unmistakable visual separation:
/// - `My Personal Profile`: Warm Paper / Deep Espresso identity card (`kind: 0`)
/// - `My Shop Profile`: Sun-Gold (`#F9C53D`) banner + `Verified Merchant · Owner Only`
///   + `72h Anti-Swap Guard` badge on Shop `lud16`.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `lib/core/security/`, or `rust_ffi_runtime_facade.dart`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';

Future<void> showProfilesSettingsSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required VoidCallback onStateChanged,
  bool initialShopTab = false,
}) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    backgroundColor: BitcoinBabiesTokens.surfaceCardWhite,
    shape: const RoundedRectangleBorder(
      borderRadius: BorderRadius.vertical(
        top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius),
      ),
    ),
    builder: (BuildContext sheetContext) {
      return ProfilesSettingsSheet(
        facade: facade,
        onStateChanged: onStateChanged,
        initialShopTab: initialShopTab,
      );
    },
  );
}

class ProfilesSettingsSheet extends StatefulWidget {
  const ProfilesSettingsSheet({
    super.key,
    required this.facade,
    required this.onStateChanged,
    this.initialShopTab = false,
  });

  final AppRuntimeFacade facade;
  final VoidCallback onStateChanged;
  final bool initialShopTab;

  @override
  State<ProfilesSettingsSheet> createState() => _ProfilesSettingsSheetState();
}

class _ProfilesSettingsSheetState extends State<ProfilesSettingsSheet> {
  static const List<({String label, String assetPath})> _curatedAvatars =
      <({String label, String assetPath})>[
    (label: 'Portrait', assetPath: 'assets/stickers/profile_setup.png'),
    (label: 'Market Stall', assetPath: 'assets/illustrations/market_stall.png'),
    (
      label: 'Savings Circle',
      assetPath: 'assets/illustrations/classroom_savings.jpg',
    ),
    (label: 'Village', assetPath: 'assets/stickers/welcome_village.png'),
  ];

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

  String? _selectedPictureAsset;
  String? _statusMessage;
  String? _statusTraceId;
  bool _statusIsError = false;

  @override
  void initState() {
    super.initState();
    _loadCurrentSlot();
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
    _byoLud16Controller.text =
        _activeProfile.lud16State == Lud16States.activeByoOverride
            ? (_activeProfile.lud16 ?? '')
            : '';
    _selectedPictureAsset = _activeProfile.pictureAssetPath;
  }

  void _switchSlot(bool isShop) {
    if (_isShop == isShop) return;
    _shopPinController.clear();
    setState(() {
      _isShop = isShop;
      _statusMessage = null;
      _statusTraceId = null;
      _statusIsError = false;
      _loadCurrentSlot();
    });
  }

  void _saveProfile() {
    final ProfileOperationResult res = widget.facade.updateOwnProfile(
      isShop: _isShop,
      displayName: _nameController.text,
      about: _aboutController.text,
      pictureAssetPath: _selectedPictureAsset,
      bannerAssetPath: _isShop ? 'assets/illustrations/market_stall.png' : null,
      website: _websiteController.text,
      neighborhoodLabel: _neighborhoodController.text,
    );
    setState(() {
      if (res.success) {
        _loadCurrentSlot();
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

  void _setCustomByo() {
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

  ({String label, Color bg, Color fg, IconData icon}) _lud16StatusMeta() {
    switch (_activeProfile.lud16State) {
      case Lud16States.activeSparkBound:
        return (
          label: 'Active · Spark Wallet Bound',
          bg: BitcoinBabiesTokens.statusPositiveTint,
          fg: BitcoinBabiesTokens.statusPositive,
          icon: Icons.bolt_outlined,
        );
      case Lud16States.activeByoOverride:
        return (
          label: 'Active · Custom BYO Address',
          bg: BitcoinBabiesTokens.statusPositiveTint,
          fg: BitcoinBabiesTokens.statusPositive,
          icon: Icons.verified_outlined,
        );
      case Lud16States.reservedPendingBackup:
        return (
          label: 'Reserved until 3-Word Quiz',
          bg: BitcoinBabiesTokens.statusCautionTint,
          fg: BitcoinBabiesTokens.statusCaution,
          icon: Icons.lock_clock_outlined,
        );
      default:
        return (
          label: 'Not Claimed Yet',
          bg: BitcoinBabiesTokens.surfacePaper,
          fg: BitcoinBabiesTokens.inkSecondary,
          icon: Icons.alternate_email,
        );
    }
  }

  @override
  Widget build(BuildContext context) {
    final double maxH = MediaQuery.of(context).size.height * 0.88;
    final ({String label, Color bg, Color fg, IconData icon}) lud16Meta =
        _lud16StatusMeta();

    return ConstrainedBox(
      key: const Key('profiles_settings_sheet'),
      constraints: BoxConstraints(maxHeight: maxH),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 14, 16, 0),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                Center(
                  child: Container(
                    width: 40,
                    height: 4,
                    margin: const EdgeInsets.only(bottom: 12),
                    decoration: BoxDecoration(
                      color: BitcoinBabiesTokens.surfaceCappuccino,
                      borderRadius: BorderRadius.circular(999),
                    ),
                  ),
                ),
                Row(
                  children: <Widget>[
                    Container(
                      width: 36,
                      height: 36,
                      decoration: BoxDecoration(
                        color: _isShop
                            ? BitcoinBabiesTokens.surfaceSunGold
                            : BitcoinBabiesTokens.surfaceEspresso,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Icon(
                        _isShop
                            ? Icons.storefront_outlined
                            : Icons.person_outline,
                        size: 19,
                        color: _isShop
                            ? BitcoinBabiesTokens.surfaceEspresso
                            : BitcoinBabiesTokens.accentBitcoin,
                      ),
                    ),
                    const SizedBox(width: 10),
                    const Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            'Profiles (Personal & Shop)',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 16,
                              fontWeight: FontWeight.w800,
                              color: BitcoinBabiesTokens.inkPrimary,
                            ),
                          ),
                          Text(
                            'Two separate sovereign Nostr identities',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 11.5,
                              color: BitcoinBabiesTokens.inkSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                    IconButton(
                      key: const Key('profiles_sheet_close_btn'),
                      tooltip: 'Close',
                      icon: const Icon(Icons.close, size: 20),
                      onPressed: () => Navigator.of(context).pop(),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
              ],
            ),
          ),
          Flexible(
            child: SingleChildScrollView(
              padding: EdgeInsets.fromLTRB(
                16,
                0,
                16,
                MediaQuery.of(context).viewInsets.bottom + 24,
              ),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[

            // Segmented Toggle: My Personal Profile vs My Shop Profile
            Container(
              padding: const EdgeInsets.all(3),
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.surfacePaper,
                borderRadius: BorderRadius.circular(999),
              ),
              child: Row(
                children: <Widget>[
                  _buildSlotSegment(
                    key: const Key('profile_tab_personal'),
                    label: 'My Personal Profile',
                    selected: !_isShop,
                    activeBg: BitcoinBabiesTokens.surfaceEspresso,
                    activeFg: const Color(0xFFFFFFFF),
                    onTap: () => _switchSlot(false),
                  ),
                  _buildSlotSegment(
                    key: const Key('profile_tab_shop'),
                    label: 'My Shop Profile',
                    selected: _isShop,
                    activeBg: BitcoinBabiesTokens.surfaceSunGold,
                    activeFg: BitcoinBabiesTokens.surfaceEspresso,
                    onTap: () => _switchSlot(true),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 12),

            // Unmistakable Visual Header Card (Espresso/Paper for Personal vs Sun-Gold for Shop)
            Container(
              key: _isShop
                  ? const Key('profile_header_shop')
                  : const Key('profile_header_personal'),
              width: double.infinity,
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: _isShop
                    ? BitcoinBabiesTokens.surfaceSunGold
                    : BitcoinBabiesTokens.surfacePaper,
                borderRadius: BorderRadius.circular(
                  BitcoinBabiesTokens.cardRadius,
                ),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Row(
                    children: <Widget>[
                      ClipRRect(
                        borderRadius: BorderRadius.circular(999),
                        child: Container(
                          width: 52,
                          height: 52,
                          color: BitcoinBabiesTokens.surfaceCardWhite,
                          child: _selectedPictureAsset != null &&
                                  _selectedPictureAsset!.startsWith('assets/')
                              ? Image.asset(
                                  _selectedPictureAsset!,
                                  fit: BoxFit.cover,
                                )
                              : Center(
                                  child: Text(
                                    _activeProfile.initials,
                                    style: const TextStyle(
                                      fontSize: 16,
                                      fontWeight: FontWeight.w800,
                                      color: BitcoinBabiesTokens.inkPrimary,
                                    ),
                                  ),
                                ),
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              _activeProfile.displayName,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 15,
                                fontWeight: FontWeight.w800,
                                color: BitcoinBabiesTokens.inkPrimary,
                              ),
                            ),
                            const SizedBox(height: 3),
                            Directionality(
                              textDirection: TextDirection.ltr,
                              child: Text(
                                _activeProfile.shortNpub,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 11.5,
                                  fontFamily: 'monospace',
                                  color: BitcoinBabiesTokens.inkSecondary,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: <Widget>[
                      if (_isShop)
                        Container(
                          key: const Key('shop_owner_only_badge'),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 9,
                            vertical: 4,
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
                                size: 13,
                                color: BitcoinBabiesTokens.accentBitcoin,
                              ),
                              SizedBox(width: 4),
                              Flexible(
                                child: Text(
                                  'Verified Merchant · Owner Only',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w800,
                                    color: Color(0xFFFFFFFF),
                                  ),
                                ),
                              ),
                            ],
                          ),
                        )
                      else
                        Container(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 9,
                            vertical: 4,
                          ),
                          decoration: BoxDecoration(
                            color: BitcoinBabiesTokens.surfaceCardWhite,
                            borderRadius: BorderRadius.circular(999),
                          ),
                          child: const Text(
                            'Personal Identity · kind: 0',
                            style: TextStyle(
                              fontSize: 11,
                              fontWeight: FontWeight.w800,
                              color: BitcoinBabiesTokens.inkPrimary,
                            ),
                          ),
                        ),
                      Container(
                        key: const Key('profile_exif_badge'),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 9,
                          vertical: 4,
                        ),
                        decoration: BoxDecoration(
                          color: BitcoinBabiesTokens.statusPositiveTint,
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: const Row(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            Icon(
                              Icons.shield_outlined,
                              size: 13,
                              color: BitcoinBabiesTokens.statusPositive,
                            ),
                            SizedBox(width: 4),
                            Flexible(
                              child: Text(
                                'EXIF-Stripped Media',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  fontSize: 11,
                                  fontWeight: FontWeight.w800,
                                  color: BitcoinBabiesTokens.statusPositive,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
            const SizedBox(height: 10),

            // Curated EXIF-Stripped Local Avatar Picker
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: _curatedAvatars.map((avatar) {
                final bool selected =
                    _selectedPictureAsset == avatar.assetPath;
                return ChoiceChip(
                  key: Key('profile_avatar_${avatar.label}'),
                  label: Text(
                    avatar.label,
                    style: const TextStyle(fontSize: 11.5),
                  ),
                  selected: selected,
                  selectedColor: BitcoinBabiesTokens.surfaceSunGold,
                  backgroundColor: BitcoinBabiesTokens.surfacePaper,
                  side: BorderSide.none,
                  onSelected: (_) => setState(
                    () => _selectedPictureAsset = avatar.assetPath,
                  ),
                );
              }).toList(),
            ),
            const SizedBox(height: 12),

            // Status / Error Banner with LTR Monospace trace_id
            if (_statusMessage != null) ...<Widget>[
              Container(
                key: _statusIsError
                    ? const Key('profile_error_banner')
                    : const Key('profile_success_banner'),
                width: double.infinity,
                padding: const EdgeInsets.all(11),
                decoration: BoxDecoration(
                  color: _statusIsError
                      ? BitcoinBabiesTokens.statusDangerTint
                      : BitcoinBabiesTokens.statusPositiveTint,
                  borderRadius: BorderRadius.circular(14),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      _statusMessage!,
                      style: TextStyle(
                        fontSize: 12,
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

            // Wallet-Linked Lightning Address (lud16) Card
            Container(
              key: const Key('profile_lud16_section'),
              width: double.infinity,
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.surfaceEditorialTint,
                borderRadius: BorderRadius.circular(
                  BitcoinBabiesTokens.cardRadius,
                ),
              ),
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
                          'Wallet-Linked Lightning Address (lud16)',
                          style: TextStyle(
                            fontSize: 13.5,
                            fontWeight: FontWeight.w800,
                            color: BitcoinBabiesTokens.inkPrimary,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 6),
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      _activeProfile.lud16 ?? 'No handle reserved yet',
                      key: const Key('profile_current_lud16'),
                      style: const TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w800,
                        fontFamily: 'monospace',
                        color: BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),
                  ),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: <Widget>[
                      Container(
                        key: const Key('profile_lud16_status_badge'),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 9,
                          vertical: 4,
                        ),
                        decoration: BoxDecoration(
                          color: lud16Meta.bg,
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            Icon(lud16Meta.icon, size: 13, color: lud16Meta.fg),
                            const SizedBox(width: 4),
                            Flexible(
                              child: Text(
                                lud16Meta.label,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  fontSize: 11,
                                  fontWeight: FontWeight.w800,
                                  color: lud16Meta.fg,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                      Container(
                        key: const Key('profile_domain_label'),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 9,
                          vertical: 4,
                        ),
                        decoration: BoxDecoration(
                          color: BitcoinBabiesTokens.surfacePaper,
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: Text(
                          _activeCommunity.displayDomainLabel,
                          style: const TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w700,
                            color: BitcoinBabiesTokens.inkSecondary,
                          ),
                        ),
                      ),
                      if (_isShop)
                        Container(
                          key: const Key('shop_72h_antiswap_badge'),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 9,
                            vertical: 4,
                          ),
                          decoration: BoxDecoration(
                            color: BitcoinBabiesTokens.statusCautionTint,
                            borderRadius: BorderRadius.circular(999),
                          ),
                          child: const Row(
                            mainAxisSize: MainAxisSize.min,
                            children: <Widget>[
                              Icon(
                                Icons.gpp_maybe_outlined,
                                size: 13,
                                color: BitcoinBabiesTokens.statusCaution,
                              ),
                              SizedBox(width: 4),
                              Flexible(
                                child: Text(
                                  '72h Anti-Swap Guard',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w800,
                                    color: BitcoinBabiesTokens.statusCaution,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        ),
                    ],
                  ),
                  if (_isShop &&
                      _activeProfile.payoutTargetChangedRecently) ...<Widget>[
                    const SizedBox(height: 8),
                    Container(
                      key: const Key('shop_payout_changed_warning'),
                      width: double.infinity,
                      padding: const EdgeInsets.all(9),
                      decoration: BoxDecoration(
                        color: BitcoinBabiesTokens.statusCautionTint,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: const Text(
                        '72h Anti-Swap Guard active: Shop payout address changed recently. Customers see a safety notice while verifying.',
                        style: TextStyle(
                          fontSize: 11.5,
                          fontWeight: FontWeight.w700,
                          color: BitcoinBabiesTokens.statusCaution,
                        ),
                      ),
                    ),
                  ],
                  const SizedBox(height: 10),
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: TextField(
                          key: const Key('profile_handle_input'),
                          controller: _handleController,
                          autocorrect: false,
                          enableSuggestions: false,
                          decoration: InputDecoration(
                            labelText: 'Community Handle',
                            suffixText: '@${_activeCommunity.lnurlDomain}',
                            isDense: true,
                            filled: true,
                            fillColor: BitcoinBabiesTokens.surfaceCardWhite,
                            border: OutlineInputBorder(
                              borderRadius: BorderRadius.circular(12),
                              borderSide: BorderSide.none,
                            ),
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      FilledButton(
                        key: const Key('profile_reserve_handle_btn'),
                        onPressed: _reserveHandle,
                        style: FilledButton.styleFrom(
                          minimumSize: const Size(44, 42),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 8,
                          ),
                        ),
                        child: const Text('Claim'),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                  if (_isShop &&
                      !widget.facade.supportsDemoBackupUnlock) ...<Widget>[
                    TextField(
                      key: const Key('profile_shop_pin_input'),
                      controller: _shopPinController,
                      obscureText: true,
                      keyboardType: TextInputType.number,
                      decoration: InputDecoration(
                        labelText:
                            'Shop Spend PIN (required for active Shop address change)',
                        isDense: true,
                        filled: true,
                        fillColor: BitcoinBabiesTokens.surfaceCardWhite,
                        border: OutlineInputBorder(
                          borderRadius: BorderRadius.circular(12),
                          borderSide: BorderSide.none,
                        ),
                      ),
                    ),
                    const SizedBox(height: 8),
                  ],
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: TextField(
                          key: const Key('profile_byo_lud16_input'),
                          controller: _byoLud16Controller,
                          autocorrect: false,
                          enableSuggestions: false,
                          decoration: InputDecoration(
                            labelText: 'Optional Custom BYO lud16',
                            hintText: 'you@yourdomain.com',
                            isDense: true,
                            filled: true,
                            fillColor: BitcoinBabiesTokens.surfaceCardWhite,
                            border: OutlineInputBorder(
                              borderRadius: BorderRadius.circular(12),
                              borderSide: BorderSide.none,
                            ),
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      OutlinedButton(
                        key: const Key('profile_set_byo_btn'),
                        onPressed: _setCustomByo,
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(44, 42),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 8,
                          ),
                        ),
                        child: const Text('Set BYO'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
            const SizedBox(height: 12),

            // Profile Metadata Fields
            TextField(
              key: const Key('profile_display_name_input'),
              controller: _nameController,
              decoration: _inputDec(
                _isShop ? 'Shop Display Name' : 'Personal Display Name',
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              key: const Key('profile_about_input'),
              controller: _aboutController,
              maxLines: 3,
              minLines: 2,
              decoration: _inputDec('Bio / About (Zero-GPS, plain text)'),
            ),
            const SizedBox(height: 10),
            TextField(
              key: const Key('profile_neighborhood_input'),
              controller: _neighborhoodController,
              decoration: _inputDec('Neighborhood Label (Zero-GPS)'),
            ),
            const SizedBox(height: 10),
            TextField(
              key: const Key('profile_website_input'),
              controller: _websiteController,
              autocorrect: false,
              enableSuggestions: false,
              decoration: _inputDec('Website (optional https://)'),
            ),
            const SizedBox(height: 14),
            SizedBox(
              width: double.infinity,
              child: FilledButton(
                key: const Key('profile_save_btn'),
                onPressed: _saveProfile,
                child: Text(
                  _isShop ? 'Save Shop Profile' : 'Save Personal Profile',
                ),
              ),
            ),
          ],
        ),
      ),
    ),
        ],
      ),
    );
  }

  InputDecoration _inputDec(String label) {
    return InputDecoration(
      labelText: label,
      filled: true,
      fillColor: BitcoinBabiesTokens.surfaceEditorialTint,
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
            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 8),
            child: Text(
              label,
              textAlign: TextAlign.center,
              maxLines: 1,
              softWrap: false,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 12,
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
