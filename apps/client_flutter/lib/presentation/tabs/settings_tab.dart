/// Settings Tab Body (`FINETUNE_ROUND_1_UX_SPEC.md` §1, §7 & §8).
///
/// Keeps Backup card lean so `Key('toggle_dock_labels')` stays visible above the fold
/// without scrolling even at `320×640`!
/// Hosts the relocated `Key('language_switcher')` chips AND the `isWebSurface`
/// Browser Session Security card (`Key('lock_and_wipe_web_session')`).
///
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/stift_icon.dart';

class SettingsTabBody extends StatelessWidget {
  const SettingsTabBody({
    super.key,
    required this.snapshot,
    required this.showDockLabels,
    required this.language,
    required this.onToggleDockLabels,
    required this.onCompleteBackupUnlock,
    required this.onOpenBackupQuiz,
    required this.onOpenMerchantPos,
    required this.onSelectLanguage,
    this.facade,
    this.onStateChanged,
    this.onOpenProfiles,
    this.onOpenCommunitiesRelays,
    this.activeCommunity,
    this.isWebSurface = false,
    this.onLockAndWipeWebSession,
    this.onLockAppRequested,
  });

  final HomeSnapshot snapshot;
  final bool showDockLabels;
  final AppLanguage language;
  final ValueChanged<bool> onToggleDockLabels;
  final VoidCallback onCompleteBackupUnlock;
  final VoidCallback onOpenBackupQuiz;
  final VoidCallback onOpenMerchantPos;
  final ValueChanged<AppLanguage> onSelectLanguage;
  final AppRuntimeFacade? facade;
  final VoidCallback? onStateChanged;
  final VoidCallback? onOpenProfiles;
  final VoidCallback? onOpenCommunitiesRelays;
  final CommunitySummaryModel? activeCommunity;
  final bool isWebSurface;
  final VoidCallback? onLockAndWipeWebSession;
  final VoidCallback? onLockAppRequested;

  @override
  Widget build(BuildContext context) {
    final bool unlocked = snapshot.isWalletUnlocked;

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 116),
      children: <Widget>[
        // Compact Sovereign Backup Kit Card (kept lean so toggle_dock_labels stays visible at 320x640!)
        BorderlessCard(
          key: const Key('settings_sovereign_backup_card'),
          color: unlocked
              ? KijijiTokens.statusPositiveTint
              : KijijiTokens.surfaceSunGold,
          padding: const EdgeInsets.all(12),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                children: <Widget>[
                  Image.asset(
                    'assets/stickers/sovereign_key_door.png',
                    width: 42,
                    height: 42,
                    fit: BoxFit.contain,
                    semanticLabel: 'Wallet Backup Kit',
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          unlocked
                              ? 'Sovereign Backup Verified'
                              : 'Sovereign Backup Kit',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 14,
                            fontWeight: FontWeight.w800,
                            color: unlocked
                                ? KijijiTokens.statusPositive
                                : KijijiTokens.inkPrimary,
                          ),
                        ),
                        const SizedBox(height: 2),
                        Text(
                          unlocked
                              ? 'Self-custody active · Recovery card ready.'
                              : 'Verify your 12 recovery words to unlock your Bitcoin wallet.',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 11.5,
                            color: KijijiTokens.inkSecondary,
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Row(
                children: <Widget>[
                  Expanded(
                    child: FilledButton(
                      key: const Key('open_backup_quiz_btn'),
                      onPressed: onOpenBackupQuiz,
                      style: FilledButton.styleFrom(
                        minimumSize: const Size(44, 36),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 10,
                          vertical: 6,
                        ),
                      ),
                      child: Text(
                        unlocked ? 'Backup & Recovery Card' : '3-Word Quiz',
                        maxLines: 1,
                        softWrap: false,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w800,
                        ),
                      ),
                    ),
                  ),
                  if (!unlocked) ...<Widget>[
                    const SizedBox(width: 8),
                    OutlinedButton(
                      key: const Key('settings_complete_backup_btn'),
                      onPressed: onCompleteBackupUnlock,
                      style: OutlinedButton.styleFrom(
                        minimumSize: const Size(44, 36),
                        backgroundColor: KijijiTokens.surfaceCardWhite,
                        side: BorderSide.none,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 6,
                        ),
                      ),
                      child: const Text(
                        'Unlock',
                        maxLines: 1,
                        softWrap: false,
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w800,
                        ),
                      ),
                    ),
                  ],
                ],
              ),
            ],
          ),
        ),
        const SizedBox(height: 10),

        // Preferences Group Card (contains exact Key('toggle_dock_labels') visible at 320x640!)
        BorderlessCard(
          padding: const EdgeInsets.symmetric(vertical: 2),
          child: Column(
            children: <Widget>[
              SwitchListTile(
                key: const Key('toggle_dock_labels'),
                title: const Text(
                  'Show Dock Labels',
                  style: TextStyle(
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                subtitle: const Text(
                  'Display tab titles beneath the 7 dock icons',
                  style: TextStyle(
                    fontSize: 12,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                activeThumbColor: KijijiTokens.accentBitcoin,
                value: showDockLabels,
                onChanged: onToggleDockLabels,
              ),
              const Divider(height: 1, indent: 16, endIndent: 16),
              if (onOpenProfiles != null) ...<Widget>[
                ListTile(
                  key: const Key('settings_profiles_tile'),
                  leading: const CircleAvatar(
                    radius: 18,
                    backgroundColor: KijijiTokens.surfacePaper,
                    child: KijijiStiftIcon(
                      StiftIconId.idCard,
                      size: 18,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                  ),
                  title: const Text(
                    'Profiles (Personal & Shop)',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 13.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                  subtitle: const Text(
                    'Edit photo, bio & Lightning Address',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                  trailing: const KijijiStiftIcon(
                    StiftIconId.chevronRight,
                    color: KijijiTokens.inkMuted,
                  ),
                  onTap: onOpenProfiles,
                ),
                const Divider(height: 1, indent: 16, endIndent: 16),
              ],
              if (onOpenCommunitiesRelays != null) ...<Widget>[
                ListTile(
                  key: const Key('settings_communities_relays_tile'),
                  leading: const CircleAvatar(
                    radius: 18,
                    backgroundColor: KijijiTokens.surfacePaper,
                    child: KijijiStiftIcon(
                      StiftIconId.relay,
                      size: 18,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                  ),
                  title: const Text(
                    'Community & Relays',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 13.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                  subtitle: Text(
                    activeCommunity != null
                        ? '${activeCommunity!.shortName} · ${activeCommunity!.isMockupFallbackDomain ? 'Demo domain' : activeCommunity!.lnurlDomain}'
                        : 'Switch community & manage relays',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 12,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                  trailing: const KijijiStiftIcon(
                    StiftIconId.chevronRight,
                    color: KijijiTokens.inkMuted,
                  ),
                  onTap: onOpenCommunitiesRelays,
                ),
                const Divider(height: 1, indent: 16, endIndent: 16),
              ],
              if (snapshot.isMerchantOrStaff) ...<Widget>[
                ListTile(
                  key: const Key('settings_my_shop_tile'),
                  leading: const CircleAvatar(
                    radius: 18,
                    backgroundColor: KijijiTokens.surfaceSunGold,
                    child: KijijiStiftIcon(
                      StiftIconId.marketStall,
                      size: 18,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                  ),
                  title: Text(
                    'My Shop · ${snapshot.shopName}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 13.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                  subtitle: const Text(
                    'Shop Profile, Cashiers & Customer Display',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                  trailing: const KijijiStiftIcon(
                    StiftIconId.chevronRight,
                    color: KijijiTokens.inkMuted,
                  ),
                  onTap: onOpenMerchantPos,
                ),
                const Divider(height: 1, indent: 16, endIndent: 16),
              ],
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 12, 16, 12),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    const Text(
                      'Language',
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    const SizedBox(height: 8),
                    Wrap(
                      key: const Key('language_switcher'),
                      spacing: 8,
                      runSpacing: 6,
                      children: AppLanguage.values.map((AppLanguage lang) {
                        final bool selected = lang == language;
                        return ChoiceChip(
                          key: Key('lang_chip_${lang.code}'),
                          label: Text(lang.code.toUpperCase()),
                          selected: selected,
                          selectedColor: KijijiTokens.surfaceSunGold,
                          backgroundColor: KijijiTokens.surfacePaper,
                          side: BorderSide.none,
                          onSelected: (_) => onSelectLanguage(lang),
                        );
                      }).toList(),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),

        // Relocated Advanced Wallet Settings (collapsed below Preferences so toggle_dock_labels stays above fold at 320x640!)
        if (facade != null) ...<Widget>[
          const SizedBox(height: 12),
          _AdvancedWalletSettingsCard(
            facade: facade!,
            snapshot: snapshot,
            isWebSurface: isWebSurface,
            onStateChanged: onStateChanged,
          ),
          const SizedBox(height: 12),
          _WalletPreferencesCard(
            facade: facade!,
            snapshot: snapshot,
            activeCommunityCurrency: activeCommunity?.localCurrency ?? 'KES',
            onStateChanged: onStateChanged,
          ),
          const SizedBox(height: 12),
          _InternationalMediaSettingsCard(
            facade: facade!,
            onStateChanged: onStateChanged,
          ),
        ],

        // Native In-App Lock & Session Wipe Card (`ARCH-M2S2-001` §3, `CR-M21-N4(b)`)
        if (!isWebSurface && onLockAppRequested != null) ...<Widget>[
          const SizedBox(height: 12),
          BorderlessCard(
            key: const Key('settings_native_lock_card'),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Container(
                      width: 38,
                      height: 38,
                      decoration: BoxDecoration(
                        color: KijijiTokens.statusDangerTint,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: const KijijiStiftIcon(
                        StiftIconId.padlock,
                        size: 20,
                        color: KijijiTokens.statusDanger,
                      ),
                    ),
                    const SizedBox(width: 12),
                    const Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            'Lock App',
                            style: TextStyle(
                              fontSize: 14,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                          SizedBox(height: 3),
                          Text(
                            'Clear active keys from memory now. Reopen anytime with your Spend PIN.',
                            style: TextStyle(
                              fontSize: 12,
                              height: 1.35,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.tonalIcon(
                    key: const Key('settings_lock_app_btn'),
                    onPressed: onLockAppRequested,
                    style: FilledButton.styleFrom(
                      backgroundColor: KijijiTokens.statusDangerTint,
                      foregroundColor: KijijiTokens.statusDanger,
                      minimumSize: const Size(double.infinity, 48),
                    ),
                    icon: const KijijiStiftIcon(StiftIconId.padlock, size: 18),
                    label: const Text(
                      'Lock App',
                      style: TextStyle(fontWeight: FontWeight.w800),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],

        // Browser Session Security Card (OQ-EXP-04 relocated cleanly out of header!)
        if (isWebSurface && onLockAndWipeWebSession != null) ...<Widget>[
          const SizedBox(height: 12),
          BorderlessCard(
            key: const Key('settings_web_security_card'),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Container(
                      width: 38,
                      height: 38,
                      decoration: BoxDecoration(
                        color: KijijiTokens.statusDangerTint,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: const KijijiStiftIcon(
                        StiftIconId.padlock,
                        size: 20,
                        color: KijijiTokens.statusDanger,
                      ),
                    ),
                    const SizedBox(width: 12),
                    const Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            'Lock & Wipe Browser Session',
                            style: TextStyle(
                              fontSize: 14,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                          SizedBox(height: 3),
                          Text(
                            'Clear your temporary web session from this browser. Your phone keys and wallet are untouched.',
                            style: TextStyle(
                              fontSize: 12,
                              height: 1.35,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                SizedBox(
                  width: double.infinity,
                  child: OutlinedButton.icon(
                    key: const Key('lock_and_wipe_web_session'),
                    onPressed: onLockAndWipeWebSession,
                    style: OutlinedButton.styleFrom(
                      foregroundColor: KijijiTokens.statusDanger,
                      side: const BorderSide(
                        color: KijijiTokens.statusDanger,
                      ),
                      minimumSize: const Size(double.infinity, 44),
                    ),
                    icon: const KijijiStiftIcon(StiftIconId.padlock, size: 17),
                    label: const Text('Lock & Wipe Session'),
                  ),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 12),

        // Community Privacy Card (Plain Language!)
        BorderlessCard(
          child: Row(
            children: <Widget>[
              const KijijiStiftIcon(
                StiftIconId.locationOff,
                color: KijijiTokens.accentBitcoin,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Text(
                  '${snapshot.communityShortName} · City-level weather & Community Privacy Protection active',
                  style: const TextStyle(
                    fontSize: 12.5,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

/// Collapsible `Advanced Wallet Settings` card hosting External Lightning Address controls
/// (`FINETUNE_ROUND_2_UX_SPEC.md` §5.C, `SEC-FT2-03`, `LOW-FT2-02`).
///
/// Placed strictly BELOW Preferences and collapsed by default so `Key('toggle_dock_labels')`
/// remains visible above the fold at `320×640`.
class _AdvancedWalletSettingsCard extends StatefulWidget {
  const _AdvancedWalletSettingsCard({
    required this.facade,
    required this.snapshot,
    required this.isWebSurface,
    this.onStateChanged,
  });

  final AppRuntimeFacade facade;
  final HomeSnapshot snapshot;
  final bool isWebSurface;
  final VoidCallback? onStateChanged;

  @override
  State<_AdvancedWalletSettingsCard> createState() =>
      _AdvancedWalletSettingsCardState();
}

class _AdvancedWalletSettingsCardState
    extends State<_AdvancedWalletSettingsCard> {
  final TextEditingController _externalAddressController =
      TextEditingController();
  final TextEditingController _shopPinController = TextEditingController();

  bool _expanded = false;
  bool _isShopSlot = false;
  bool _externalSwitchOn = false;
  bool _shopPinSecurityLockHeld = false;
  ScreenSecurityController? _pinSecurityController;
  String? _statusMessage;
  String? _statusTraceId;
  bool _statusIsError = false;

  @override
  void initState() {
    super.initState();
    _syncSlotState();
  }

  @override
  void didUpdateWidget(covariant _AdvancedWalletSettingsCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.facade != widget.facade) {
      _shopPinController.clear();
      _syncSlotState();
      _syncShopPinSecurityLock();
    }
  }

  void _syncShopPinSecurityLock() {
    final bool shouldHold = _expanded && _isShopSlot;
    if (shouldHold && !_shopPinSecurityLockHeld) {
      _pinSecurityController =
          ScreenSecurityScope.readOf(context) ?? ScreenSecurityController.shared;
      _shopPinSecurityLockHeld = true;
      _pinSecurityController!.acquireSensitiveLock().ignore();
    } else if (!shouldHold && _shopPinSecurityLockHeld) {
      _releaseShopPinSecurityLock();
    }
  }

  void _releaseShopPinSecurityLock() {
    if (!_shopPinSecurityLockHeld) return;
    _shopPinSecurityLockHeld = false;
    final ScreenSecurityController? controller = _pinSecurityController;
    _pinSecurityController = null;
    controller?.releaseSensitiveLock().ignore();
  }

  @override
  void dispose() {
    _releaseShopPinSecurityLock();
    _shopPinController.clear();
    _shopPinController.dispose();
    _externalAddressController.dispose();
    super.dispose();
  }

  UserProfileModel? _safeLoadSlotProfile(bool isShop) {
    try {
      return widget.facade.loadOwnProfile(isShop: isShop);
    } on StateError {
      return null;
    }
  }

  void _syncSlotState() {
    final UserProfileModel? profile = _safeLoadSlotProfile(_isShopSlot);
    final bool isExternal =
        profile?.lud16State == Lud16States.activeByoOverride;
    _externalSwitchOn = isExternal;
    _externalAddressController.text = isExternal ? (profile?.lud16 ?? '') : '';
  }

  void _selectSlot(bool isShop) {
    if (_isShopSlot == isShop) return;
    _shopPinController.clear();
    setState(() {
      _isShopSlot = isShop;
      _statusMessage = null;
      _statusTraceId = null;
      _statusIsError = false;
      _syncSlotState();
    });
    _syncShopPinSecurityLock();
  }

  bool _verifyAndUnlockShopPinIfNeeded() {
    if (!_isShopSlot) {
      return true;
    }
    final String enteredPin = _shopPinController.text.trim();
    if (enteredPin.isEmpty) {
      setState(() {
        _statusMessage =
            'Enter your Shop Spend PIN to update your shop\'s Lightning Address. (PIN_LOCKED_COOLDOWN)';
        _statusTraceId = 'settings-shop-pin-required';
        _statusIsError = true;
      });
      return false;
    }
    final WalletOperationResult pinRes =
        widget.facade.unlockShopSpendPin(enteredPin);
    if (!pinRes.success) {
      setState(() {
        _statusMessage = pinRes.errorCode != null
            ? '${pinRes.message} (${pinRes.errorCode})'
            : pinRes.message;
        _statusTraceId = pinRes.traceId ?? 'settings-shop-pin-failed';
        _statusIsError = true;
      });
      return false;
    }
    return true;
  }

  void _saveExternalAddress() {
    try {
      if (widget.isWebSurface) {
        setState(() {
          _statusMessage =
              'Lightning Address changes require your phone app where your wallet keys are stored. (KEYSTORE_UNAVAILABLE)';
          _statusTraceId = 'web-external-ln-blocked';
          _statusIsError = true;
        });
        return;
      }
      if (!_verifyAndUnlockShopPinIfNeeded()) {
        return;
      }
      final ProfileOperationResult res =
          widget.facade.setCustomByoLightningAddress(
        isShop: _isShopSlot,
        lud16: _externalAddressController.text,
      );
      setState(() {
        if (res.success) {
          _syncSlotState();
          _statusMessage = res.message;
          _statusTraceId = null;
          _statusIsError = false;
        } else {
          _statusMessage = res.errorCode != null
              ? '${res.message} (${res.errorCode})'
              : res.message;
          _statusTraceId = res.traceId ?? 'external-ln-error';
          _statusIsError = true;
        }
      });
      if (res.success) {
        widget.onStateChanged?.call();
      }
    } finally {
      _shopPinController.clear();
    }
  }

  void _switchBackToAppWallet() {
    try {
      if (widget.isWebSurface) {
        setState(() {
          _statusMessage =
              'Lightning Address changes require your phone app where your wallet keys are stored. (KEYSTORE_UNAVAILABLE)';
          _statusTraceId = 'web-external-ln-blocked';
          _statusIsError = true;
        });
        return;
      }
      if (!_verifyAndUnlockShopPinIfNeeded()) {
        return;
      }
      final ProfileOperationResult res =
          widget.facade.resetToCommunityLightningAddress(
        isShop: _isShopSlot,
      );
      setState(() {
        if (res.success) {
          _syncSlotState();
          _statusMessage = res.message;
          _statusTraceId = null;
          _statusIsError = false;
        } else {
          _statusMessage = res.errorCode != null
              ? '${res.message} (${res.errorCode})'
              : res.message;
          _statusTraceId = res.traceId ?? 'external-ln-reset-error';
          _statusIsError = true;
        }
      });
      if (res.success) {
        widget.onStateChanged?.call();
      }
    } finally {
      _shopPinController.clear();
    }
  }

  void _onExternalSwitchChanged(bool nextValue) {
    if (widget.isWebSurface) {
      setState(() {
        _statusMessage =
            'Lightning Address changes require your phone app where your wallet keys are stored. (KEYSTORE_UNAVAILABLE)';
        _statusTraceId = 'web-external-ln-blocked';
        _statusIsError = true;
      });
      return;
    }
    final UserProfileModel? profile = _safeLoadSlotProfile(_isShopSlot);
    final bool isCurrentlyExternal =
        profile?.lud16State == Lud16States.activeByoOverride;
    if (!nextValue && isCurrentlyExternal) {
      _switchBackToAppWallet();
      return;
    }
    setState(() {
      _externalSwitchOn = nextValue;
      _statusMessage = null;
      _statusTraceId = null;
      _statusIsError = false;
    });
  }

  @override
  Widget build(BuildContext context) {
    final UserProfileModel? personalProfile = _safeLoadSlotProfile(false);
    final UserProfileModel? shopProfile = _safeLoadSlotProfile(true);
    final UserProfileModel? activeProfile =
        _isShopSlot ? shopProfile : personalProfile;
    final bool anyExternalActive =
        personalProfile?.lud16State == Lud16States.activeByoOverride ||
            (widget.snapshot.isMerchantOrStaff &&
                shopProfile?.lud16State == Lud16States.activeByoOverride);
    final bool isCurrentlyExternal =
        activeProfile?.lud16State == Lud16States.activeByoOverride;

    return BorderlessCard(
      key: const Key('settings_advanced_wallet_card'),
      padding: EdgeInsets.zero,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          InkWell(
            key: const Key('settings_advanced_wallet_toggle'),
            onTap: () {
              setState(() {
                _expanded = !_expanded;
                if (_expanded) {
                  _syncSlotState();
                } else {
                  _shopPinController.clear();
                }
              });
              _syncShopPinSecurityLock();
            },
            borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
            child: ConstrainedBox(
              constraints: const BoxConstraints(minHeight: 52),
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 12,
                ),
                child: Row(
                  children: <Widget>[
                    const CircleAvatar(
                      radius: 18,
                      backgroundColor: KijijiTokens.surfacePaper,
                      child: KijijiStiftIcon(
                        StiftIconId.filter,
                        size: 18,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          const Text(
                            'Advanced Wallet Settings',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 13.5,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            anyExternalActive
                                ? 'External address active'
                                : 'Use a Lightning Address from another wallet',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: anyExternalActive
                                  ? FontWeight.w700
                                  : FontWeight.w500,
                              color: anyExternalActive
                                  ? KijijiTokens.statusCaution
                                  : KijijiTokens.inkSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 6),
                    KijijiStiftIcon(
                      _expanded
                          ? StiftIconId.chevronUp
                          : StiftIconId.chevronDown,
                      color: KijijiTokens.inkMuted,
                    ),
                  ],
                ),
              ),
            ),
          ),
          if (_expanded) ...<Widget>[
            const Divider(height: 1, indent: 16, endIndent: 16),
            Padding(
              key: const Key('settings_advanced_wallet_body'),
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  // Mandatory non-dismissible plain warning (`SEC-FT2-03`)
                  Semantics(
                    header: true,
                    child: Container(
                      key: const Key('settings_external_ln_warning'),
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: KijijiTokens.statusCautionTint,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: const Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          KijijiStiftIcon(
                            StiftIconId.warning,
                            size: 18,
                            color: KijijiTokens.statusCaution,
                          ),
                          SizedBox(width: 8),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Text(
                                  'Payments will go to your other wallet',
                                  style: TextStyle(
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.statusCaution,
                                  ),
                                ),
                                SizedBox(height: 3),
                                Text(
                                  'Bitcoin payments and zaps sent to an external Lightning Address go directly to that other wallet — not to your wallet in this app.',
                                  style: TextStyle(
                                    fontSize: 12,
                                    height: 1.35,
                                    color: KijijiTokens.statusCaution,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 10),

                  if (widget.isWebSurface) ...<Widget>[
                    Container(
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: KijijiTokens.surfacePaper,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: const Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          KijijiStiftIcon(
                            StiftIconId.phone,
                            size: 16,
                            color: KijijiTokens.inkSecondary,
                          ),
                          SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              'Lightning Address changes require your phone app where your wallet keys are stored.',
                              style: TextStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w600,
                                color: KijijiTokens.inkSecondary,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 10),
                  ],

                  if (widget.snapshot.isMerchantOrStaff) ...<Widget>[
                    Container(
                      padding: const EdgeInsets.all(3),
                      decoration: BoxDecoration(
                        color: KijijiTokens.surfacePaper,
                        borderRadius: BorderRadius.circular(999),
                      ),
                      child: Row(
                        children: <Widget>[
                          _buildSlotPill(
                            key: const Key('settings_external_ln_slot_personal'),
                            label: 'Personal',
                            selected: !_isShopSlot,
                            onTap: () => _selectSlot(false),
                          ),
                          _buildSlotPill(
                            key: const Key('settings_external_ln_slot_shop'),
                            label: 'Shop',
                            selected: _isShopSlot,
                            onTap: () => _selectSlot(true),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 10),
                  ],

                  SwitchListTile(
                    key: const Key('settings_external_ln_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text(
                      'Use External Lightning Address',
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    subtitle: Text(
                      isCurrentlyExternal
                          ? 'Active: ${activeProfile?.lud16 ?? ''}'
                          : 'Off · Receiving directly into this app\'s wallet',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 11.5,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                    activeThumbColor: KijijiTokens.accentBitcoin,
                    value: _externalSwitchOn || isCurrentlyExternal,
                    onChanged:
                        widget.isWebSurface ? null : _onExternalSwitchChanged,
                  ),

                  if (_isShopSlot) ...<Widget>[
                    const SizedBox(height: 6),
                    Container(
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: KijijiTokens.statusCautionTint,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Text(
                        activeProfile?.payoutTargetChangedRecently == true
                            ? '72-Hour Safety Notice active: Customers see a verification notice for 72 hours after any shop payment address change or revert.'
                            : 'Shop owner check: Saving or switching back your shop\'s payment address requires your Shop PIN and triggers a 72-hour customer safety notice.',
                        style: const TextStyle(
                          fontSize: 11.5,
                          fontWeight: FontWeight.w600,
                          color: KijijiTokens.statusCaution,
                        ),
                      ),
                    ),
                    const SizedBox(height: 10),
                    TextField(
                      key: const Key('settings_external_ln_shop_pin_input'),
                      controller: _shopPinController,
                      enabled: !widget.isWebSurface,
                      obscureText: true,
                      autocorrect: false,
                      enableSuggestions: false,
                      keyboardType: TextInputType.number,
                      decoration: InputDecoration(
                        labelText: 'Shop Spend PIN (required)',
                        hintText: 'Enter owner PIN',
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

                  if (_externalSwitchOn || isCurrentlyExternal) ...<Widget>[
                    const SizedBox(height: 10),
                    Directionality(
                      textDirection: TextDirection.ltr,
                      child: TextField(
                        key: const Key('settings_external_ln_input'),
                        controller: _externalAddressController,
                        enabled: !widget.isWebSurface,
                        autocorrect: false,
                        enableSuggestions: false,
                        keyboardType: TextInputType.emailAddress,
                        decoration: InputDecoration(
                          labelText: 'External Lightning Address',
                          hintText: 'you@yourwallet.com',
                          isDense: true,
                          filled: true,
                          fillColor: KijijiTokens.surfacePaper,
                          border: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(14),
                            borderSide: BorderSide.none,
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(height: 10),
                    FilledButton(
                      key: const Key('settings_external_ln_save_btn'),
                      onPressed:
                          widget.isWebSurface ? null : _saveExternalAddress,
                      style: FilledButton.styleFrom(
                        minimumSize: const Size(double.infinity, 44),
                      ),
                      child: const Text('Save External Address'),
                    ),
                  ],

                  if (isCurrentlyExternal) ...<Widget>[
                    const SizedBox(height: 8),
                    OutlinedButton(
                      key: const Key('settings_external_ln_reset_btn'),
                      onPressed:
                          widget.isWebSurface ? null : _switchBackToAppWallet,
                      style: OutlinedButton.styleFrom(
                        minimumSize: const Size(double.infinity, 44),
                      ),
                      child: const Text('Switch Back to App Wallet'),
                    ),
                  ],

                  if (_statusMessage != null) ...<Widget>[
                    const SizedBox(height: 10),
                    Container(
                      key: const Key('settings_external_ln_status_banner'),
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: _statusIsError
                            ? KijijiTokens.statusDangerTint
                            : KijijiTokens.statusPositiveTint,
                        borderRadius: BorderRadius.circular(12),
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
                                  ? KijijiTokens.statusDanger
                                  : KijijiTokens.statusPositive,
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
                                key: const Key(
                                  'settings_external_ln_error_trace_id',
                                ),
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
                  ],
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildSlotPill({
    required Key key,
    required String label,
    required bool selected,
    required VoidCallback onTap,
  }) {
    return Expanded(
      child: Material(
        color: selected
            ? KijijiTokens.surfaceEspresso
            : Colors.transparent,
        borderRadius: BorderRadius.circular(999),
        child: InkWell(
          key: key,
          onTap: onTap,
          borderRadius: BorderRadius.circular(999),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
            child: Text(
              label,
              textAlign: TextAlign.center,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w800,
                color: selected
                    ? const Color(0xFFFFFFFF)
                    : KijijiTokens.inkSecondary,
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Settings -> Wallet Preferences card hosting Fiat Currency override & Quick-Zap default
/// (`ARCH-M2S3-001` §2.3 & §5.3).
///
/// Placed strictly BELOW Preferences so `Key('toggle_dock_labels')` stays visible
/// above the fold at `320×640`.
class _WalletPreferencesCard extends StatefulWidget {
  const _WalletPreferencesCard({
    required this.facade,
    required this.snapshot,
    required this.activeCommunityCurrency,
    this.onStateChanged,
  });

  final AppRuntimeFacade facade;
  final HomeSnapshot snapshot;
  final String activeCommunityCurrency;
  final VoidCallback? onStateChanged;

  @override
  State<_WalletPreferencesCard> createState() => _WalletPreferencesCardState();
}

class _WalletPreferencesCardState extends State<_WalletPreferencesCard> {
  static const List<int> _quickZapPresets = <int>[21, 50, 100, 500];

  late final TextEditingController _customZapController;
  bool _expanded = false;
  String? _statusMessage;
  bool _statusIsError = false;

  @override
  void initState() {
    super.initState();
    _customZapController = TextEditingController(
      text: '${widget.facade.quickZapDefaultSats}',
    );
  }

  @override
  void didUpdateWidget(covariant _WalletPreferencesCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.facade != widget.facade) {
      _customZapController.text = '${widget.facade.quickZapDefaultSats}';
    }
  }

  @override
  void dispose() {
    _customZapController.dispose();
    super.dispose();
  }

  void _selectCurrency(String? currency) {
    final WalletOperationResult res =
        widget.facade.configureFiatPreferences(currency);
    setState(() {
      _statusMessage = res.message;
      _statusIsError = !res.success;
    });
    if (res.success) {
      widget.onStateChanged?.call();
    }
  }

  void _applyQuickZap(int sats) {
    final WalletOperationResult res =
        widget.facade.configureQuickZapDefault(sats);
    setState(() {
      if (res.success) {
        _customZapController.text = '$sats';
      }
      _statusMessage = res.message;
      _statusIsError = !res.success;
    });
    if (res.success) {
      widget.onStateChanged?.call();
    }
  }

  @override
  Widget build(BuildContext context) {
    final String? currentOverride = widget.facade.preferredCurrencyOverride;
    final int currentZap = widget.facade.quickZapDefaultSats;
    final int? typedZap = int.tryParse(_customZapController.text.trim());
    final bool showPinNote =
        currentZap > quickZapPinlessCapSats ||
        (typedZap != null && typedZap > quickZapPinlessCapSats);
    final String summaryCcy = (currentOverride == null || currentOverride.isEmpty)
        ? widget.activeCommunityCurrency
        : (currentOverride == 'SATS_ONLY' ? 'Sats only' : currentOverride);

    return BorderlessCard(
      key: const Key('settings_wallet_preferences_card'),
      padding: EdgeInsets.zero,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          InkWell(
            key: const Key('settings_wallet_preferences_toggle'),
            onTap: () => setState(() => _expanded = !_expanded),
            borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
            child: ConstrainedBox(
              constraints: const BoxConstraints(minHeight: 52),
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 12,
                ),
                child: Row(
                  children: <Widget>[
                    const CircleAvatar(
                      radius: 18,
                      backgroundColor: KijijiTokens.surfacePaper,
                      child: KijijiStiftIcon(
                        StiftIconId.wallet,
                        size: 18,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          const Text(
                            'Wallet Preferences',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 13.5,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            '$summaryCcy · Quick-Zap $currentZap sats',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 12,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 6),
                    KijijiStiftIcon(
                      _expanded
                          ? StiftIconId.chevronUp
                          : StiftIconId.chevronDown,
                      color: KijijiTokens.inkMuted,
                    ),
                  ],
                ),
              ),
            ),
          ),
          if (_expanded) ...<Widget>[
            const Divider(height: 1, indent: 16, endIndent: 16),
            Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  const Text(
                    'Fiat Currency',
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Wrap(
                    key: const Key('settings_fiat_currency_selector'),
                    spacing: 6,
                    runSpacing: 6,
                    children: <Widget>[
                      ChoiceChip(
                        key: const Key('settings_fiat_chip_default'),
                        label: Text('Default (${widget.activeCommunityCurrency})'),
                        selected:
                            currentOverride == null || currentOverride.isEmpty,
                        selectedColor: KijijiTokens.surfaceSunGold,
                        backgroundColor: KijijiTokens.surfacePaper,
                        side: BorderSide.none,
                        onSelected: (_) => _selectCurrency(null),
                      ),
                      ...allowedFiatPreferences.map((String code) {
                        final bool isSatsOnly = code == 'SATS_ONLY';
                        final bool selected =
                            currentOverride?.toUpperCase() == code;
                        return ChoiceChip(
                          key: Key('settings_fiat_chip_$code'),
                          label: Text(isSatsOnly ? 'Sats only' : code),
                          selected: selected,
                          selectedColor: KijijiTokens.surfaceSunGold,
                          backgroundColor: KijijiTokens.surfacePaper,
                          side: BorderSide.none,
                          onSelected: (_) => _selectCurrency(code),
                        );
                      }),
                    ],
                  ),
                  const Padding(
                    padding: EdgeInsets.symmetric(vertical: 14),
                    child: Divider(height: 1),
                  ),
                  const Text(
                    'Quick-Zap Default (sats)',
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Wrap(
                    key: const Key('settings_quick_zap_selector'),
                    spacing: 6,
                    runSpacing: 6,
                    children: _quickZapPresets.map((int preset) {
                      return ChoiceChip(
                        key: Key('settings_quick_zap_chip_$preset'),
                        label: Text('$preset sats'),
                        selected: currentZap == preset,
                        selectedColor: KijijiTokens.surfaceSunGold,
                        backgroundColor: KijijiTokens.surfacePaper,
                        side: BorderSide.none,
                        onSelected: (_) => _applyQuickZap(preset),
                      );
                    }).toList(),
                  ),
                  const SizedBox(height: 10),
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: TextField(
                          key: const Key('settings_quick_zap_custom_input'),
                          controller: _customZapController,
                          keyboardType: TextInputType.number,
                          onChanged: (_) => setState(() {}),
                          decoration: InputDecoration(
                            labelText: 'Custom (1–5,000 sats)',
                            isDense: true,
                            filled: true,
                            fillColor: KijijiTokens.surfacePaper,
                            border: OutlineInputBorder(
                              borderRadius: BorderRadius.circular(12),
                              borderSide: BorderSide.none,
                            ),
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      FilledButton(
                        key: const Key('settings_quick_zap_save_btn'),
                        onPressed: () {
                          final int? parsed =
                              int.tryParse(_customZapController.text.trim());
                          if (parsed == null) {
                            setState(() {
                              _statusMessage =
                                  'Enter a whole number between 1 and 5,000 sats.';
                              _statusIsError = true;
                            });
                            return;
                          }
                          _applyQuickZap(parsed);
                        },
                        style: FilledButton.styleFrom(
                          minimumSize: const Size(64, 44),
                          padding: const EdgeInsets.symmetric(horizontal: 14),
                        ),
                        child: const Text('Save'),
                      ),
                    ],
                  ),
                  if (showPinNote) ...<Widget>[
                    const SizedBox(height: 8),
                    Container(
                      key: const Key('settings_quick_zap_pin_note'),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 7,
                      ),
                      decoration: BoxDecoration(
                        color: KijijiTokens.statusCautionTint,
                        borderRadius: BorderRadius.circular(10),
                      ),
                      child: const Row(
                        children: <Widget>[
                          KijijiStiftIcon(
                            StiftIconId.padlock,
                            size: 14,
                            color: KijijiTokens.statusCaution,
                          ),
                          SizedBox(width: 6),
                          Expanded(
                            child: Text(
                              'Amounts above 1,000 sats require Spend PIN.',
                              style: TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.statusCaution,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                  if (_statusMessage != null) ...<Widget>[
                    const SizedBox(height: 8),
                    Text(
                      _statusMessage!,
                      key: const Key('settings_wallet_prefs_status'),
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w700,
                        color: _statusIsError
                            ? KijijiTokens.statusDanger
                            : KijijiTokens.statusPositive,
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }
}

/// Configurable International Media & `BUD-03` Public Blossom Server card (`ADR-0006` §10.6 #5).
/// Placed strictly below Preferences so `toggle_dock_labels` stays above fold at `320x640`.
class _InternationalMediaSettingsCard extends StatefulWidget {
  const _InternationalMediaSettingsCard({
    required this.facade,
    this.onStateChanged,
  });

  final AppRuntimeFacade facade;
  final VoidCallback? onStateChanged;

  @override
  State<_InternationalMediaSettingsCard> createState() =>
      _InternationalMediaSettingsCardState();
}

class _InternationalMediaSettingsCardState
    extends State<_InternationalMediaSettingsCard> {
  bool _expanded = false;

  Future<void> _openPublicBlossomDialog(BuildContext context) async {
    final bool? updated = await showDialog<bool>(
      context: context,
      builder: (BuildContext _) => _PublicBlossomServerDialog(
        facade: widget.facade,
        initialUrl: widget.facade.publicBlossomServerUrl,
      ),
    );
    if (!mounted || updated != true) return;
    setState(() {});
    widget.onStateChanged?.call();
  }

  @override
  Widget build(BuildContext context) {
    final bool showImages = widget.facade.showInternationalImages;
    final String blossomServer = widget.facade.publicBlossomServerUrl;
    final String hostShort =
        Uri.tryParse(blossomServer)?.host ?? blossomServer;
    return BorderlessCard(
      key: const Key('settings_international_media_card'),
      padding: EdgeInsets.zero,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          InkWell(
            key: const Key('settings_international_media_toggle'),
            onTap: () => setState(() => _expanded = !_expanded),
            borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
            child: ConstrainedBox(
              constraints: const BoxConstraints(minHeight: 52),
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 12,
                ),
                child: Row(
                  children: <Widget>[
                    const CircleAvatar(
                      radius: 18,
                      backgroundColor: KijijiTokens.surfacePaper,
                      child: KijijiStiftIcon(
                        StiftIconId.globe,
                        size: 18,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          const Text(
                            'International Media',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 13.5,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            '${showImages ? 'Photos On' : 'Photos Off'} · $hostShort',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 11.5,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                    KijijiStiftIcon(
                      _expanded
                          ? StiftIconId.chevronUp
                          : StiftIconId.chevronDown,
                      size: 18,
                      color: KijijiTokens.inkMuted,
                    ),
                  ],
                ),
              ),
            ),
          ),
          if (_expanded) ...<Widget>[
            const Divider(height: 1, color: KijijiTokens.surfacePaper),
            SwitchListTile(
              key: const Key('settings_intl_images_switch'),
              title: const Text(
                'Show photos on International',
                style: TextStyle(
                  fontSize: 13.5,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
              subtitle: const Text(
                'Display validated HTTPS photos directly in the public worldwide feed.',
                style: TextStyle(
                  fontSize: 11.5,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
              value: showImages,
              activeThumbColor: KijijiTokens.accentBitcoin,
              onChanged: (bool next) {
                widget.facade.configureInternationalMedia(
                  showInternationalImages: next,
                );
                setState(() {});
                widget.onStateChanged?.call();
              },
            ),
            const Divider(height: 1, color: KijijiTokens.surfacePaper),
            InkWell(
              key: const Key('settings_public_blossom_row'),
              onTap: () => _openPublicBlossomDialog(context),
              borderRadius: const BorderRadius.vertical(
                bottom: Radius.circular(22),
              ),
              child: Padding(
                padding: const EdgeInsets.fromLTRB(16, 12, 14, 14),
                child: Row(
                  children: <Widget>[
                    const KijijiStiftIcon(
                      StiftIconId.image,
                      size: 18,
                      color: KijijiTokens.inkSecondary,
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          const Text(
                            'Public Blossom Server',
                            style: TextStyle(
                              fontSize: 13.5,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Directionality(
                            textDirection: TextDirection.ltr,
                            child: Text(
                              blossomServer,
                              key: const Key('settings_public_blossom_value'),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 12,
                                fontFamily: 'monospace',
                                color: KijijiTokens.inkSecondary,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 8),
                    const KijijiStiftIcon(
                      StiftIconId.chevronRight,
                      size: 16,
                      color: KijijiTokens.inkMuted,
                    ),
                  ],
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _PublicBlossomServerDialog extends StatefulWidget {
  const _PublicBlossomServerDialog({
    required this.facade,
    required this.initialUrl,
  });

  final AppRuntimeFacade facade;
  final String initialUrl;

  @override
  State<_PublicBlossomServerDialog> createState() =>
      _PublicBlossomServerDialogState();
}

class _PublicBlossomServerDialogState
    extends State<_PublicBlossomServerDialog> {
  late final TextEditingController _controller;
  String? _errorText;

  @override
  void initState() {
    super.initState();
    _controller = TextEditingController(text: widget.initialUrl);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _save() {
    final TownsquareActionResult res = widget.facade.configureInternationalMedia(
      publicBlossomServerUrl: _controller.text.trim(),
    );
    if (res.success) {
      Navigator.of(context).pop(true);
      return;
    }
    setState(() {
      _errorText = res.errorCode != null
          ? '${res.message} (${res.errorCode})'
          : res.message;
    });
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      key: const Key('settings_public_blossom_dialog'),
      backgroundColor: KijijiTokens.surfaceCardWhite,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
      title: const Text(
        'Public Blossom Server',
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
          const Text(
            'HTTPS host used when uploading photos to the public International feed. Private community servers are never allowed here.',
            style: TextStyle(
              fontSize: 12.5,
              height: 1.38,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            key: const Key('settings_public_blossom_input'),
            controller: _controller,
            keyboardType: TextInputType.url,
            autocorrect: false,
            decoration: InputDecoration(
              hintText: AppRuntimeFacade.defaultPublicBlossomServerUrl,
              filled: true,
              fillColor: KijijiTokens.surfacePaper,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(14),
                borderSide: BorderSide.none,
              ),
              contentPadding: const EdgeInsets.symmetric(
                horizontal: 12,
                vertical: 10,
              ),
            ),
            onSubmitted: (_) => _save(),
          ),
          if (_errorText != null) ...<Widget>[
            const SizedBox(height: 8),
            Text(
              _errorText!,
              key: const Key('settings_public_blossom_error'),
              style: const TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.statusDanger,
              ),
            ),
          ],
        ],
      ),
      actions: <Widget>[
        TextButton(
          key: const Key('settings_public_blossom_reset_btn'),
          onPressed: () {
            _controller.text = AppRuntimeFacade.defaultPublicBlossomServerUrl;
            setState(() => _errorText = null);
          },
          child: const Text('Default'),
        ),
        TextButton(
          onPressed: () => Navigator.of(context).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('settings_public_blossom_save_btn'),
          onPressed: _save,
          child: const Text('Save'),
        ),
      ],
    );
  }
}
