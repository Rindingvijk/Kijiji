/// Samsung-Style Settings Tab Body (`ADR-0006` §11.2).
///
/// Keeps Sovereign Backup Kit + `Key('toggle_dock_labels')` lean and visible
/// above the fold at `320×640`, followed by clean Samsung-style grouped section
/// rows opening expandable `DraggableScrollableSheet` drawers:
/// 1. Profile
/// 2. Connections
/// 3. My Shop (Merchant / Shop Manager only)
/// 4. Wallet
/// 5. Notifications
/// 6. Privacy & Safety
/// 7. App & About
///
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.
/// Strictly Stift icons only (`0` Material `Icons.*` / `CupertinoIcons.*`).

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../screens/settings_sheets.dart';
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
    this.onCommunityLeft,
    this.onResetToOnboarding,
    this.showDemoUnlock = false,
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
  final VoidCallback? onCommunityLeft;
  final Future<void> Function()? onResetToOnboarding;
  final bool showDemoUnlock;

  @override
  Widget build(BuildContext context) {
    final bool unlocked = snapshot.isWalletUnlocked;
    final AppRuntimeFacade? activeFacade = facade;
    final SettingsPreferencesModel? prefs =
        activeFacade?.loadSettingsPreferences();
    final int mutedCount = activeFacade?.loadMutedPubkeys().length ?? 0;

    final String activeCurrency = activeCommunity?.localCurrency ?? 'KES';
    final String? currencyOverride = activeFacade?.preferredCurrencyOverride;
    final String displayCurrency =
        (currencyOverride == null || currencyOverride.isEmpty)
            ? activeCurrency
            : (currencyOverride == 'SATS_ONLY'
                ? 'Sats only'
                : currencyOverride);
    final int quickZap =
        activeFacade?.quickZapDefaultSats ?? snapshot.quickZapDefaultSats;

    final String notificationsSubtitle;
    if (prefs == null) {
      notificationsSubtitle = 'Categories, lockscreen privacy & Quiet Hours';
    } else if (!prefs.notificationsEnabled) {
      notificationsSubtitle = 'Paused';
    } else if (prefs.quietHoursEnabled) {
      final String start =
          '${(prefs.quietStartHour % 24).toString().padLeft(2, '0')}:00';
      final String end =
          '${(prefs.quietEndHour % 24).toString().padLeft(2, '0')}:00';
      notificationsSubtitle = 'On · Quiet $start-$end';
    } else {
      notificationsSubtitle = prefs.hideLockscreenPreview
          ? 'On · Lockscreen hidden'
          : 'On · All alerts active';
    }

    final int autoLockMinutes = ((prefs?.autoLockSeconds ?? 300) / 60).round();
    final String privacySubtitle = mutedCount > 0
        ? '$mutedCount muted · Auto-Lock ${autoLockMinutes}m · Danger Zone'
        : 'Auto-Lock ${autoLockMinutes}m · PIN · Danger Zone';

    final String communityLabel =
        snapshot.communityShortName.trim().isNotEmpty
            ? snapshot.communityShortName.trim()
            : 'No Community';

    return ListView(
      physics: const AlwaysScrollableScrollPhysics(),
      padding: const EdgeInsetsDirectional.fromSTEB(16, 10, 16, 124),
      children: <Widget>[
        // Compact Sovereign Backup Kit Card (kept lean so toggle_dock_labels stays visible at 320x640!)
        BorderlessCard(
          key: const Key('settings_sovereign_backup_card'),
          color: unlocked
              ? KijijiTokens.statusPositiveTint
              : KijijiTokens.surfaceSunGold,
          padding: const EdgeInsets.all(10),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                children: <Widget>[
                  Image.asset(
                    'assets/stickers/sovereign_key_door.png',
                    width: 40,
                    height: 40,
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
                                ? KijijiTokens.statusPositiveInk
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
              const SizedBox(height: 6),
              Row(
                children: <Widget>[
                  Expanded(
                    child: FilledButton(
                      key: const Key('open_backup_quiz_btn'),
                      onPressed: onOpenBackupQuiz,
                      style: FilledButton.styleFrom(
                        minimumSize: const Size(44, 44),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 10,
                          vertical: 8,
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
                  if (!unlocked && showDemoUnlock) ...<Widget>[
                    const SizedBox(width: 8),
                    OutlinedButton(
                      key: const Key('settings_complete_backup_btn'),
                      onPressed: onCompleteBackupUnlock,
                      style: OutlinedButton.styleFrom(
                        minimumSize: const Size(44, 44),
                        backgroundColor: KijijiTokens.surfaceCardWhite,
                        side: BorderSide.none,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 8,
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
        const SizedBox(height: 8),

        // Quick Dock Label Preference (guaranteed visible above the fold at 320x640!)
        BorderlessCard(
          padding: const EdgeInsets.symmetric(vertical: 2),
          child: SwitchListTile(
            key: const Key('toggle_dock_labels'),
            title: Text(
              AppStrings.t(language, 'show_dock_labels'),
              style: const TextStyle(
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
            value: showDockLabels,
            onChanged: onToggleDockLabels,
          ),
        ),
        const SizedBox(height: 12),

        // Group 1: Identity, Community & Shop
        BorderlessCard(
          padding: const EdgeInsets.symmetric(vertical: 2),
          child: Column(
            children: <Widget>[
              if (onOpenProfiles != null) ...<Widget>[
                _SettingsSectionRow(
                  tileKey: const Key('settings_profiles_tile'),
                  icon: StiftIconId.idCard,
                  title: AppStrings.t(language, 'profile'),
                  subtitle: 'Name, bio, photo & shop profile',
                  onTap: onOpenProfiles!,
                ),
                const Divider(height: 1, indent: 16, endIndent: 16),
              ],
              if (onOpenCommunitiesRelays != null) ...<Widget>[
                _SettingsSectionRow(
                  tileKey: const Key('settings_communities_relays_tile'),
                  icon: StiftIconId.relay,
                  title: AppStrings.t(language, 'connections'),
                  subtitle: activeCommunity != null &&
                          activeCommunity!.id.trim().isNotEmpty
                      ? '${activeCommunity!.shortName.trim().isNotEmpty ? activeCommunity!.shortName : 'No Community'} · ${activeCommunity!.isMockupFallbackDomain ? 'Demo domain' : activeCommunity!.lnurlDomain}'
                      : 'Join a community & manage relays',
                  onTap: onOpenCommunitiesRelays!,
                ),
                if (snapshot.isMerchantOrStaff || activeFacade != null)
                  const Divider(height: 1, indent: 16, endIndent: 16),
              ],
              if (snapshot.isMerchantOrStaff) ...<Widget>[
                Builder(
                  builder: (_) {
                    final String trimmedShop = snapshot.shopName.trim();
                    final String myShopTitle = (trimmedShop.isEmpty ||
                            trimmedShop.toLowerCase() == 'my shop')
                        ? 'My Shop'
                        : 'My Shop · $trimmedShop';
                    return _SettingsSectionRow(
                      tileKey: const Key('settings_my_shop_tile'),
                      icon: StiftIconId.marketStall,
                      iconBg: KijijiTokens.surfaceSunGold,
                      title: myShopTitle,
                      subtitle: 'Shop Profile, Cashiers & Customer Display',
                      onTap: onOpenMerchantPos,
                    );
                  },
                ),
                if (activeFacade != null)
                  const Divider(height: 1, indent: 16, endIndent: 16),
              ],
              if (activeFacade != null)
                _SettingsSectionRow(
                  tileKey: const Key('settings_wallet_tile'),
                  icon: StiftIconId.wallet,
                  title: AppStrings.t(language, 'wallet'),
                  subtitle: '$displayCurrency · Quick-Zap $quickZap sats',
                  onTap: () => showSettingsWalletSheet(
                    context: context,
                    facade: activeFacade,
                    snapshot: snapshot,
                    activeCommunityCurrency: activeCurrency,
                    isWebSurface: isWebSurface,
                    onStateChanged: onStateChanged,
                    language: language,
                  ),
                ),
            ],
          ),
        ),

        // Group 2: Notifications, Privacy & Safety, App & About
        if (activeFacade != null) ...<Widget>[
          const SizedBox(height: 12),
          BorderlessCard(
            padding: const EdgeInsets.symmetric(vertical: 2),
            child: Column(
              children: <Widget>[
                _SettingsSectionRow(
                  tileKey: const Key('settings_notifications_tile'),
                  icon: StiftIconId.bell,
                  title: AppStrings.t(language, 'notifications'),
                  subtitle: notificationsSubtitle,
                  onTap: () => showSettingsNotificationsSheet(
                    context: context,
                    facade: activeFacade,
                    onStateChanged: onStateChanged,
                  ),
                ),
                const Divider(height: 1, indent: 16, endIndent: 16),
                _SettingsSectionRow(
                  tileKey: const Key('settings_privacy_safety_tile'),
                  icon: StiftIconId.shield,
                  title: AppStrings.t(language, 'privacy'),
                  subtitle: privacySubtitle,
                  onTap: () => showSettingsPrivacySafetySheet(
                    context: context,
                    facade: activeFacade,
                    snapshot: snapshot,
                    isWebSurface: isWebSurface,
                    activeCommunity: activeCommunity,
                    onStateChanged: onStateChanged,
                    onLockAppRequested: onLockAppRequested,
                    onLockAndWipeWebSession: onLockAndWipeWebSession,
                    onCommunityLeft: onCommunityLeft,
                    onResetToOnboarding: onResetToOnboarding,
                  ),
                ),
                const Divider(height: 1, indent: 16, endIndent: 16),
                _SettingsSectionRow(
                  tileKey: const Key('settings_app_about_tile'),
                  icon: StiftIconId.info,
                  title: AppStrings.t(language, 'app_about'),
                  subtitle:
                      '${language.code.toUpperCase()} · Kijiji v0.5.0-beta · Diagnostics',
                  onTap: () => showSettingsAppAboutSheet(
                    context: context,
                    facade: activeFacade,
                    language: language,
                    onSelectLanguage: onSelectLanguage,
                    isWebSurface: isWebSurface,
                  ),
                ),
              ],
            ),
          ),
        ],

        const SizedBox(height: 12),
        // Community Privacy Footer (Plain Language)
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
                  '$communityLabel · City-level weather & Community Privacy Protection active',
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

class _SettingsSectionRow extends StatelessWidget {
  const _SettingsSectionRow({
    required this.tileKey,
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.onTap,
    this.iconBg = KijijiTokens.surfacePaper,
  });

  final Key tileKey;
  final StiftIconId icon;
  final String title;
  final String subtitle;
  final VoidCallback onTap;
  final Color iconBg;

  @override
  Widget build(BuildContext context) {
    final bool isRtl = Directionality.of(context) == TextDirection.rtl;
    return ListTile(
      key: tileKey,
      leading: CircleAvatar(
        radius: 18,
        backgroundColor: iconBg,
        child: KijijiStiftIcon(
          icon,
          size: 18,
          color: KijijiTokens.surfaceEspresso,
        ),
      ),
      title: Text(
        title,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        style: const TextStyle(
          fontSize: 13.5,
          fontWeight: FontWeight.w800,
          color: KijijiTokens.inkPrimary,
        ),
      ),
      subtitle: Text(
        subtitle,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        style: const TextStyle(
          fontSize: 12,
          color: KijijiTokens.inkSecondary,
        ),
      ),
      trailing: Transform.flip(
        flipX: isRtl,
        child: const KijijiStiftIcon(
          StiftIconId.chevronRight,
          color: KijijiTokens.inkMuted,
        ),
      ),
      onTap: onTap,
    );
  }
}
