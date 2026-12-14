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
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';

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
    this.onOpenProfiles,
    this.onOpenCommunitiesRelays,
    this.activeCommunity,
    this.isWebSurface = false,
    this.onLockAndWipeWebSession,
  });

  final HomeSnapshot snapshot;
  final bool showDockLabels;
  final AppLanguage language;
  final ValueChanged<bool> onToggleDockLabels;
  final VoidCallback onCompleteBackupUnlock;
  final VoidCallback onOpenBackupQuiz;
  final VoidCallback onOpenMerchantPos;
  final ValueChanged<AppLanguage> onSelectLanguage;
  final VoidCallback? onOpenProfiles;
  final VoidCallback? onOpenCommunitiesRelays;
  final CommunitySummaryModel? activeCommunity;
  final bool isWebSurface;
  final VoidCallback? onLockAndWipeWebSession;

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
              ? BitcoinBabiesTokens.statusPositiveTint
              : BitcoinBabiesTokens.surfaceSunGold,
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
                                ? BitcoinBabiesTokens.statusPositive
                                : BitcoinBabiesTokens.inkPrimary,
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
                            color: BitcoinBabiesTokens.inkSecondary,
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
                        backgroundColor: BitcoinBabiesTokens.surfaceCardWhite,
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
                    color: BitcoinBabiesTokens.inkPrimary,
                  ),
                ),
                subtitle: const Text(
                  'Display tab titles beneath the 7 dock icons',
                  style: TextStyle(
                    fontSize: 12,
                    color: BitcoinBabiesTokens.inkSecondary,
                  ),
                ),
                activeThumbColor: BitcoinBabiesTokens.accentBitcoin,
                value: showDockLabels,
                onChanged: onToggleDockLabels,
              ),
              const Divider(height: 1, indent: 16, endIndent: 16),
              if (onOpenProfiles != null) ...<Widget>[
                ListTile(
                  key: const Key('settings_profiles_tile'),
                  leading: const CircleAvatar(
                    radius: 18,
                    backgroundColor: BitcoinBabiesTokens.surfacePaper,
                    child: Icon(
                      Icons.badge_outlined,
                      size: 18,
                      color: BitcoinBabiesTokens.surfaceEspresso,
                    ),
                  ),
                  title: const Text(
                    'Profiles (Personal & Shop)',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 13.5,
                      fontWeight: FontWeight.w800,
                      color: BitcoinBabiesTokens.inkPrimary,
                    ),
                  ),
                  subtitle: const Text(
                    'Edit photo, bio & Lightning Address',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12,
                      color: BitcoinBabiesTokens.inkSecondary,
                    ),
                  ),
                  trailing: const Icon(
                    Icons.chevron_right,
                    color: BitcoinBabiesTokens.inkMuted,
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
                    backgroundColor: BitcoinBabiesTokens.surfacePaper,
                    child: Icon(
                      Icons.hub_outlined,
                      size: 18,
                      color: BitcoinBabiesTokens.surfaceEspresso,
                    ),
                  ),
                  title: const Text(
                    'Community & Relays',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 13.5,
                      fontWeight: FontWeight.w800,
                      color: BitcoinBabiesTokens.inkPrimary,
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
                      color: BitcoinBabiesTokens.inkSecondary,
                    ),
                  ),
                  trailing: const Icon(
                    Icons.chevron_right,
                    color: BitcoinBabiesTokens.inkMuted,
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
                    backgroundColor: BitcoinBabiesTokens.surfaceSunGold,
                    child: Icon(
                      Icons.storefront_outlined,
                      size: 18,
                      color: BitcoinBabiesTokens.surfaceEspresso,
                    ),
                  ),
                  title: Text(
                    'My Shop · ${snapshot.shopName}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 13.5,
                      fontWeight: FontWeight.w800,
                      color: BitcoinBabiesTokens.inkPrimary,
                    ),
                  ),
                  subtitle: const Text(
                    'Shop Profile, Cashiers & Customer Display',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12,
                      color: BitcoinBabiesTokens.inkSecondary,
                    ),
                  ),
                  trailing: const Icon(
                    Icons.chevron_right,
                    color: BitcoinBabiesTokens.inkMuted,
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
                        color: BitcoinBabiesTokens.inkPrimary,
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
                          selectedColor: BitcoinBabiesTokens.surfaceSunGold,
                          backgroundColor: BitcoinBabiesTokens.surfacePaper,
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
                        color: BitcoinBabiesTokens.statusDangerTint,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: const Icon(
                        Icons.lock_outline,
                        size: 20,
                        color: BitcoinBabiesTokens.statusDanger,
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
                              color: BitcoinBabiesTokens.inkPrimary,
                            ),
                          ),
                          SizedBox(height: 3),
                          Text(
                            'Clear your temporary web session from this browser. Your phone keys and wallet are untouched.',
                            style: TextStyle(
                              fontSize: 12,
                              height: 1.35,
                              color: BitcoinBabiesTokens.inkSecondary,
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
                      foregroundColor: BitcoinBabiesTokens.statusDanger,
                      side: const BorderSide(
                        color: BitcoinBabiesTokens.statusDanger,
                      ),
                      minimumSize: const Size(double.infinity, 44),
                    ),
                    icon: const Icon(Icons.lock_outline, size: 17),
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
              const Icon(
                Icons.location_off_outlined,
                color: BitcoinBabiesTokens.accentBitcoin,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Text(
                  '${snapshot.communityShortName} · City-level weather & Community Privacy Protection active',
                  style: const TextStyle(
                    fontSize: 12.5,
                    color: BitcoinBabiesTokens.inkSecondary,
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
