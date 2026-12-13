/// Settings Tab Body (`docs/design/DESIGN.md` v2 — Slice 4 Backup Quiz & Merchant POS entrypoints).
///
/// Keeps Sovereign Backup Kit card lean so `Key('toggle_dock_labels')` stays visible
/// without scrolling even at `320x640`!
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
                    width: 44,
                    height: 44,
                    fit: BoxFit.contain,
                    semanticLabel: 'Sovereign Backup Kit',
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
                              ? 'Spark Self-Custody active · NIP-49 ready.'
                              : 'Verify your 12-word key to unlock Spark Wallet.',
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
                        unlocked ? 'Backup & NIP-49 Card' : '3-Word Quiz',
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
                    'Edit bio, avatar & Lightning Address (lud16)',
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
                    'Communities & Relays',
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
                        ? '${activeCommunity!.shortName} · ${activeCommunity!.displayDomainLabel}'
                        : 'Join via invite code & manage public wss:// relays',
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
                      Icons.point_of_sale_outlined,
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
                    'POS Till & Decision A1 Staff Delegation',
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
                      spacing: 8,
                      runSpacing: 6,
                      children: AppLanguage.values.map((AppLanguage lang) {
                        final bool selected = lang == language;
                        return ChoiceChip(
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
        const SizedBox(height: 12),

        // Community Relay & Zero-GPS Privacy Card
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
                  '${snapshot.communityShortName} · Zero-GPS Relay Weather & NIP-70 Scope Firewall active',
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
