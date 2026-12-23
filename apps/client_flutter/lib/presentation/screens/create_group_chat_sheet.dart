/// Hybrid Group Chat Creation Modal Sheet (`ADR-0006` §10.2).
///
/// Offers a clean 2-card mode picker:
/// - **Private Group (E2EE)**: Invite-only, end-to-end encrypted, 3..=25 total
///   participants (searchable multi-select enforcing >= 2 other neighbors).
/// - **Community Group**: Local community group with Open vs. Invite-Only
///   visibility toggle and calm Steward emergency moderation notice.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`,
/// `lib/core/security/`, or `rust_ffi_runtime_facade.dart` imports. Strictly Stift icons only.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

Future<ChatGroupModel?> showCreateGroupChatSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
}) {
  return showRoundedCommunitySheet<ChatGroupModel>(
    context: context,
    builder: (BuildContext sheetContext) {
      return CreateGroupChatSheet(facade: facade);
    },
  );
}

class CreateGroupChatSheet extends StatefulWidget {
  const CreateGroupChatSheet({
    super.key,
    required this.facade,
  });

  final AppRuntimeFacade facade;

  @override
  State<CreateGroupChatSheet> createState() => _CreateGroupChatSheetState();
}

class _CreateGroupChatSheetState extends State<CreateGroupChatSheet> {
  final TextEditingController _nameController = TextEditingController();
  final TextEditingController _descController = TextEditingController();
  final TextEditingController _searchController = TextEditingController();

  ChatGroupKind _selectedKind = ChatGroupKind.privateE2ee;
  ChatGroupVisibility _communityVisibility = ChatGroupVisibility.openCommunity;
  final Set<String> _selectedMemberPubkeys = <String>{};
  String _searchQuery = '';
  String? _errorMessage;
  String? _errorTraceId;

  @override
  void dispose() {
    _nameController.dispose();
    _descController.dispose();
    _searchController.dispose();
    super.dispose();
  }

  List<UserProfileModel> _loadSelectableNeighbors() {
    final Set<String> ownPubkeys = <String>{};
    try {
      final String pk = widget.facade.loadOwnProfile(isShop: false).pubkey.trim();
      if (pk.isNotEmpty) ownPubkeys.add(pk);
    } on StateError {
      // Unauthenticated fallback.
    }
    try {
      final String spk = widget.facade.loadOwnProfile(isShop: true).pubkey.trim();
      if (spk.isNotEmpty) ownPubkeys.add(spk);
    } on StateError {
      // No shop profile.
    }

    final Map<String, UserProfileModel> byPk = <String, UserProfileModel>{};
    for (final UserProfileModel p in widget.facade.loadKnownProfiles()) {
      final String pk = p.pubkey.trim();
      if (pk.isEmpty || ownPubkeys.contains(pk)) continue;
      byPk[pk] = p;
    }
    for (final WalletContactItem c in widget.facade.loadWalletContacts()) {
      final String? pk = c.pubkey?.trim();
      if (pk == null || pk.isEmpty || ownPubkeys.contains(pk) || byPk.containsKey(pk)) {
        continue;
      }
      byPk[pk] = UserProfileModel(
        pubkey: pk,
        isShopProfile: false,
        displayName: c.displayName,
        roleBadge: c.roleBadge,
      );
    }
    return byPk.values.toList();
  }

  void _submit() {
    final String name = _nameController.text.trim();
    if (name.isEmpty) {
      setState(() {
        _errorMessage = 'Enter a group name.';
        _errorTraceId = null;
      });
      return;
    }
    if (_selectedKind == ChatGroupKind.privateE2ee &&
        (_selectedMemberPubkeys.length < 2 || _selectedMemberPubkeys.length > 24)) {
      setState(() {
        _errorMessage =
            'Select between 2 and 24 neighbors (3 to 25 total members including you).';
        _errorTraceId = null;
      });
      return;
    }

    final ChatGroupOperationResult res = widget.facade.createChatGroup(
      name: name,
      kind: _selectedKind,
      visibility: _selectedKind == ChatGroupKind.privateE2ee
          ? ChatGroupVisibility.inviteOnly
          : _communityVisibility,
      description: _descController.text.trim(),
      memberPubkeys: _selectedKind == ChatGroupKind.privateE2ee
          ? _selectedMemberPubkeys.toList(growable: false)
          : const <String>[],
    );

    if (res.success && res.group != null) {
      Navigator.of(context).pop<ChatGroupModel>(res.group);
      return;
    }

    setState(() {
      _errorMessage = res.errorCode != null
          ? '${res.message} (${res.errorCode})'
          : res.message;
      _errorTraceId = res.traceId;
    });
  }

  Widget _buildModeCard({
    required Key key,
    required StiftIconId icon,
    required String title,
    required String subtitle,
    required bool selected,
    required VoidCallback onTap,
  }) {
    final Color bg =
        selected ? KijijiTokens.surfaceEspresso : KijijiTokens.surfacePaper;
    final Color fg =
        selected ? const Color(0xFFFFFFFF) : KijijiTokens.inkPrimary;
    final Color subFg = selected
        ? KijijiTokens.inkOnEspressoMuted
        : KijijiTokens.inkSecondary;

    return Expanded(
      child: Material(
        key: key,
        color: bg,
        borderRadius: BorderRadius.circular(16),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          borderRadius: BorderRadius.circular(16),
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                KijijiStiftIcon(
                  icon,
                  size: 20,
                  color: selected
                      ? KijijiTokens.accentBitcoin
                      : KijijiTokens.inkPrimary,
                ),
                const SizedBox(height: 6),
                Text(
                  title,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w800,
                    color: fg,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  subtitle,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 11,
                    color: subFg,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final bool isPrivate = _selectedKind == ChatGroupKind.privateE2ee;
    final List<UserProfileModel> allNeighbors = _loadSelectableNeighbors();
    final String query = _searchQuery.trim().toLowerCase();
    final List<UserProfileModel> filtered = query.isEmpty
        ? allNeighbors
        : allNeighbors.where((UserProfileModel p) {
            return p.displayName.toLowerCase().contains(query) ||
                (p.handle ?? '').toLowerCase().contains(query);
          }).toList();

    return RoundedSheetFrame(
      key: const Key('create_group_chat_sheet'),
      title: 'New Group Chat',
      maxHeightFraction: 0.90,
      closeButtonKey: const Key('create_group_close_btn'),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              _buildModeCard(
                key: const Key('create_group_mode_private'),
                icon: StiftIconId.padlock,
                title: 'Private Group (E2EE)',
                subtitle: 'Invite-only · 3–25 members',
                selected: isPrivate,
                onTap: () => setState(() {
                  _selectedKind = ChatGroupKind.privateE2ee;
                  _errorMessage = null;
                  _errorTraceId = null;
                }),
              ),
              const SizedBox(width: 10),
              _buildModeCard(
                key: const Key('create_group_mode_community'),
                icon: StiftIconId.people,
                title: 'Community Group',
                subtitle: 'Local club or neighborhood chat',
                selected: !isPrivate,
                onTap: () => setState(() {
                  _selectedKind = ChatGroupKind.communityNip29;
                  _errorMessage = null;
                  _errorTraceId = null;
                }),
              ),
            ],
          ),
          const SizedBox(height: 14),
          TextField(
            key: const Key('create_group_name_input'),
            controller: _nameController,
            maxLength: 64,
            decoration: InputDecoration(
              labelText: 'Group Name',
              hintText: isPrivate
                  ? 'e.g. Market Carpool'
                  : 'e.g. Saturday Football Club',
              filled: true,
              fillColor: KijijiTokens.surfaceEditorialTint,
              isDense: true,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(14),
                borderSide: BorderSide.none,
              ),
            ),
          ),
          const SizedBox(height: 8),
          TextField(
            key: const Key('create_group_desc_input'),
            controller: _descController,
            maxLines: 2,
            maxLength: 280,
            decoration: InputDecoration(
              labelText: 'Short Description (optional)',
              hintText: 'What is this group about?',
              filled: true,
              fillColor: KijijiTokens.surfaceEditorialTint,
              isDense: true,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(14),
                borderSide: BorderSide.none,
              ),
            ),
          ),
          const SizedBox(height: 10),

          if (isPrivate) ...<Widget>[
            Row(
              children: <Widget>[
                const Expanded(
                  child: Text(
                    'Select Neighbors (2–24)',
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                ),
                Container(
                  key: const Key('create_group_selected_count'),
                  padding:
                      const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                  decoration: BoxDecoration(
                    color: _selectedMemberPubkeys.length >= 2
                        ? KijijiTokens.surfaceSunGold
                        : KijijiTokens.surfacePaper,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Text(
                    '${_selectedMemberPubkeys.length + 1}/25 members',
                    style: const TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                      fontFeatures: KijijiTokens.tabularFigures,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            TextField(
              key: const Key('create_group_member_search_input'),
              controller: _searchController,
              onChanged: (String v) => setState(() => _searchQuery = v),
              decoration: InputDecoration(
                hintText: 'Search neighbors…',
                prefixIcon: const Padding(
                  padding: EdgeInsets.all(10),
                  child: KijijiStiftIcon(
                    StiftIconId.search,
                    size: 16,
                    color: KijijiTokens.inkMuted,
                  ),
                ),
                filled: true,
                fillColor: KijijiTokens.surfacePaper,
                isDense: true,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
            const SizedBox(height: 8),
            if (filtered.isEmpty)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 12),
                child: Text(
                  'No matching community contacts found yet.',
                  style: TextStyle(
                    fontSize: 12.5,
                    color: KijijiTokens.inkMuted,
                  ),
                ),
              )
            else
              ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 200),
                child: ListView.separated(
                  shrinkWrap: true,
                  itemCount: filtered.length,
                  separatorBuilder: (_, __) => const SizedBox(height: 4),
                  itemBuilder: (_, int i) {
                    final UserProfileModel peer = filtered[i];
                    final bool checked =
                        _selectedMemberPubkeys.contains(peer.pubkey);
                    return Material(
                      color: checked
                          ? KijijiTokens.surfaceEditorialTint
                          : Colors.transparent,
                      borderRadius: BorderRadius.circular(12),
                      child: InkWell(
                        key: Key('create_group_member_${peer.pubkey}'),
                        borderRadius: BorderRadius.circular(12),
                        onTap: () {
                          setState(() {
                            if (checked) {
                              _selectedMemberPubkeys.remove(peer.pubkey);
                            } else if (_selectedMemberPubkeys.length < 24) {
                              _selectedMemberPubkeys.add(peer.pubkey);
                            }
                          });
                        },
                        child: Padding(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 10,
                            vertical: 8,
                          ),
                          child: Row(
                            children: <Widget>[
                              CircleAvatar(
                                radius: 16,
                                backgroundColor: KijijiTokens.surfacePaper,
                                child: Text(
                                  peer.initials,
                                  style: const TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                              ),
                              const SizedBox(width: 10),
                              Expanded(
                                child: Text(
                                  peer.displayName,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 13.5,
                                    fontWeight: FontWeight.w700,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                              ),
                              KijijiStiftIcon(
                                checked
                                    ? StiftIconId.checkCircle
                                    : StiftIconId.radioOff,
                                size: 20,
                                color: checked
                                    ? KijijiTokens.statusPositive
                                    : KijijiTokens.inkMuted,
                              ),
                            ],
                          ),
                        ),
                      ),
                    );
                  },
                ),
              ),
          ] else ...<Widget>[
            const Text(
              'Visibility',
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 6),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: <Widget>[
                ChoiceChip(
                  key: const Key('create_group_vis_open'),
                  label: const Text('Open in Community'),
                  showCheckmark: false,
                  selected:
                      _communityVisibility == ChatGroupVisibility.openCommunity,
                  selectedColor: KijijiTokens.surfaceSunGold,
                  backgroundColor: KijijiTokens.surfacePaper,
                  side: BorderSide.none,
                  onSelected: (_) => setState(
                    () =>
                        _communityVisibility = ChatGroupVisibility.openCommunity,
                  ),
                ),
                ChoiceChip(
                  key: const Key('create_group_vis_invite'),
                  label: const Text('Invite-Only'),
                  showCheckmark: false,
                  selected:
                      _communityVisibility == ChatGroupVisibility.inviteOnly,
                  selectedColor: KijijiTokens.surfaceSunGold,
                  backgroundColor: KijijiTokens.surfacePaper,
                  side: BorderSide.none,
                  onSelected: (_) => setState(
                    () => _communityVisibility = ChatGroupVisibility.inviteOnly,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Container(
              key: const Key('create_group_steward_notice'),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: KijijiTokens.surfacePaper,
                borderRadius: BorderRadius.circular(12),
              ),
              child: const Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.shield,
                    size: 16,
                    color: KijijiTokens.inkSecondary,
                  ),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Community groups stay strictly inside your local community and may be archived by community stewards if misused.',
                      style: TextStyle(
                        fontSize: 11.5,
                        height: 1.35,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],

          if (_errorMessage != null) ...<Widget>[
            const SizedBox(height: 10),
            Container(
              key: const Key('create_group_error_banner'),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: KijijiTokens.statusDangerTint,
                borderRadius: BorderRadius.circular(12),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    _errorMessage!,
                    style: const TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.statusDanger,
                    ),
                  ),
                  if (_errorTraceId != null)
                    Text(
                      'trace_id: $_errorTraceId',
                      style: const TextStyle(
                        fontSize: 10.5,
                        fontFamily: 'monospace',
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                ],
              ),
            ),
          ],

          const SizedBox(height: 14),
          FilledButton(
            key: const Key('create_group_submit_btn'),
            onPressed: _submit,
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.surfaceEspresso,
              foregroundColor: const Color(0xFFFFFFFF),
              minimumSize: const Size(double.infinity, 46),
            ),
            child: Text(
              isPrivate ? 'Create Private Group' : 'Create Community Group',
            ),
          ),
        ],
      ),
    );
  }
}
