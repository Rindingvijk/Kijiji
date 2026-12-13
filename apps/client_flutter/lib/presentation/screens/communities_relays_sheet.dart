/// Multi-Community Switcher, Closed Invite Join (7-Field Non-PII Preview) & Relays/Sync Sheet.
///
/// Features:
/// - Active Communities list with instant live switching (updates Espresso Header, weather & LNURL domain)
/// - Join Closed Community via Invite Code (`welcome_village.png`, 7-field preview, NIP-42 invite join)
/// - Relays & Sync (`nostr_relay_sync.png`): Locked Community Relay (`NIP-42` + `NIP-70`) +
///   editable International Public Relays (`wss://`-only fail-closed guard; private community relays blocked!).
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `lib/core/security/`, or `rust_ffi_runtime_facade.dart`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';

Future<void> showCommunitiesRelaysSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required VoidCallback onCommunityChanged,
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
      return CommunitiesRelaysSheet(
        facade: facade,
        onCommunityChanged: onCommunityChanged,
      );
    },
  );
}

class CommunitiesRelaysSheet extends StatefulWidget {
  const CommunitiesRelaysSheet({
    super.key,
    required this.facade,
    required this.onCommunityChanged,
  });

  final AppRuntimeFacade facade;
  final VoidCallback onCommunityChanged;

  @override
  State<CommunitiesRelaysSheet> createState() => _CommunitiesRelaysSheetState();
}

class _CommunitiesRelaysSheetState extends State<CommunitiesRelaysSheet> {
  final TextEditingController _inviteCodeController = TextEditingController();
  final TextEditingController _communityRelayController =
      TextEditingController(text: 'wss://kilifi.circular.example');
  final TextEditingController _publicRelayController = TextEditingController();

  CommunitySummaryModel? _closedPreview;
  String? _communityBanner;
  String? _communityTraceId;
  bool _communityIsError = false;

  String? _relayBanner;
  String? _relayTraceId;
  bool _relayIsError = false;

  @override
  void dispose() {
    _inviteCodeController.dispose();
    _communityRelayController.dispose();
    _publicRelayController.dispose();
    super.dispose();
  }

  void _previewInvite() {
    final String code = _inviteCodeController.text.trim();
    final CommunitySummaryModel preview =
        widget.facade.previewClosedCommunityByInvite(
      code.isEmpty ? 'KIMBO-KILIFI-2026' : code,
    );
    setState(() {
      _closedPreview = preview;
      _communityRelayController.text = preview.relayUrl;
      _communityBanner = null;
      _communityTraceId = null;
      _communityIsError = false;
    });
  }

  void _joinCommunity() {
    final CommunityOperationResult res = widget.facade.joinCommunityWithInvite(
      relayUrl: _communityRelayController.text.trim(),
      inviteCode: _inviteCodeController.text.trim(),
    );
    setState(() {
      if (res.success) {
        _closedPreview = res.community;
        _communityBanner = res.message;
        _communityTraceId = null;
        _communityIsError = false;
      } else {
        _communityBanner = res.errorCode != null
            ? '${res.message} (${res.errorCode})'
            : res.message;
        _communityTraceId = res.traceId;
        _communityIsError = true;
      }
    });
    if (res.success) {
      widget.onCommunityChanged();
    }
  }

  void _switchCommunity(String communityId) {
    final CommunityOperationResult res =
        widget.facade.switchActiveCommunity(communityId);
    setState(() {
      if (res.success) {
        _communityBanner = res.message;
        _communityTraceId = null;
        _communityIsError = false;
      } else {
        _communityBanner = res.errorCode != null
            ? '${res.message} (${res.errorCode})'
            : res.message;
        _communityTraceId = res.traceId;
        _communityIsError = true;
      }
    });
    if (res.success) {
      widget.onCommunityChanged();
    }
  }

  void _addPublicRelay() {
    final CommunityOperationResult res =
        widget.facade.addPublicRelay(_publicRelayController.text);
    setState(() {
      if (res.success) {
        _publicRelayController.clear();
        _relayBanner = res.message;
        _relayTraceId = null;
        _relayIsError = false;
      } else {
        _relayBanner = res.errorCode != null
            ? '${res.message} (${res.errorCode})'
            : res.message;
        _relayTraceId = res.traceId;
        _relayIsError = true;
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final double maxH = MediaQuery.of(context).size.height * 0.88;
    final List<CommunitySummaryModel> joined =
        widget.facade.loadJoinedCommunities();
    final CommunitySummaryModel active = widget.facade.loadActiveCommunity();
    final List<String> publicRelays = widget.facade.loadPublicRelays();

    return ConstrainedBox(
      key: const Key('communities_relays_sheet'),
      constraints: BoxConstraints(maxHeight: maxH),
      child: SingleChildScrollView(
        padding: EdgeInsets.fromLTRB(
          16,
          14,
          16,
          MediaQuery.of(context).viewInsets.bottom + 24,
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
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
                    color: BitcoinBabiesTokens.surfaceEspresso,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: const Icon(
                    Icons.hub_outlined,
                    size: 19,
                    color: BitcoinBabiesTokens.accentBitcoin,
                  ),
                ),
                const SizedBox(width: 10),
                const Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        'Communities & Relays',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                      Text(
                        'Multi-community switcher & NIP-70 Relay Firewall',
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
                  key: const Key('communities_sheet_close_btn'),
                  tooltip: 'Close',
                  icon: const Icon(Icons.close, size: 20),
                  onPressed: () => Navigator.of(context).pop(),
                ),
              ],
            ),
            const SizedBox(height: 14),

            // 1. Active Communities Section
            const Text(
              'JOINED COMMUNITIES',
              style: TextStyle(
                fontSize: 10.5,
                fontWeight: FontWeight.w800,
                letterSpacing: 0.7,
                color: BitcoinBabiesTokens.inkMuted,
              ),
            ),
            const SizedBox(height: 8),
            Column(
              key: const Key('communities_list_section'),
              children: joined.map((CommunitySummaryModel comm) {
                final bool isActive = comm.id == active.id;
                return Container(
                  key: Key('community_row_${comm.id}'),
                  margin: const EdgeInsets.only(bottom: 8),
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: isActive
                        ? BitcoinBabiesTokens.surfaceSunGold
                        : BitcoinBabiesTokens.surfacePaper,
                    borderRadius: BorderRadius.circular(18),
                  ),
                  child: Row(
                    children: <Widget>[
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              comm.name,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 14,
                                fontWeight: FontWeight.w800,
                                color: BitcoinBabiesTokens.inkPrimary,
                              ),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              comm.displayDomainLabel,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w700,
                                color: BitcoinBabiesTokens.inkSecondary,
                              ),
                            ),
                            Directionality(
                              textDirection: TextDirection.ltr,
                              child: Text(
                                comm.relayUrl,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 11,
                                  fontFamily: 'monospace',
                                  color: BitcoinBabiesTokens.inkMuted,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(width: 8),
                      if (isActive)
                        Container(
                          key: Key('active_community_badge_${comm.id}'),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 10,
                            vertical: 5,
                          ),
                          decoration: BoxDecoration(
                            color: BitcoinBabiesTokens.surfaceEspresso,
                            borderRadius: BorderRadius.circular(999),
                          ),
                          child: const Text(
                            'Active',
                            style: TextStyle(
                              fontSize: 11.5,
                              fontWeight: FontWeight.w800,
                              color: BitcoinBabiesTokens.accentBitcoin,
                            ),
                          ),
                        )
                      else
                        FilledButton(
                          key: Key('switch_community_${comm.id}'),
                          onPressed: () => _switchCommunity(comm.id),
                          style: FilledButton.styleFrom(
                            minimumSize: const Size(44, 34),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 6,
                            ),
                          ),
                          child: const Text('Switch'),
                        ),
                    ],
                  ),
                );
              }).toList(),
            ),
            const SizedBox(height: 10),

            // 2. Join Closed Community via Invite Code
            Container(
              key: const Key('join_community_section'),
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
                  Row(
                    children: <Widget>[
                      Image.asset(
                        'assets/stickers/welcome_village.png',
                        width: 44,
                        height: 44,
                        fit: BoxFit.contain,
                        semanticLabel: 'Join Community',
                      ),
                      const SizedBox(width: 10),
                      const Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              'Join Community via Invite Code',
                              style: TextStyle(
                                fontSize: 14,
                                fontWeight: FontWeight.w800,
                                color: BitcoinBabiesTokens.inkPrimary,
                              ),
                            ),
                            Text(
                              '7-field non-PII preview · NIP-42 invite auth',
                              style: TextStyle(
                                fontSize: 11.5,
                                color: BitcoinBabiesTokens.inkSecondary,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    key: const Key('community_invite_code_input'),
                    controller: _inviteCodeController,
                    autocorrect: false,
                    enableSuggestions: false,
                    decoration: InputDecoration(
                      labelText: 'Invite Code',
                      hintText: widget.facade.supportsDemoBackupUnlock
                          ? 'Demo code: KIMBO-KILIFI-2026'
                          : 'Paste closed community invite code',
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
                  TextField(
                    key: const Key('community_relay_url_input'),
                    controller: _communityRelayController,
                    autocorrect: false,
                    enableSuggestions: false,
                    decoration: InputDecoration(
                      labelText: 'Community Relay (wss://)',
                      isDense: true,
                      filled: true,
                      fillColor: BitcoinBabiesTokens.surfaceCardWhite,
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(12),
                        borderSide: BorderSide.none,
                      ),
                    ),
                  ),
                  const SizedBox(height: 10),
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: OutlinedButton(
                          key: const Key('community_preview_invite_btn'),
                          onPressed: _previewInvite,
                          style: OutlinedButton.styleFrom(
                            minimumSize: const Size(44, 38),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 10,
                              vertical: 6,
                            ),
                          ),
                          child: const Text(
                            'Preview Invite',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: FilledButton(
                          key: const Key('community_join_btn'),
                          onPressed: _joinCommunity,
                          style: FilledButton.styleFrom(
                            minimumSize: const Size(44, 38),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 10,
                              vertical: 6,
                            ),
                          ),
                          child: const Text(
                            'Join Community',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                      ),
                    ],
                  ),
                  if (_closedPreview != null) ...<Widget>[
                    const SizedBox(height: 10),
                    Container(
                      key: const Key('community_closed_preview_card'),
                      width: double.infinity,
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: BitcoinBabiesTokens.surfaceCardWhite,
                        borderRadius: BorderRadius.circular(16),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          const Text(
                            'CLOSED COMMUNITY PREVIEW (7 NON-PII FIELDS)',
                            style: TextStyle(
                              fontSize: 10,
                              fontWeight: FontWeight.w800,
                              letterSpacing: 0.6,
                              color: BitcoinBabiesTokens.accentBitcoin,
                            ),
                          ),
                          const SizedBox(height: 4),
                          Text(
                            _closedPreview!.name,
                            style: const TextStyle(
                              fontSize: 14,
                              fontWeight: FontWeight.w800,
                              color: BitcoinBabiesTokens.inkPrimary,
                            ),
                          ),
                          const SizedBox(height: 3),
                          Text(
                            _closedPreview!.welcomeSummary,
                            style: const TextStyle(
                              fontSize: 12,
                              color: BitcoinBabiesTokens.inkSecondary,
                            ),
                          ),
                          const SizedBox(height: 6),
                          Wrap(
                            spacing: 6,
                            runSpacing: 4,
                            children: <Widget>[
                              _miniChip(
                                '~${_closedPreview!.approxMemberCount} members',
                              ),
                              _miniChip(
                                '${_closedPreview!.verifiedMerchantCount} merchants',
                              ),
                              _miniChip(_closedPreview!.localCurrency),
                              _miniChip(_closedPreview!.displayDomainLabel),
                              _miniChip('NIP-42 + NIP-70'),
                            ],
                          ),
                        ],
                      ),
                    ),
                  ],
                  if (_communityBanner != null) ...<Widget>[
                    const SizedBox(height: 10),
                    Container(
                      key: _communityIsError
                          ? const Key('community_error_banner')
                          : const Key('community_success_banner'),
                      width: double.infinity,
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: _communityIsError
                            ? BitcoinBabiesTokens.statusDangerTint
                            : BitcoinBabiesTokens.statusPositiveTint,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            _communityBanner!,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w700,
                              color: _communityIsError
                                  ? BitcoinBabiesTokens.statusDanger
                                  : BitcoinBabiesTokens.statusPositive,
                            ),
                          ),
                          if (_communityIsError &&
                              _communityTraceId != null &&
                              _communityTraceId!.isNotEmpty) ...<Widget>[
                            const SizedBox(height: 4),
                            Directionality(
                              textDirection: TextDirection.ltr,
                              child: Text(
                                'trace_id: ${_communityTraceId!}',
                                key: const Key('community_error_trace_id'),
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
                  ],
                ],
              ),
            ),
            const SizedBox(height: 14),

            // 3. Relays & Sync Section (nostr_relay_sync.png)
            Container(
              key: const Key('relays_sync_section'),
              width: double.infinity,
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.surfacePaper,
                borderRadius: BorderRadius.circular(
                  BitcoinBabiesTokens.cardRadius,
                ),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Row(
                    children: <Widget>[
                      Image.asset(
                        'assets/stickers/nostr_relay_sync.png',
                        width: 44,
                        height: 44,
                        fit: BoxFit.contain,
                        semanticLabel: 'Relays and Sync',
                      ),
                      const SizedBox(width: 10),
                      const Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              'Relays & Sync',
                              style: TextStyle(
                                fontSize: 14,
                                fontWeight: FontWeight.w800,
                                color: BitcoinBabiesTokens.inkPrimary,
                              ),
                            ),
                            Text(
                              'Strict separation between Community & Public relays',
                              style: TextStyle(
                                fontSize: 11.5,
                                color: BitcoinBabiesTokens.inkSecondary,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),

                  // Locked Private Community Relay
                  Container(
                    key: const Key('locked_community_relay_card'),
                    width: double.infinity,
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: BitcoinBabiesTokens.surfaceCardWhite,
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: Row(
                      children: <Widget>[
                        const Icon(
                          Icons.lock_outline,
                          size: 18,
                          color: BitcoinBabiesTokens.statusPositive,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              const Text(
                                'Community Relay · NIP-42 + NIP-70 Locked',
                                style: TextStyle(
                                  fontSize: 11.5,
                                  fontWeight: FontWeight.w800,
                                  color: BitcoinBabiesTokens.statusPositive,
                                ),
                              ),
                              Directionality(
                                textDirection: TextDirection.ltr,
                                child: Text(
                                  active.relayUrl,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 12,
                                    fontFamily: 'monospace',
                                    color: BitcoinBabiesTokens.inkPrimary,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 12),

                  const Text(
                    'INTERNATIONAL PUBLIC RELAYS (WSS:// ONLY)',
                    style: TextStyle(
                      fontSize: 10.5,
                      fontWeight: FontWeight.w800,
                      letterSpacing: 0.6,
                      color: BitcoinBabiesTokens.inkMuted,
                    ),
                  ),
                  const SizedBox(height: 6),
                  ...publicRelays.asMap().entries.map(
                    (MapEntry<int, String> entry) {
                      return Container(
                        margin: const EdgeInsets.only(bottom: 6),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 10,
                          vertical: 6,
                        ),
                        decoration: BoxDecoration(
                          color: BitcoinBabiesTokens.surfaceCardWhite,
                          borderRadius: BorderRadius.circular(12),
                        ),
                        child: Row(
                          children: <Widget>[
                            const Icon(
                              Icons.public_outlined,
                              size: 16,
                              color: BitcoinBabiesTokens.inkSecondary,
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: Directionality(
                                textDirection: TextDirection.ltr,
                                child: Text(
                                  entry.value,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 12,
                                    fontFamily: 'monospace',
                                    color: BitcoinBabiesTokens.inkPrimary,
                                  ),
                                ),
                              ),
                            ),
                            IconButton(
                              key: Key('remove_public_relay_${entry.key}'),
                              tooltip: 'Remove relay',
                              constraints: const BoxConstraints(
                                minWidth: 32,
                                minHeight: 32,
                              ),
                              padding: EdgeInsets.zero,
                              icon: const Icon(
                                Icons.delete_outline,
                                size: 17,
                                color: BitcoinBabiesTokens.inkMuted,
                              ),
                              onPressed: () {
                                setState(() {
                                  widget.facade.removePublicRelay(entry.value);
                                });
                              },
                            ),
                          ],
                        ),
                      );
                    },
                  ),
                  const SizedBox(height: 8),
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: TextField(
                          key: const Key('public_relay_url_input'),
                          controller: _publicRelayController,
                          autocorrect: false,
                          enableSuggestions: false,
                          decoration: InputDecoration(
                            hintText: 'wss://relay.example.org',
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
                        key: const Key('add_public_relay_btn'),
                        onPressed: _addPublicRelay,
                        style: FilledButton.styleFrom(
                          minimumSize: const Size(44, 40),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 8,
                          ),
                        ),
                        child: const Text('Add'),
                      ),
                    ],
                  ),
                  if (_relayBanner != null) ...<Widget>[
                    const SizedBox(height: 8),
                    Container(
                      key: _relayIsError
                          ? const Key('relay_error_banner')
                          : const Key('relay_success_banner'),
                      width: double.infinity,
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: _relayIsError
                            ? BitcoinBabiesTokens.statusDangerTint
                            : BitcoinBabiesTokens.statusPositiveTint,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            _relayBanner!,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w700,
                              color: _relayIsError
                                  ? BitcoinBabiesTokens.statusDanger
                                  : BitcoinBabiesTokens.statusPositive,
                            ),
                          ),
                          if (_relayIsError &&
                              _relayTraceId != null &&
                              _relayTraceId!.isNotEmpty) ...<Widget>[
                            const SizedBox(height: 4),
                            Directionality(
                              textDirection: TextDirection.ltr,
                              child: Text(
                                'trace_id: ${_relayTraceId!}',
                                key: const Key('relay_error_trace_id'),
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
                  ],
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _miniChip(String text) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: BitcoinBabiesTokens.surfacePaper,
        borderRadius: BorderRadius.circular(999),
      ),
      child: Text(
        text,
        style: const TextStyle(
          fontSize: 10.5,
          fontWeight: FontWeight.w700,
          color: BitcoinBabiesTokens.inkSecondary,
        ),
      ),
    );
  }
}
