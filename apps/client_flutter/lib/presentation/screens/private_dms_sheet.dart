/// Interactive NIP-17 Encrypted Private DMs Bottom Sheet.
///
/// Features:
/// - Prominent `NIP-17 Gift-Wrapped · E2EE · NIP-04 Blocked` badge
/// - Peer selector (or locked/pre-selected to target peer when opened from `PublicProfileSheet`)
/// - Conversation bubbles + message compose box + LTR monospace `trace_id:` error banner
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `lib/core/security/`, or `rust_ffi_runtime_facade.dart`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';

Future<void> showPrivateDmsSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required VoidCallback onMessageSent,
  String? initialPeerPubkey,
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
      return PrivateDmsSheet(
        facade: facade,
        onMessageSent: onMessageSent,
        initialPeerPubkey: initialPeerPubkey,
      );
    },
  );
}

class PrivateDmsSheet extends StatefulWidget {
  const PrivateDmsSheet({
    super.key,
    required this.facade,
    required this.onMessageSent,
    this.initialPeerPubkey,
  });

  final AppRuntimeFacade facade;
  final VoidCallback onMessageSent;
  final String? initialPeerPubkey;

  @override
  State<PrivateDmsSheet> createState() => _PrivateDmsSheetState();
}

class _PrivateDmsSheetState extends State<PrivateDmsSheet> {
  final TextEditingController _messageController = TextEditingController();
  String? _selectedPeerPubkey;
  String? _error;
  String? _errorTraceId;

  @override
  void initState() {
    super.initState();
    _selectedPeerPubkey = widget.initialPeerPubkey;
    if (_selectedPeerPubkey == null) {
      final List<UserProfileModel> peers = _availablePeers();
      if (peers.isNotEmpty) {
        _selectedPeerPubkey = peers.first.pubkey;
      }
    }
  }

  @override
  void dispose() {
    _messageController.dispose();
    super.dispose();
  }

  List<UserProfileModel> _availablePeers() {
    final UserProfileModel ownPersonal =
        widget.facade.loadOwnProfile(isShop: false);
    return widget.facade
        .loadKnownProfiles()
        .where((UserProfileModel p) => p.pubkey != ownPersonal.pubkey)
        .toList();
  }

  void _sendMessage() {
    final String? peerKey = _selectedPeerPubkey;
    if (peerKey == null || peerKey.isEmpty) {
      setState(() {
        _error = 'Select a community neighbor or merchant first.';
        _errorTraceId = null;
      });
      return;
    }
    final DmOperationResult res = widget.facade.sendPrivateDm(
      recipientPubkey: peerKey,
      content: _messageController.text,
      protocol: 'nip17',
    );
    if (res.success) {
      _messageController.clear();
      setState(() {
        _error = null;
        _errorTraceId = null;
      });
      widget.onMessageSent();
      return;
    }
    setState(() {
      _error = res.errorCode != null
          ? '${res.message} (${res.errorCode})'
          : res.message;
      _errorTraceId = res.traceId;
    });
  }

  @override
  Widget build(BuildContext context) {
    final double maxH = MediaQuery.of(context).size.height * 0.88;
    final List<UserProfileModel> peers = _availablePeers();
    final UserProfileModel? selectedPeer = _selectedPeerPubkey != null
        ? widget.facade.loadPublicProfile(_selectedPeerPubkey!)
        : null;
    final List<PrivateDmMessage> messages = _selectedPeerPubkey != null
        ? widget.facade.loadPrivateDms(peerPubkey: _selectedPeerPubkey)
        : const <PrivateDmMessage>[];

    return ConstrainedBox(
      key: const Key('private_dms_sheet'),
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
                    Icons.lock_outline,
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
                        'Private Messages',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                      Text(
                        'End-to-end encrypted on your device',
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
                  key: const Key('private_dms_close_btn'),
                  tooltip: 'Close',
                  icon: const Icon(Icons.close, size: 20),
                  onPressed: () => Navigator.of(context).pop(),
                ),
              ],
            ),
            const SizedBox(height: 10),

            // Security Protocol Pill
            Container(
              key: const Key('dm_nip17_badge'),
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.statusPositiveTint,
                borderRadius: BorderRadius.circular(999),
              ),
              child: const Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Icon(
                    Icons.verified_user_outlined,
                    size: 14,
                    color: BitcoinBabiesTokens.statusPositive,
                  ),
                  SizedBox(width: 6),
                  Flexible(
                    child: Text(
                      'NIP-17 Gift-Wrapped · E2EE · NIP-04 Blocked',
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
            const SizedBox(height: 12),

            // Peer Header (locked when opened from a specific profile) or Peer Picker
            if (widget.initialPeerPubkey != null)
              Container(
                key: const Key('dm_selected_peer_card'),
                width: double.infinity,
                padding: const EdgeInsets.all(11),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.surfacePaper,
                  borderRadius: BorderRadius.circular(14),
                ),
                child: Row(
                  children: <Widget>[
                    CircleAvatar(
                      radius: 17,
                      backgroundColor: BitcoinBabiesTokens.surfaceSunGold,
                      child: Text(
                        selectedPeer?.initials ?? 'NB',
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.surfaceEspresso,
                        ),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            selectedPeer?.displayName ?? 'Community Member',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 13.5,
                              fontWeight: FontWeight.w800,
                              color: BitcoinBabiesTokens.inkPrimary,
                            ),
                          ),
                          if (selectedPeer?.roleBadge != null)
                            Text(
                              selectedPeer!.roleBadge,
                              style: const TextStyle(
                                fontSize: 11,
                                color: BitcoinBabiesTokens.inkSecondary,
                              ),
                            ),
                        ],
                      ),
                    ),
                  ],
                ),
              )
            else ...<Widget>[
              const Text(
                'RECIPIENT',
                style: TextStyle(
                  fontSize: 10.5,
                  fontWeight: FontWeight.w800,
                  letterSpacing: 0.7,
                  color: BitcoinBabiesTokens.inkMuted,
                ),
              ),
              const SizedBox(height: 6),
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Row(
                  children: peers.map((UserProfileModel peer) {
                    final bool selected = peer.pubkey == _selectedPeerPubkey;
                    return Padding(
                      padding: const EdgeInsetsDirectional.only(end: 6),
                      child: ChoiceChip(
                        key: Key('dm_peer_chip_${peer.pubkey}'),
                        label: Text(
                          peer.displayName,
                          style: const TextStyle(fontSize: 11.5),
                        ),
                        selected: selected,
                        selectedColor: BitcoinBabiesTokens.surfaceSunGold,
                        backgroundColor: BitcoinBabiesTokens.surfacePaper,
                        side: BorderSide.none,
                        onSelected: (_) => setState(() {
                          _selectedPeerPubkey = peer.pubkey;
                          _error = null;
                          _errorTraceId = null;
                        }),
                      ),
                    );
                  }).toList(),
                ),
              ),
            ],
            const SizedBox(height: 12),

            // Message Thread Container
            Container(
              key: const Key('dm_message_list'),
              width: double.infinity,
              constraints: const BoxConstraints(minHeight: 110),
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.surfaceEditorialTint,
                borderRadius: BorderRadius.circular(18),
              ),
              child: messages.isEmpty
                  ? Center(
                      child: Padding(
                        padding: const EdgeInsets.symmetric(vertical: 16),
                        child: Text(
                          'Start an encrypted NIP-17 chat with ${selectedPeer?.displayName ?? 'this neighbor'}.',
                          textAlign: TextAlign.center,
                          style: const TextStyle(
                            fontSize: 12.5,
                            color: BitcoinBabiesTokens.inkSecondary,
                          ),
                        ),
                      ),
                    )
                  : Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: messages.map((PrivateDmMessage msg) {
                        return Align(
                          alignment: msg.isOutgoing
                              ? AlignmentDirectional.centerEnd
                              : AlignmentDirectional.centerStart,
                          child: Container(
                            key: Key('dm_bubble_${msg.id}'),
                            margin: const EdgeInsets.only(bottom: 8),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 9,
                            ),
                            constraints: const BoxConstraints(maxWidth: 260),
                            decoration: BoxDecoration(
                              color: msg.isOutgoing
                                  ? BitcoinBabiesTokens.surfaceEspresso
                                  : BitcoinBabiesTokens.surfacePaper,
                              borderRadius: BorderRadius.circular(16),
                            ),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Text(
                                  msg.body,
                                  style: TextStyle(
                                    fontSize: 13,
                                    color: msg.isOutgoing
                                        ? const Color(0xFFFFFFFF)
                                        : BitcoinBabiesTokens.inkPrimary,
                                  ),
                                ),
                                const SizedBox(height: 4),
                                Text(
                                  '${msg.timestampLabel} · ${msg.protocolLabel}',
                                  style: TextStyle(
                                    fontSize: 10,
                                    color: msg.isOutgoing
                                        ? BitcoinBabiesTokens.inkOnEspressoMuted
                                        : BitcoinBabiesTokens.inkMuted,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        );
                      }).toList(),
                    ),
            ),

            if (_error != null) ...<Widget>[
              const SizedBox(height: 10),
              Container(
                key: const Key('dm_error_banner'),
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.statusDangerTint,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      _error!,
                      style: const TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w700,
                        color: BitcoinBabiesTokens.statusDanger,
                      ),
                    ),
                    if (_errorTraceId != null &&
                        _errorTraceId!.isNotEmpty) ...<Widget>[
                      const SizedBox(height: 4),
                      Directionality(
                        textDirection: TextDirection.ltr,
                        child: Text(
                          'trace_id: ${_errorTraceId!}',
                          key: const Key('dm_error_trace_id'),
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
            const SizedBox(height: 12),

            // Message Compose Bar
            Row(
              children: <Widget>[
                Expanded(
                  child: TextField(
                    key: const Key('dm_message_input'),
                    controller: _messageController,
                    textInputAction: TextInputAction.send,
                    onSubmitted: (_) => _sendMessage(),
                    decoration: InputDecoration(
                      hintText: 'Write an encrypted NIP-17 message…',
                      isDense: true,
                      filled: true,
                      fillColor: BitcoinBabiesTokens.surfacePaper,
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(14),
                        borderSide: BorderSide.none,
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                FilledButton(
                  key: const Key('dm_send_btn'),
                  onPressed: _sendMessage,
                  style: FilledButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    padding: const EdgeInsets.symmetric(horizontal: 14),
                  ),
                  child: const Icon(Icons.send_outlined, size: 18),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
