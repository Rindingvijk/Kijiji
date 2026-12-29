/// Interactive Private Direct Messages Expandable Sheet.
///
/// Features:
/// - Slide-to-full-screen `DraggableScrollableSheet` (`0.82 -> 1.0`, smooth `28px -> 0px` top corner radius)
/// - Per-screen `FLAG_SECURE` via `ScreenSecurityController` (`acquireSensitiveLock` on open, `releaseSensitiveLock` on dispose)
/// - Clean 2-stage flow: searchable `New Chat` contact picker -> decluttered peer chat header with tappable peer profile
/// - Tight dynamic message bubbles, clean clock times only, and centered calendar-day dividers
/// - Composer bar with compact `⚡` Payment Request button (`dm_payment_request_btn`) opening direct invoice request flow
/// - Full anti-spoofing `ParsedDmPaymentRequest` cards (`SEC-FT2-01`: verified BOLT11 HRP sats + mismatch warning + locked Pay Now)
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `lib/core/security/`,
/// or `rust_ffi_runtime_facade.dart` imports.

import 'dart:math' as math;
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';
import 'bitcoin_amount_sheet.dart';

typedef DmPaymentRequestHandler = Future<WalletOperationResult?> Function({
  required String invoice,
  required int verifiedAmountSats,
  required String peerDisplayName,
  String? note,
});

Future<void> showPrivateDmsSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  String? initialPeerPubkey,
  MarketProductItem? initialProductContext,
  required VoidCallback onMessageSent,
  VoidCallback? onThreadRead,
  VoidCallback? onOpenBackupKit,
  DmPaymentRequestHandler? onPayPaymentRequest,
  ValueChanged<String>? onOpenPeerProfile,
  ScreenSecurityController? screenSecurity,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return PrivateDmsSheet(
        facade: facade,
        initialPeerPubkey: initialPeerPubkey,
        initialProductContext: initialProductContext,
        onMessageSent: onMessageSent,
        onThreadRead: onThreadRead,
        onOpenBackupKit: onOpenBackupKit,
        onPayPaymentRequest: onPayPaymentRequest,
        onOpenPeerProfile: onOpenPeerProfile,
        screenSecurity: screenSecurity,
      );
    },
  );
}

class PrivateDmsSheet extends StatefulWidget {
  const PrivateDmsSheet({
    super.key,
    required this.facade,
    this.initialPeerPubkey,
    this.initialProductContext,
    required this.onMessageSent,
    this.onThreadRead,
    this.onOpenBackupKit,
    this.onPayPaymentRequest,
    this.onOpenPeerProfile,
    this.screenSecurity,
  });

  final AppRuntimeFacade facade;
  final String? initialPeerPubkey;
  final MarketProductItem? initialProductContext;
  final VoidCallback onMessageSent;
  final VoidCallback? onThreadRead;
  final VoidCallback? onOpenBackupKit;
  final DmPaymentRequestHandler? onPayPaymentRequest;
  final ValueChanged<String>? onOpenPeerProfile;
  final ScreenSecurityController? screenSecurity;

  @override
  State<PrivateDmsSheet> createState() => _PrivateDmsSheetState();
}

class _PrivateDmsSheetState extends State<PrivateDmsSheet> {
  static const double _kInitialExtent = 0.82;
  static const double _kMinExtent = 0.50;
  static const double _kMaxExtent = 1.0;

  final DraggableScrollableController _sheetController =
      DraggableScrollableController();
  final ScrollController _messagesScrollController = ScrollController();
  final TextEditingController _messageController = TextEditingController();
  final TextEditingController _contactSearchController =
      TextEditingController();

  double _sheetExtent = _kInitialExtent;
  String? _selectedPeerPubkey;
  late bool _openedViaPicker;
  String _contactQuery = '';
  String? _errorMessage;
  String? _errorTraceId;
  String? _payingMessageId;
  final Set<String> _paidMessageIds = <String>{};
  List<CommunityMemberEntry> _directoryMembers = const <CommunityMemberEntry>[];
  ScreenSecurityController? _activeScreenSecurity;

  Future<void> _loadMemberDirectory() async {
    try {
      final CommunityMemberDirectoryResult res =
          await widget.facade.loadCommunityMemberDirectory();
      if (!mounted || !res.success) return;
      setState(() {
        _directoryMembers = res.members;
      });
    } on Object {
      // Non-fatal; locally cached profiles remain available.
    }
  }

  @override
  void initState() {
    super.initState();
    final String? initial = widget.initialPeerPubkey?.trim();
    _selectedPeerPubkey =
        (initial != null && initial.isNotEmpty) ? initial : null;
    _openedViaPicker = _selectedPeerPubkey == null;
    if (_selectedPeerPubkey != null) {
      widget.facade.markChatThreadRead(_selectedPeerPubkey!);
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) widget.onThreadRead?.call();
      });
    }
    if (widget.initialProductContext != null &&
        _messageController.text.isEmpty) {
      final String safeTitle = widget.initialProductContext!.name
          .replaceAll(
            RegExp(
              r'[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]',
            ),
            '',
          )
          .trim();
      _messageController.text = safeTitle.isNotEmpty
          ? 'Hi! Is "$safeTitle" still available?'
          : 'Hi! Is this item still available?';
    }
    _sheetController.addListener(_onSheetExtentChanged);
    _activeScreenSecurity =
        widget.screenSecurity ??
        ScreenSecurityScope.readOf(context) ??
        ScreenSecurityController.shared;
    _activeScreenSecurity!.acquireSensitiveLock().ignore();
    _loadMemberDirectory();
  }

  @override
  void didUpdateWidget(covariant PrivateDmsSheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.screenSecurity, widget.screenSecurity)) {
      final ScreenSecurityController? previous = _activeScreenSecurity;
      final ScreenSecurityController next =
          widget.screenSecurity ??
          ScreenSecurityScope.readOf(context) ??
          ScreenSecurityController.shared;
      _activeScreenSecurity = next;
      if (!identical(previous, next)) {
        next.acquireSensitiveLock().ignore();
        previous?.releaseSensitiveLock().ignore();
      }
    }
  }

  void _onSheetExtentChanged() {
    if (!mounted || !_sheetController.isAttached) return;
    final double next = _sheetController.size.clamp(_kMinExtent, _kMaxExtent);
    if ((next - _sheetExtent).abs() > 0.004) {
      setState(() => _sheetExtent = next);
    }
  }

  @override
  void dispose() {
    _sheetController.removeListener(_onSheetExtentChanged);
    _sheetController.dispose();
    _messagesScrollController.dispose();
    _activeScreenSecurity?.releaseSensitiveLock().ignore();
    _activeScreenSecurity = null;
    _messageController.dispose();
    _contactSearchController.dispose();
    super.dispose();
  }

  static String _initialsForName(String name) {
    final List<String> parts = name
        .trim()
        .split(RegExp(r'\s+'))
        .where((String p) => p.isNotEmpty)
        .toList();
    if (parts.isEmpty) return 'KJ';
    if (parts.length == 1) {
      final String word = parts.first;
      return word.length >= 2
          ? word.substring(0, 2).toUpperCase()
          : word.toUpperCase();
    }
    return '${parts.first[0]}${parts[1][0]}'.toUpperCase();
  }

  static String? _cleanRoleSubtitle(UserProfileModel peer) {
    final String role = peer.roleBadge.trim();
    if (role.isEmpty) return null;
    final String lower = role.toLowerCase();
    if (lower.contains('encrypted') || lower.contains('nip-17')) {
      return null;
    }
    return role;
  }

  static String _cleanDmTimeLabel(PrivateDmMessage msg) {
    if (msg.createdAtUnix != null && msg.createdAtUnix! > 0) {
      return formatDmClockTime(msg.createdAtUnix!);
    }
    final String raw = msg.timestampLabel.trim();
    if (raw.startsWith('Unix ')) {
      final int? parsed = int.tryParse(raw.substring(5).trim());
      if (parsed != null && parsed > 0) {
        return formatDmClockTime(parsed);
      }
      return 'Now';
    }
    return raw.isEmpty ? 'Now' : raw;
  }

  static String? _calendarDayKey(int? createdAtUnix) {
    if (createdAtUnix == null || createdAtUnix <= 0) return null;
    final DateTime dt =
        DateTime.fromMillisecondsSinceEpoch(createdAtUnix * 1000);
    return '${dt.year}-${dt.month}-${dt.day}';
  }

  List<UserProfileModel> _loadSelectablePeers() {
    final Set<String> ownPubkeys = <String>{};
    try {
      final String personalPk =
          widget.facade.loadOwnProfile(isShop: false).pubkey.trim();
      if (personalPk.isNotEmpty) ownPubkeys.add(personalPk);
    } on StateError {
      // Unauthenticated web surface fallback.
    }
    try {
      final String shopPk =
          widget.facade.loadOwnProfile(isShop: true).pubkey.trim();
      if (shopPk.isNotEmpty) ownPubkeys.add(shopPk);
    } on StateError {
      // No shop profile.
    }

    final Map<String, UserProfileModel> byPubkey = <String, UserProfileModel>{};
    for (final UserProfileModel p in widget.facade.loadKnownProfiles()) {
      final String pk = p.pubkey.trim();
      if (pk.isEmpty || ownPubkeys.contains(pk)) continue;
      byPubkey[pk] = p;
    }
    for (final CommunityMemberEntry m in _directoryMembers) {
      final String pk = m.pubkey.trim();
      if (pk.isEmpty || ownPubkeys.contains(pk) || byPubkey.containsKey(pk)) {
        continue;
      }
      byPubkey[pk] = UserProfileModel(
        pubkey: pk,
        isShopProfile: false,
        displayName: m.displayName,
        handle: m.handle,
        pictureUrl: m.pictureUrl,
        lud16: m.lud16,
        isVerifiedMerchant: m.isVerifiedMerchant,
        isCommunitySteward: m.isCommunitySteward,
        roleBadge: m.isVerifiedMerchant
            ? 'Verified Merchant'
            : (m.isCommunitySteward ? 'Community Steward' : 'Neighbor'),
      );
    }
    for (final PrivateDmMessage dm in widget.facade.loadPrivateDms()) {
      final String pk = dm.peerPubkey.trim();
      if (pk.isEmpty || ownPubkeys.contains(pk) || byPubkey.containsKey(pk)) {
        continue;
      }
      byPubkey[pk] = UserProfileModel(
        pubkey: pk,
        isShopProfile: false,
        displayName: dm.peerName,
        pictureUrl: dm.peerPictureUrl,
      );
    }
    final List<UserProfileModel> allPeers = byPubkey.values.toList();
    if (widget.facade.isActiveMemberTourist) {
      return allPeers
          .where(widget.facade.isAuthoritativeMerchantOrSteward)
          .toList();
    }
    return allPeers;
  }

  UserProfileModel? _resolveSelectedPeer(List<UserProfileModel> peers) {
    final String? targetPk = _selectedPeerPubkey;
    if (targetPk == null || targetPk.isEmpty) return null;
    for (final UserProfileModel p in peers) {
      if (p.pubkey == targetPk) return p;
    }
    final UserProfileModel? fetched = widget.facade.loadPublicProfile(targetPk);
    if (fetched != null) return fetched;
    final List<PrivateDmMessage> thread =
        widget.facade.loadPrivateDms(peerPubkey: targetPk);
    if (thread.isNotEmpty) {
      return UserProfileModel(
        pubkey: targetPk,
        isShopProfile: false,
        displayName: thread.last.peerName,
        pictureUrl: thread.last.peerPictureUrl,
      );
    }
    return UserProfileModel(
      pubkey: targetPk,
      isShopProfile: false,
      displayName: targetPk.length > 12 ? '${targetPk.substring(0, 12)}…' : targetPk,
    );
  }

  void _handleClose() {
    final NavigatorState nav = Navigator.of(context);
    if (nav.canPop()) {
      nav.pop();
    }
  }

  void _handleOpenPeerProfile(String peerPubkey) {
    final ValueChanged<String>? callback = widget.onOpenPeerProfile;
    if (callback == null) return;
    final NavigatorState nav = Navigator.of(context);
    if (nav.canPop()) {
      nav.pop();
    }
    callback(peerPubkey);
  }

  void _sendMessage() {
    final String? peer = _selectedPeerPubkey;
    if (peer == null || peer.isEmpty) {
      setState(() {
        _errorMessage = 'Choose a recipient first.';
        _errorTraceId = null;
      });
      return;
    }
    final DmOperationResult res = widget.facade.sendPrivateDm(
      recipientPubkey: peer,
      content: _messageController.text,
      protocol: 'nip17',
    );
    setState(() {
      if (res.success) {
        _messageController.clear();
        _errorMessage = null;
        _errorTraceId = null;
      } else {
        _errorMessage = res.errorCode != null
            ? '${res.message} (${res.errorCode})'
            : res.message;
        _errorTraceId = res.traceId;
      }
    });
    if (res.success) {
      widget.facade.markChatThreadRead(peer);
      widget.onMessageSent();
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted && _messagesScrollController.hasClients) {
          _messagesScrollController.jumpTo(0.0);
        }
      });
    }
  }

  Future<void> _openPaymentRequestComposer(UserProfileModel peer) async {
    final WalletOperationResult? result = await showBitcoinAmountSheet(
      context: context,
      mode: BitcoinAmountSheetMode.receive,
      facade: widget.facade,
      snapshot: widget.facade.loadHomeSnapshot(),
      startInReceiveAmountKeypad: true,
      directDmRequestPeerPubkey: peer.pubkey,
      directDmRequestPeerName: peer.displayName,
      screenSecurity: widget.screenSecurity,
      onStateChanged: () {
        if (!mounted) return;
        setState(() {});
        widget.onMessageSent();
      },
      onOpenBackupKit: widget.onOpenBackupKit,
    );
    if (!mounted) return;
    if (result != null && result.success) {
      setState(() {
        _errorMessage = null;
        _errorTraceId = null;
      });
    }
  }

  Future<void> _handlePayRequest({
    required PrivateDmMessage msg,
    required ParsedDmPaymentRequest request,
    required String peerDisplayName,
  }) async {
    if (_payingMessageId != null) return;
    setState(() {
      _payingMessageId = msg.id;
      _errorMessage = null;
      _errorTraceId = null;
    });

    try {
      WalletOperationResult? result;
      if (widget.onPayPaymentRequest != null) {
        result = await widget.onPayPaymentRequest!(
          invoice: request.normalizedInvoice,
          verifiedAmountSats: request.verifiedAmountSats,
          peerDisplayName: peerDisplayName,
          note: request.sanitizedNote,
        );
      } else {
        result = await showBitcoinAmountSheet(
          context: context,
          mode: BitcoinAmountSheetMode.send,
          facade: widget.facade,
          snapshot: widget.facade.loadHomeSnapshot(),
          recipientTarget: request.normalizedInvoice,
          recipientDisplayName: peerDisplayName,
          itemTitle: request.sanitizedNote,
          initialAmountSats: request.verifiedAmountSats,
          lockAmountToInvoice: true,
          screenSecurity: widget.screenSecurity,
          onStateChanged: widget.onMessageSent,
          onOpenBackupKit: widget.onOpenBackupKit,
        );
      }

      if (!mounted) return;
      if (result != null && result.success) {
        setState(() {
          _paidMessageIds.add(msg.id);
          _errorMessage = null;
          _errorTraceId = null;
        });
        widget.onMessageSent();
      } else if (result != null && !result.success) {
        setState(() {
          _errorMessage = result!.message;
          _errorTraceId = result.traceId;
        });
      }
    } finally {
      if (mounted) {
        setState(() => _payingMessageId = null);
      }
    }
  }

  Widget _buildPeerAvatar({
    required String displayName,
    Uint8List? pictureBytes,
    String? pictureUrl,
    double size = 38,
  }) {
    final Widget fallback = Center(
      child: Text(
        _initialsForName(displayName),
        style: TextStyle(
          fontSize: size * 0.36,
          fontWeight: FontWeight.w800,
          color: KijijiTokens.inkPrimary,
        ),
      ),
    );

    final String? pinnedPictureUrl =
        AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
      pictureUrl,
      allowedBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
    );
    Widget content = fallback;
    if (pictureBytes != null && pictureBytes.isNotEmpty) {
      content = Image.memory(
        pictureBytes,
        width: size,
        height: size,
        fit: BoxFit.cover,
        gaplessPlayback: true,
        errorBuilder: (_, __, ___) => fallback,
      );
    } else if (pinnedPictureUrl != null) {
      content = KijijiBlossomImage(
        facade: widget.facade,
        imageUrl: pinnedPictureUrl,
        allowedBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
        width: size,
        height: size,
        fit: BoxFit.cover,
        fallbackBuilder: (_) => fallback,
      );
    }

    return Container(
      width: size,
      height: size,
      decoration: const BoxDecoration(
        color: KijijiTokens.surfacePaper,
        shape: BoxShape.circle,
      ),
      clipBehavior: Clip.antiAlias,
      child: content,
    );
  }

  Widget _buildDragHandle(double topSafePadding) {
    return GestureDetector(
      key: const Key('private_dms_drag_handle'),
      behavior: HitTestBehavior.opaque,
      onVerticalDragUpdate: (DragUpdateDetails details) {
        if (!_sheetController.isAttached) return;
        final double screenH = MediaQuery.sizeOf(context).height;
        if (screenH <= 0) return;
        final double deltaFraction = -(details.primaryDelta ?? 0.0) / screenH;
        final double next =
            (_sheetController.size + deltaFraction).clamp(0.25, _kMaxExtent);
        _sheetController.jumpTo(next);
      },
      onVerticalDragEnd: (DragEndDetails details) {
        if (!_sheetController.isAttached) return;
        final double velocity = details.primaryVelocity ?? 0.0;
        if (velocity > 700 || _sheetController.size < 0.56) {
          final NavigatorState nav = Navigator.of(context);
          if (nav.canPop()) {
            nav.pop();
          } else {
            _sheetController.animateTo(
              _kInitialExtent,
              duration: const Duration(milliseconds: 180),
              curve: Curves.easeOutCubic,
            );
          }
          return;
        }
        final double target = (velocity < -500 || _sheetController.size > 0.91)
            ? _kMaxExtent
            : _kInitialExtent;
        _sheetController.animateTo(
          target,
          duration: const Duration(milliseconds: 200),
          curve: Curves.easeOutCubic,
        );
      },
      child: Padding(
        padding: EdgeInsets.only(
          top: topSafePadding + 8,
          bottom: 4,
        ),
        child: Center(
          child: Container(
            width: 40,
            height: 4,
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceCappuccino,
              borderRadius: BorderRadius.circular(999),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildContactPickerView({
    required BuildContext context,
    required ScrollController scrollController,
    required List<UserProfileModel> peers,
    required double topSafePadding,
  }) {
    final String query = _contactQuery.trim().toLowerCase();
    final String? decodedQueryPubkey = query.isNotEmpty
        ? ExternalMediaLinkSanitizer.decodeNip19NpubOrHex64(query)
        : null;
    final List<UserProfileModel> filteredPeers = query.isEmpty
        ? peers
        : peers.where((UserProfileModel peer) {
            final bool matchesName =
                peer.displayName.toLowerCase().contains(query);
            final bool matchesHandle =
                (peer.handle ?? '').toLowerCase().contains(query);
            final bool matchesPubkey = decodedQueryPubkey != null &&
                peer.pubkey.trim().toLowerCase() == decodedQueryPubkey;
            return matchesName || matchesHandle || matchesPubkey;
          }).toList();
    if (decodedQueryPubkey != null &&
        !widget.facade.isActiveMemberTourist &&
        !filteredPeers.any(
          (UserProfileModel p) =>
              p.pubkey.trim().toLowerCase() == decodedQueryPubkey,
        )) {
      filteredPeers.add(
        UserProfileModel(
          pubkey: decodedQueryPubkey,
          isShopProfile: false,
          displayName: query.startsWith('npub1')
              ? '${query.substring(0, 12)}…${query.substring(query.length - 4)}'
              : '${decodedQueryPubkey.substring(0, 10)}…',
          roleBadge: 'Nostr Member',
        ),
      );
    }
    final double bottomInset = MediaQuery.viewInsetsOf(context).bottom;
    final double bottomSafe = effectiveBottomSafeInset(context);

    return Column(
      key: const Key('dm_contact_picker_view'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _buildDragHandle(topSafePadding),
        Padding(
          padding: const EdgeInsetsDirectional.fromSTEB(16, 4, 8, 8),
          child: Row(
            children: <Widget>[
              const Expanded(
                child: Text(
                  'New Chat',
                  key: Key('dm_picker_title'),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 18,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
              ),
              SizedBox(
                width: 44,
                height: 44,
                child: IconButton(
                  key: const Key('private_dms_close_btn'),
                  tooltip: 'Close',
                  onPressed: _handleClose,
                  icon: const KijijiStiftIcon(
                    StiftIconId.close,
                    size: 20,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
              ),
            ],
          ),
        ),
        if (widget.facade.isActiveMemberTourist)
          const Padding(
            padding: EdgeInsetsDirectional.fromSTEB(16, 0, 16, 10),
            child: Text(
              'As a guest, you can message verified merchants and community stewards',
              key: Key('dm_tourist_picker_notice'),
              style: TextStyle(
                fontSize: 12.5,
                height: 1.35,
                color: KijijiTokens.inkSecondary,
              ),
            ),
          ),
        Padding(
          padding: const EdgeInsetsDirectional.fromSTEB(16, 0, 16, 12),
          child: TextField(
            key: const Key('dm_contact_search_input'),
            controller: _contactSearchController,
            onChanged: (String value) => setState(() => _contactQuery = value),
            decoration: InputDecoration(
              hintText: 'Search neighbors, @handle, or npub1…',
              prefixIcon: const Padding(
                padding: EdgeInsets.all(12),
                child: KijijiStiftIcon(
                  StiftIconId.search,
                  size: 18,
                  color: KijijiTokens.inkMuted,
                ),
              ),
              isDense: true,
              filled: true,
              fillColor: KijijiTokens.surfacePaper,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(16),
                borderSide: BorderSide.none,
              ),
            ),
          ),
        ),
        const Divider(height: 1, color: KijijiTokens.surfacePaper),
        Expanded(
          child: filteredPeers.isEmpty
              ? ListView(
                  controller: scrollController,
                  padding: EdgeInsetsDirectional.fromSTEB(
                    16,
                    24,
                    16,
                    bottomInset + bottomSafe + 24,
                  ),
                  children: const <Widget>[
                    EmptyStateStickerView(
                      assetPath: 'assets/stickers/direct_messages_empty.png',
                      title: 'No matching contacts',
                      subtitle:
                          'Try a different name or browse Townsquare to meet community members.',
                      imageSize: 96,
                    ),
                  ],
                )
              : ListView.separated(
                  controller: scrollController,
                  padding: EdgeInsetsDirectional.fromSTEB(
                    12,
                    8,
                    12,
                    bottomInset + bottomSafe + 16,
                  ),
                  itemCount: filteredPeers.length,
                  separatorBuilder: (_, __) => const SizedBox(height: 2),
                  itemBuilder: (BuildContext itemContext, int index) {
                    final UserProfileModel peer = filteredPeers[index];
                    final String? roleSubtitle = _cleanRoleSubtitle(peer);
                    return Material(
                      color: Colors.transparent,
                      borderRadius: BorderRadius.circular(16),
                      child: InkWell(
                        key: Key('dm_contact_item_${peer.pubkey}'),
                        borderRadius: BorderRadius.circular(16),
                        onTap: () {
                          widget.facade.markChatThreadRead(peer.pubkey);
                          setState(() {
                            _selectedPeerPubkey = peer.pubkey;
                            _errorMessage = null;
                            _errorTraceId = null;
                          });
                          widget.onThreadRead?.call();
                        },
                        child: Padding(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 8,
                            vertical: 10,
                          ),
                          child: Row(
                            children: <Widget>[
                              _buildPeerAvatar(
                                displayName: peer.displayName,
                                pictureBytes: peer.pictureBytes,
                                pictureUrl: peer.pictureUrl,
                                size: 42,
                              ),
                              const SizedBox(width: 12),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: <Widget>[
                                    Text(
                                      peer.displayName,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(
                                        fontSize: 15,
                                        fontWeight: FontWeight.w800,
                                        color: KijijiTokens.inkPrimary,
                                      ),
                                    ),
                                    if (roleSubtitle != null) ...<Widget>[
                                      const SizedBox(height: 2),
                                      Text(
                                        roleSubtitle,
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontSize: 12,
                                          color: KijijiTokens.inkSecondary,
                                        ),
                                      ),
                                    ],
                                  ],
                                ),
                              ),
                              const KijijiStiftIcon(
                                StiftIconId.chevronRight,
                                size: 18,
                                color: KijijiTokens.inkMuted,
                              ),
                            ],
                          ),
                        ),
                      ),
                    );
                  },
                ),
        ),
      ],
    );
  }

  Widget _buildActiveChatView({
    required BuildContext context,
    required ScrollController scrollController,
    required UserProfileModel selectedPeer,
    required List<PrivateDmMessage> messages,
    required HomeSnapshot snapshot,
    required double topSafePadding,
  }) {
    final String? roleSubtitle = _cleanRoleSubtitle(selectedPeer);
    final double bottomInset = MediaQuery.viewInsetsOf(context).bottom;
    final double bottomSafe = effectiveBottomSafeInset(context);
    final double maxBubbleWidth =
        math.min(260.0, MediaQuery.sizeOf(context).width * 0.76);

    // A-P0-2 (`SEC-SJ-10`): Defense-in-depth structured JSON exclusion of
    // `classroom_progress` envelopes so raw Classroom JSON never renders in DM UI.
    final List<PrivateDmMessage> visibleMessages = messages
        .where((PrivateDmMessage m) => !isClassroomProgressEnvelope(m.body))
        .toList(growable: false);
    final List<Widget> threadChildren = <Widget>[];
    String? lastDayKey;
    for (int i = 0; i < visibleMessages.length; i++) {
      final PrivateDmMessage msg = visibleMessages[i];
      final String? dayKey = _calendarDayKey(msg.createdAtUnix);
      if (dayKey != null && dayKey != lastDayKey) {
        lastDayKey = dayKey;
        threadChildren.add(
          _buildDateDivider(
            key: Key('dm_date_divider_${msg.id}'),
            label: formatDmDateDivider(msg.createdAtUnix!),
          ),
        );
      }
      final bool nextSameSender = (i + 1) < visibleMessages.length &&
          visibleMessages[i + 1].isOutgoing == msg.isOutgoing &&
          _calendarDayKey(visibleMessages[i + 1].createdAtUnix) == dayKey;
      final double bottomGap = nextSameSender ? 3.0 : 8.0;
      final ParsedDmPaymentRequest? parsedRequest =
          parseDmPaymentRequest(msg.body);
      if (parsedRequest != null) {
        threadChildren.add(
          _buildPaymentRequestBubble(
            msg: msg,
            parsed: parsedRequest,
            peerDisplayName: selectedPeer.displayName,
            snapshot: snapshot,
          ),
        );
      } else {
        final ChatPaymentCardMatch? linearPay =
            scanLinearChatPaymentRequest(msg.body);
        if (linearPay != null) {
          threadChildren.add(
            _buildLinearPayCardBubble(
              msg: msg,
              match: linearPay,
              peerDisplayName: selectedPeer.displayName,
              snapshot: snapshot,
              bottomMargin: bottomGap,
            ),
          );
        } else {
          threadChildren.add(
            _buildTextMessageBubble(
              msg: msg,
              maxWidth: maxBubbleWidth,
              bottomMargin: bottomGap,
            ),
          );
        }
      }
    }

    return Column(
      key: const Key('dm_active_chat_view'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        // Sprint K Bug #6: Bind DraggableScrollableSheet's outer scrollController ONLY to the
        // draggable top handle + header so dragging handle expands/collapses the sheet smoothly
        // without inverting the dedicated reverse:true message timeline below!
        SingleChildScrollView(
          key: const Key('dm_draggable_header_scroll'),
          controller: scrollController,
          physics: const ClampingScrollPhysics(),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              _buildDragHandle(topSafePadding),

              // Clean single compact peer header row (NO "Private Messages", NO encryption subtitle!)
              Padding(
                padding: EdgeInsetsDirectional.fromSTEB(
                  _openedViaPicker ? 4 : 14,
                  2,
                  8,
                  8,
                ),
                child: Row(
                  children: <Widget>[
                    if (_openedViaPicker)
                      SizedBox(
                        width: 44,
                        height: 44,
                        child: IconButton(
                          key: const Key('dm_header_back_btn'),
                          tooltip: 'Back to contacts',
                          onPressed: () {
                            setState(() {
                              _selectedPeerPubkey = null;
                              _errorMessage = null;
                              _errorTraceId = null;
                            });
                          },
                          icon: const KijijiStiftIcon(
                            StiftIconId.arrowLeft,
                            size: 20,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ),
                    Expanded(
                      child: Material(
                        color: Colors.transparent,
                        borderRadius: BorderRadius.circular(14),
                        child: InkWell(
                          key: const Key('dm_header_peer_tap'),
                          borderRadius: BorderRadius.circular(14),
                          onTap: widget.onOpenPeerProfile == null
                              ? null
                              : () =>
                                  _handleOpenPeerProfile(selectedPeer.pubkey),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 4,
                              vertical: 4,
                            ),
                            child: Row(
                              children: <Widget>[
                                _buildPeerAvatar(
                                  displayName: selectedPeer.displayName,
                                  pictureBytes: selectedPeer.pictureBytes,
                                  pictureUrl: selectedPeer.pictureUrl,
                                  size: 38,
                                ),
                                const SizedBox(width: 10),
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    mainAxisSize: MainAxisSize.min,
                                    children: <Widget>[
                                      Text(
                                        selectedPeer.displayName,
                                        key: const Key('dm_header_peer_name'),
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontSize: 15.5,
                                          fontWeight: FontWeight.w800,
                                          color: KijijiTokens.inkPrimary,
                                        ),
                                      ),
                                      if (roleSubtitle != null) ...<Widget>[
                                        const SizedBox(height: 1),
                                        Text(
                                          roleSubtitle,
                                          key: const Key('dm_header_peer_role'),
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: const TextStyle(
                                            fontSize: 11.5,
                                            fontWeight: FontWeight.w600,
                                            color: KijijiTokens.inkSecondary,
                                          ),
                                        ),
                                      ],
                                    ],
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ),
                    SizedBox(
                      width: 44,
                      height: 44,
                      child: IconButton(
                        key: const Key('private_dms_close_btn'),
                        tooltip: 'Close',
                        onPressed: _handleClose,
                        icon: const KijijiStiftIcon(
                          StiftIconId.close,
                          size: 20,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              const Divider(height: 1, color: KijijiTokens.surfacePaper),
            ],
          ),
        ),

        if (widget.initialProductContext != null)
          _buildProductContextCard(widget.initialProductContext!, snapshot),

        // Scrollable Message History (`A-P0-3` + `Sprint K` Bug #6: dedicated controller + `reverse: true`!)
        Expanded(
          child: visibleMessages.isEmpty
              ? ListView(
                  controller: _messagesScrollController,
                  padding: const EdgeInsetsDirectional.fromSTEB(16, 28, 16, 24),
                  children: <Widget>[
                    EmptyStateStickerView(
                      assetPath: 'assets/stickers/direct_messages_empty.png',
                      title: 'Start a conversation',
                      subtitle:
                          'Say hello to ${selectedPeer.displayName} or send a Lightning payment request.',
                      imageSize: 96,
                    ),
                  ],
                )
              : ListView(
                  key: const Key('dm_messages_list_view'),
                  controller: _messagesScrollController,
                  reverse: true,
                  padding: const EdgeInsetsDirectional.fromSTEB(14, 12, 14, 12),
                  children: threadChildren.reversed.toList(growable: false),
                ),
        ),

        // Inline Error Banner (if any)
        if (_errorMessage != null)
          Container(
            key: const Key('dm_error_banner'),
            margin: const EdgeInsetsDirectional.fromSTEB(14, 0, 14, 8),
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: KijijiTokens.statusDangerTint,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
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
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      'trace_id: $_errorTraceId',
                      key: const Key('dm_error_trace_id'),
                      style: const TextStyle(
                        fontSize: 11,
                        fontFamily: 'monospace',
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  ),
              ],
            ),
          ),

        // Pinned Composer Bar with compact ⚡ Payment Request button
        Container(
          decoration: const BoxDecoration(
            color: KijijiTokens.surfaceCardWhite,
            border: Border(
              top: BorderSide(color: KijijiTokens.surfacePaper, width: 1),
            ),
          ),
          padding: EdgeInsetsDirectional.fromSTEB(
            12,
            8,
            12,
            bottomInset + bottomSafe + 10,
          ),
          child: Row(
            children: <Widget>[
              Tooltip(
                message: 'Send payment request',
                child: Material(
                  color: KijijiTokens.surfacePaper,
                  shape: const CircleBorder(),
                  child: InkWell(
                    key: const Key('dm_payment_request_btn'),
                    customBorder: const CircleBorder(),
                    onTap: () => _openPaymentRequestComposer(selectedPeer),
                    child: const SizedBox(
                      width: 44,
                      height: 44,
                      child: Center(
                        child: KijijiStiftIcon(
                          StiftIconId.bolt,
                          size: 20,
                          color: KijijiTokens.accentBitcoinInk,
                        ),
                      ),
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: TextField(
                  key: const Key('dm_message_input'),
                  controller: _messageController,
                  minLines: 1,
                  maxLines: 3,
                  textInputAction: TextInputAction.send,
                  onSubmitted: (_) => _sendMessage(),
                  decoration: InputDecoration(
                    hintText: 'Message…',
                    isDense: true,
                    contentPadding: const EdgeInsets.symmetric(
                      horizontal: 14,
                      vertical: 11,
                    ),
                    filled: true,
                    fillColor: KijijiTokens.surfacePaper,
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(20),
                      borderSide: BorderSide.none,
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              SizedBox(
                width: 44,
                height: 44,
                child: IconButton.filled(
                  key: const Key('dm_send_btn'),
                  tooltip: 'Send message',
                  style: IconButton.styleFrom(
                    backgroundColor: KijijiTokens.accentBitcoin,
                    foregroundColor: KijijiTokens.surfaceEspresso,
                  ),
                  icon: const KijijiStiftIcon(
                    StiftIconId.send,
                    size: 19,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                  onPressed: _sendMessage,
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildProductContextCard(
    MarketProductItem item,
    HomeSnapshot snapshot,
  ) {
    final int displaySats = item.resolveDisplaySats(snapshot);
    final int? displayFiat = item.resolveDisplayFiatMajor(snapshot);
    final List<Uint8List> memPhotos = item.effectivePhotoBytesList;
    final String? pinnedUrl = item.effectiveImageRefs.isNotEmpty
        ? AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
            item.effectiveImageRefs.first,
            allowedBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
          )
        : null;

    const Widget fallbackThumb = Center(
      child: KijijiStiftIcon(
        StiftIconId.marketStall,
        size: 20,
        color: KijijiTokens.accentBitcoinInk,
      ),
    );
    Widget thumb = fallbackThumb;
    if (memPhotos.isNotEmpty) {
      thumb = Image.memory(
        memPhotos.first,
        width: 44,
        height: 44,
        fit: BoxFit.cover,
        gaplessPlayback: true,
        errorBuilder: (_, __, ___) => fallbackThumb,
      );
    } else if (pinnedUrl != null) {
      thumb = KijijiBlossomImage(
        facade: widget.facade,
        imageUrl: pinnedUrl,
        allowedBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
        width: 44,
        height: 44,
        fit: BoxFit.cover,
        fallbackBuilder: (_) => fallbackThumb,
      );
    }

    return Container(
      key: const Key('dm_product_context_card'),
      margin: const EdgeInsetsDirectional.fromSTEB(14, 10, 14, 2),
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: KijijiTokens.surfacePaper,
        borderRadius: BorderRadius.circular(16),
      ),
      child: Row(
        children: <Widget>[
          Container(
            width: 44,
            height: 44,
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceEditorialTint,
              borderRadius: BorderRadius.circular(12),
            ),
            clipBehavior: Clip.antiAlias,
            child: thumb,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                Text(
                  item.name,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                const SizedBox(height: 2),
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    displayFiat != null
                        ? '${formatGroupedInt(displayFiat)} ${snapshot.fiatCurrency} · ${formatGroupedInt(displaySats)} sats'
                        : '${formatGroupedInt(displaySats)} sats',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.inkSecondary,
                      fontFeatures: KijijiTokens.tabularFigures,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildDateDivider({required Key key, required String label}) {
    return Padding(
      key: key,
      padding: const EdgeInsets.symmetric(vertical: 10),
      child: Center(
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
          decoration: BoxDecoration(
            color: KijijiTokens.surfacePaper,
            borderRadius: BorderRadius.circular(999),
          ),
          child: Text(
            label,
            style: const TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w700,
              color: KijijiTokens.inkSecondary,
            ),
          ),
        ),
      ),
    );
  }

  /// Linear-scanned inline Payment Card (`R-04`, `SEC-SJ-10`, `DC-SJ-04`) for
  /// amountless BOLT11, Regtest `lnbcrt`, Spark addresses, LNURL, or `handle@domain`.
  /// Opens `BitcoinAmountSheet` prefilled — NEVER auto-pays on tap!
  Widget _buildLinearPayCardBubble({
    required PrivateDmMessage msg,
    required ChatPaymentCardMatch match,
    required String peerDisplayName,
    required HomeSnapshot snapshot,
    double bottomMargin = 8.0,
  }) {
    final AppLanguage lang = resolveAppLanguage(context);
    final bool outgoing = msg.isOutgoing;
    final bool isPaid = _paidMessageIds.contains(msg.id);
    final String amountText = match.verifiedAmountSats != null
        ? '${formatGroupedInt(match.verifiedAmountSats!)} sats'
        : AppStrings.t(lang, 'pay_any_amount');

    return Padding(
      padding: EdgeInsets.only(bottom: bottomMargin),
      child: Align(
        alignment: outgoing
            ? AlignmentDirectional.centerEnd
            : AlignmentDirectional.centerStart,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 270),
          child: Container(
            key: Key('dm_linear_pay_card_${msg.id}'),
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: outgoing
                  ? KijijiTokens.surfaceEspresso
                  : KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(18),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    KijijiStiftIcon(
                      StiftIconId.bolt,
                      size: 16,
                      color: outgoing
                          ? KijijiTokens.surfaceSunGold
                          : KijijiTokens.accentBitcoinInk,
                    ),
                    const SizedBox(width: 6),
                    Expanded(
                      child: Directionality(
                        textDirection: TextDirection.ltr,
                        child: Text(
                          amountText,
                          key: Key('dm_linear_pay_amount_${msg.id}'),
                          style: TextStyle(
                            fontSize: 15,
                            fontWeight: FontWeight.w800,
                            fontFeatures: KijijiTokens.tabularFigures,
                            color: outgoing
                                ? Colors.white
                                : KijijiTokens.inkPrimary,
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    match.displayTarget,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 11.5,
                      fontFamily: 'monospace',
                      color: outgoing
                          ? KijijiTokens.inkOnEspressoMuted
                          : KijijiTokens.inkSecondary,
                    ),
                  ),
                ),
                if (match.sanitizedNote != null &&
                    match.sanitizedNote!.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 4),
                  Text(
                    match.sanitizedNote!,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12,
                      color: outgoing
                          ? KijijiTokens.inkOnEspresso
                          : KijijiTokens.inkSecondary,
                    ),
                  ),
                ],
                if (!outgoing) ...<Widget>[
                  const SizedBox(height: 10),
                  FilledButton(
                    key: Key('dm_linear_pay_btn_${msg.id}'),
                    style: FilledButton.styleFrom(
                      minimumSize: const Size(double.infinity, 44),
                      backgroundColor: isPaid
                          ? KijijiTokens.statusPositiveTint
                          : KijijiTokens.accentBitcoin,
                      foregroundColor: isPaid
                          ? KijijiTokens.statusPositiveInk
                          : KijijiTokens.surfaceEspresso,
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(12),
                      ),
                    ),
                    onPressed: isPaid
                        ? null
                        : () async {
                            final WalletOperationResult? res =
                                await showBitcoinAmountSheet(
                              context: context,
                              mode: BitcoinAmountSheetMode.send,
                              facade: widget.facade,
                              snapshot: widget.facade.loadHomeSnapshot(),
                              recipientTarget: match.paymentTarget,
                              recipientDisplayName: peerDisplayName,
                              itemTitle: match.sanitizedNote,
                              initialAmountSats: match.verifiedAmountSats,
                              lockAmountToInvoice:
                                  match.verifiedAmountSats != null,
                              screenSecurity: widget.screenSecurity,
                              onStateChanged: widget.onMessageSent,
                              onOpenBackupKit: widget.onOpenBackupKit,
                            );
                            if (mounted && res != null && res.success) {
                              setState(() => _paidMessageIds.add(msg.id));
                              widget.onMessageSent();
                            }
                          },
                    child: Text(
                      AppStrings.t(lang, isPaid ? 'pay_paid' : 'pay_cta'),
                      style: const TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildTextMessageBubble({
    required PrivateDmMessage msg,
    required double maxWidth,
    double bottomMargin = 8.0,
  }) {
    final String timeLabel = _cleanDmTimeLabel(msg);
    final Widget timeWidget = Directionality(
      textDirection: TextDirection.ltr,
      child: Padding(
        padding: const EdgeInsets.only(bottom: 2),
        child: Text(
          timeLabel,
          key: Key('dm_msg_time_${msg.id}'),
          style: const TextStyle(
            fontSize: 10,
            fontWeight: FontWeight.w600,
            fontFeatures: KijijiTokens.tabularFigures,
            color: KijijiTokens.inkMuted,
          ),
        ),
      ),
    );
    final Widget bubble = ConstrainedBox(
      constraints: BoxConstraints(maxWidth: maxWidth),
      child: Container(
        key: Key('dm_msg_bubble_${msg.id}'),
        padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 6),
        decoration: BoxDecoration(
          color: msg.isOutgoing
              ? KijijiTokens.surfaceEspresso
              : KijijiTokens.surfacePaper,
          borderRadius: BorderRadiusDirectional.only(
            topStart: const Radius.circular(16),
            topEnd: const Radius.circular(16),
            bottomStart: Radius.circular(msg.isOutgoing ? 16 : 5),
            bottomEnd: Radius.circular(msg.isOutgoing ? 5 : 16),
          ),
        ),
        child: Text(
          msg.body,
          style: TextStyle(
            fontSize: 13.5,
            height: 1.32,
            color: msg.isOutgoing
                ? const Color(0xFFFFFFFF)
                : KijijiTokens.inkPrimary,
          ),
        ),
      ),
    );
    return Padding(
      padding: EdgeInsets.only(bottom: bottomMargin),
      child: Align(
        alignment: msg.isOutgoing
            ? AlignmentDirectional.centerEnd
            : AlignmentDirectional.centerStart,
        child: Row(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.end,
          children: msg.isOutgoing
              ? <Widget>[
                  timeWidget,
                  const SizedBox(width: 5),
                  Flexible(child: bubble),
                ]
              : <Widget>[
                  Flexible(child: bubble),
                  const SizedBox(width: 5),
                  timeWidget,
                ],
        ),
      ),
    );
  }

  Widget _buildPaymentRequestBubble({
    required PrivateDmMessage msg,
    required ParsedDmPaymentRequest parsed,
    required String peerDisplayName,
    required HomeSnapshot snapshot,
  }) {
    final int? fiatMajor = snapshot.fiatMajorForSats(parsed.verifiedAmountSats);
    final String verifiedFiatLabel = fiatMajor != null
        ? '${formatGroupedInt(fiatMajor)} ${snapshot.fiatCurrency}'
        : '${formatGroupedInt(parsed.verifiedAmountSats)} sats';
    final bool isPaid = _paidMessageIds.contains(msg.id);
    final String timeLabel = _cleanDmTimeLabel(msg);

    if (msg.isOutgoing) {
      return Align(
        alignment: AlignmentDirectional.centerEnd,
        child: Container(
          key: Key('dm_payment_request_card_${msg.id}'),
          margin: const EdgeInsets.only(bottom: 10),
          padding: const EdgeInsets.all(14),
          constraints: const BoxConstraints(maxWidth: 280),
          decoration: BoxDecoration(
            color: KijijiTokens.surfaceEspresso,
            borderRadius: BorderRadius.circular(20),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              const Row(
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.bolt,
                    size: 16,
                    color: KijijiTokens.accentBitcoin,
                  ),
                  SizedBox(width: 6),
                  Expanded(
                    child: Text(
                      'Payment Request Sent',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.accentBitcoin,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Directionality(
                textDirection: TextDirection.ltr,
                child: Text(
                  verifiedFiatLabel,
                  style: const TextStyle(
                    fontSize: 20,
                    fontWeight: FontWeight.w800,
                    color: Color(0xFFFFFFFF),
                    fontFeatures: KijijiTokens.tabularFigures,
                  ),
                ),
              ),
              const SizedBox(height: 2),
              Directionality(
                textDirection: TextDirection.ltr,
                child: Text(
                  '${formatGroupedInt(parsed.verifiedAmountSats)} sats · Verified from invoice',
                  key: Key('dm_payment_request_verified_sats_${msg.id}'),
                  style: const TextStyle(
                    fontSize: 11.5,
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.inkOnEspressoMuted,
                    fontFeatures: KijijiTokens.tabularFigures,
                  ),
                ),
              ),
              if (parsed.sanitizedNote != null &&
                  parsed.sanitizedNote!.isNotEmpty) ...<Widget>[
                const SizedBox(height: 6),
                Text(
                  'Note: ${parsed.sanitizedNote!}',
                  style: const TextStyle(
                    fontSize: 12.5,
                    color: KijijiTokens.inkOnEspresso,
                  ),
                ),
              ],
              const SizedBox(height: 8),
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: <Widget>[
                  const Flexible(
                    child: Text(
                      'Awaiting payment',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.inkOnEspressoMuted,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      timeLabel,
                      key: Key('dm_msg_time_${msg.id}'),
                      style: const TextStyle(
                        fontSize: 10.5,
                        fontFeatures: KijijiTokens.tabularFigures,
                        color: KijijiTokens.inkOnEspressoMuted,
                      ),
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
      );
    }

    // Incoming Payment Request Card (SEC-FT2-01 verified sats + mismatch warning + locked Pay Now)
    return Align(
      alignment: AlignmentDirectional.centerStart,
      child: Container(
        key: Key('dm_payment_request_card_${msg.id}'),
        margin: const EdgeInsets.only(bottom: 10),
        padding: const EdgeInsets.all(14),
        constraints: const BoxConstraints(maxWidth: 290),
        decoration: BoxDecoration(
          color: KijijiTokens.surfaceCardWhite,
          borderRadius: BorderRadius.circular(20),
          border: Border.all(
            color: parsed.hasAmountMismatchWarning
                ? KijijiTokens.statusDanger
                : KijijiTokens.surfaceCappuccino,
            width: parsed.hasAmountMismatchWarning ? 1.5 : 1,
          ),
          boxShadow: KijijiTokens.cardShadow,
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              children: <Widget>[
                Container(
                  width: 30,
                  height: 30,
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceSunGold,
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: const KijijiStiftIcon(
                    StiftIconId.bolt,
                    size: 16,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
                const SizedBox(width: 8),
                const Expanded(
                  child: Text(
                    'Payment Request',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                ),
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    timeLabel,
                    key: Key('dm_msg_time_${msg.id}'),
                    style: const TextStyle(
                      fontSize: 10.5,
                      fontFeatures: KijijiTokens.tabularFigures,
                      color: KijijiTokens.inkMuted,
                    ),
                  ),
                ),
              ],
            ),

            // Mandatory SEC-FT2-01 anti-spoofing warning when message text disagrees with invoice!
            if (parsed.hasAmountMismatchWarning) ...<Widget>[
              const SizedBox(height: 10),
              Container(
                key: Key('dm_payment_request_mismatch_warning_${msg.id}'),
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: KijijiTokens.statusDangerTint,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    const KijijiStiftIcon(
                      StiftIconId.warning,
                      size: 16,
                      color: KijijiTokens.statusDanger,
                    ),
                    const SizedBox(width: 6),
                    Expanded(
                      child: Text(
                        'Amount mismatch: message text differs from the verified invoice amount (${formatGroupedInt(parsed.verifiedAmountSats)} sats). Verify before paying.',
                        style: const TextStyle(
                          fontSize: 11.5,
                          height: 1.35,
                          fontWeight: FontWeight.w700,
                          color: KijijiTokens.statusDanger,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
            const SizedBox(height: 10),

            Directionality(
              textDirection: TextDirection.ltr,
              child: Text(
                verifiedFiatLabel,
                style: const TextStyle(
                  fontSize: 22,
                  fontWeight: FontWeight.w800,
                  color: KijijiTokens.inkPrimary,
                  fontFeatures: KijijiTokens.tabularFigures,
                ),
              ),
            ),
            const SizedBox(height: 2),
            Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.verified,
                  size: 14,
                  color: KijijiTokens.statusPositive,
                ),
                const SizedBox(width: 4),
                Expanded(
                  child: Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      '${formatGroupedInt(parsed.verifiedAmountSats)} sats · Verified from invoice',
                      key: Key('dm_payment_request_verified_sats_${msg.id}'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 11.5,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.statusPositiveInk,
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  ),
                ),
              ],
            ),

            if (parsed.sanitizedNote != null &&
                parsed.sanitizedNote!.isNotEmpty) ...<Widget>[
              const SizedBox(height: 8),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 7,
                ),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Text(
                  'Note: ${parsed.sanitizedNote!}',
                  style: const TextStyle(
                    fontSize: 12,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
              ),
            ],
            const SizedBox(height: 12),

            if (isPaid)
              Container(
                key: Key('dm_payment_request_paid_badge_${msg.id}'),
                width: double.infinity,
                padding: const EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: 9,
                ),
                decoration: BoxDecoration(
                  color: KijijiTokens.statusPositiveTint,
                  borderRadius: BorderRadius.circular(999),
                ),
                child: const Row(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: <Widget>[
                    KijijiStiftIcon(
                      StiftIconId.checkCircle,
                      size: 16,
                      color: KijijiTokens.statusPositiveInk,
                    ),
                    SizedBox(width: 6),
                    Text(
                      'Paid',
                      style: TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.statusPositiveInk,
                      ),
                    ),
                  ],
                ),
              )
            else
              SizedBox(
                width: double.infinity,
                child: FilledButton.icon(
                  key: Key('dm_pay_request_btn_${msg.id}'),
                  onPressed: _payingMessageId == msg.id
                      ? null
                      : () => _handlePayRequest(
                            msg: msg,
                            request: parsed,
                            peerDisplayName: peerDisplayName,
                          ),
                  style: FilledButton.styleFrom(
                    backgroundColor: KijijiTokens.accentBitcoin,
                    foregroundColor: KijijiTokens.surfaceEspresso,
                    minimumSize: const Size(double.infinity, 44),
                    shape: const StadiumBorder(),
                  ),
                  icon: const KijijiStiftIcon(
                    StiftIconId.bolt,
                    size: 17,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                  label: Text(
                    'Pay Now · ${formatGroupedInt(parsed.verifiedAmountSats)} sats',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w800,
                      fontFeatures: KijijiTokens.tabularFigures,
                    ),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final List<UserProfileModel> peers = _loadSelectablePeers();
    final UserProfileModel? selectedPeer = _resolveSelectedPeer(peers);
    final List<PrivateDmMessage> messages = selectedPeer == null
        ? const <PrivateDmMessage>[]
        : widget.facade.loadPrivateDms(peerPubkey: selectedPeer.pubkey);
    final HomeSnapshot snapshot = widget.facade.loadHomeSnapshot();

    // Smooth 28px -> 0px top corner interpolation as sheet slides from 0.92 -> 1.0
    final double cornerT = ((_sheetExtent - 0.92) / 0.08).clamp(0.0, 1.0);
    final double topRadius = KijijiTokens.sheetTopRadius * (1.0 - cornerT);
    final double mediaTopSafe = MediaQuery.paddingOf(context).top;
    final double effectiveTopSafe = mediaTopSafe * cornerT;

    return DraggableScrollableSheet(
      controller: _sheetController,
      initialChildSize: _kInitialExtent,
      minChildSize: _kMinExtent,
      maxChildSize: _kMaxExtent,
      snap: true,
      snapSizes: const <double>[_kInitialExtent, _kMaxExtent],
      expand: false,
      builder: (BuildContext sheetContext, ScrollController scrollController) {
        return ClipRRect(
          borderRadius: BorderRadius.vertical(
            top: Radius.circular(topRadius),
          ),
          child: Material(
            key: const Key('private_dms_sheet'),
            color: KijijiTokens.surfaceCardWhite,
            child: selectedPeer == null
                ? _buildContactPickerView(
                    context: sheetContext,
                    scrollController: scrollController,
                    peers: peers,
                    topSafePadding: effectiveTopSafe,
                  )
                : _buildActiveChatView(
                    context: sheetContext,
                    scrollController: scrollController,
                    selectedPeer: selectedPeer,
                    messages: messages,
                    snapshot: snapshot,
                    topSafePadding: effectiveTopSafe,
                  ),
          ),
        );
      },
    );
  }
}
