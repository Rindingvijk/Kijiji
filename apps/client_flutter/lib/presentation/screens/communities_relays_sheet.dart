/// Full-Screen Master-Shell v2 Community & Relays Page (`FINETUNE_ROUND_1_UX_SPEC.md` §4).
///
/// 1 Active Community Model (ZERO "Joined Communities" multi-workspace clutter!):
/// - Card 1 (`My Community`): Your single active home community + member/shop counts
/// - Card 2 (`Switch Community`): Warm invite-code switch card with preview & collapsible server address
/// - Card 3 (`Relays & Sync`): Plain-English explanation of Private Community Server vs
///   Public Nostr Relays (International) with fail-closed `wss://` & privacy firewall guards.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `lib/core/security/`, or `rust_ffi_runtime_facade.dart`.

import 'dart:convert' show utf8;
import 'dart:typed_data' show Uint8List;

import 'package:flutter/services.dart' show SystemUiOverlayStyle;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/rounded_sheet.dart' show effectiveBottomSafeInset;
import '../widgets/stift_icon.dart';
import 'settings_sheets.dart' show showOutboxQueueInspectorSheet;

/// Opens the full-screen [CommunityRelaysPage] via `Navigator.push`.
Future<void> openCommunityRelaysPage({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required VoidCallback onCommunityChanged,
  String? initialInviteCode,
  String? initialRelayUrl,
  String? suggestedCommunityName,
}) {
  return Navigator.of(context).push<void>(
    MaterialPageRoute<void>(
      builder: (BuildContext routeContext) => CommunityRelaysPage(
        facade: facade,
        onCommunityChanged: onCommunityChanged,
        initialInviteCode: initialInviteCode,
        initialRelayUrl: initialRelayUrl,
        suggestedCommunityName: suggestedCommunityName,
      ),
    ),
  );
}

/// Backward-compatible route helper delegating directly to full-screen [openCommunityRelaysPage].
Future<void> showCommunitiesRelaysSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required VoidCallback onCommunityChanged,
  String? initialInviteCode,
  String? initialRelayUrl,
  String? suggestedCommunityName,
}) =>
    openCommunityRelaysPage(
      context: context,
      facade: facade,
      onCommunityChanged: onCommunityChanged,
      initialInviteCode: initialInviteCode,
      initialRelayUrl: initialRelayUrl,
      suggestedCommunityName: suggestedCommunityName,
    );

/// Backward-compatible class alias pointing to [CommunityRelaysPage].
typedef CommunitiesRelaysSheet = CommunityRelaysPage;

class CommunityRelaysPage extends StatefulWidget {
  const CommunityRelaysPage({
    super.key,
    required this.facade,
    required this.onCommunityChanged,
    this.initialInviteCode,
    this.initialRelayUrl,
    this.suggestedCommunityName,
  });

  final AppRuntimeFacade facade;
  final VoidCallback onCommunityChanged;
  final String? initialInviteCode;
  final String? initialRelayUrl;
  final String? suggestedCommunityName;

  @override
  State<CommunityRelaysPage> createState() => _CommunityRelaysPageState();
}

class _CommunityRelaysPageState extends State<CommunityRelaysPage> {
  static const EdgeInsets _keyboardSafeScrollPadding =
      EdgeInsets.only(bottom: 140);

  late final TextEditingController _inviteCodeController =
      TextEditingController(text: widget.initialInviteCode ?? '');
  late final TextEditingController _communityRelayController =
      TextEditingController(
    text: (widget.initialRelayUrl != null &&
            widget.initialRelayUrl!.trim().isNotEmpty)
        ? widget.initialRelayUrl!.trim()
        : '',
  );
  final TextEditingController _publicRelayController = TextEditingController();

  bool get _useLiveMode =>
      widget.facade.isLiveNetworkEnabled || widget.facade.isLiveCommunityMode;

  late bool _showCustomServerAddress = _useLiveMode ||
      (widget.initialRelayUrl != null &&
          widget.initialRelayUrl!.trim().isNotEmpty);
  CommunitySummaryModel? _closedPreview;
  Nip11CommunityPreviewDto? _livePreview;
  Uint8List? _pendingLiveInviteUtf8;
  bool _isPreviewingLive = false;
  bool _isJoiningLive = false;
  String? _communityBanner;
  String? _communityTraceId;
  bool _communityIsError = false;

  String? _relayBanner;
  String? _relayTraceId;
  bool _relayIsError = false;
  bool _syncingNow = false;
  SyncStatusDto? _syncStatus;

  bool get _isCommunityBusy => _isPreviewingLive || _isJoiningLive;

  @override
  void initState() {
    super.initState();
    _refreshSyncStatus().ignore();
  }

  Future<void> _refreshSyncStatus() async {
    try {
      final SyncStatusDto status = await widget.facade.querySyncStatus();
      if (!mounted) return;
      setState(() => _syncStatus = status);
    } on Object {
      // Fail-closed: leave sync status null if unavailable.
    }
  }

  @override
  void dispose() {
    _wipePendingLiveInvite();
    _inviteCodeController.clear();
    _inviteCodeController.dispose();
    _communityRelayController.clear();
    _communityRelayController.dispose();
    _publicRelayController.dispose();
    super.dispose();
  }

  void _wipePendingLiveInvite() {
    AppRuntimeFacade.zeroizeByteBuffer(_pendingLiveInviteUtf8);
    _pendingLiveInviteUtf8 = null;
  }

  static ParsedCommunityInviteUri? _parseLiveRelayOrUriInput(String rawInput) {
    final String clean = rawInput.trim();
    if (clean.isEmpty) return null;
    if (clean.contains('://')) {
      return parseCommunityInviteUri(clean);
    }
    if (clean.contains(' ') || clean.contains('\t')) {
      return null;
    }
    return parseCommunityInviteUri('wss://$clean');
  }

  String _friendlyLiveCommunityError(RuntimeCommandException err) {
    switch (err.errorCode) {
      case 'RELAY_UNREACHABLE':
        return "Couldn't reach this community. Check your internet connection and the address.";
      case 'ADMISSION_RATE_LIMITED':
        return 'Too many attempts. Please wait a few minutes.';
      case 'ADMISSION_INVITE_INVALID':
        return "That invite couldn't be used. Ask for a fresh one and try again.";
      default:
        return err.message.trim().isNotEmpty
            ? '${err.message} (${err.errorCode})'
            : "Couldn't verify this community right now. Check the address and try again.";
    }
  }

  ParsedCommunityInviteUri? _extractLiveAddressAndInvite() {
    final String rawRelay = _communityRelayController.text.trim();
    final String rawInvite = _inviteCodeController.text.trim();

    if (rawRelay.toLowerCase().startsWith('nostr+community://')) {
      return parseCommunityInviteUri(rawRelay);
    }
    if (rawRelay.isEmpty &&
        rawInvite.toLowerCase().startsWith('nostr+community://')) {
      return parseCommunityInviteUri(rawInvite);
    }
    return _parseLiveRelayOrUriInput(rawRelay);
  }

  Future<void> _previewInviteLive() async {
    if (_isCommunityBusy) return;
    final ParsedCommunityInviteUri? parsed = _extractLiveAddressAndInvite();
    if (parsed == null) {
      setState(() {
        _livePreview = null;
        _closedPreview = null;
        _communityBanner =
            'Enter a valid community address (for example relay.yourcommunity.org) or paste a nostr+community:// link.';
        _communityTraceId = null;
        _communityIsError = true;
      });
      return;
    }

    // Auto-split nostr+community:// URI and strip ?invite=... from visible address box.
    _communityRelayController.text = parsed.canonicalWssUrl;
    if (parsed.inviteCodeUtf8 != null && parsed.inviteCodeUtf8!.isNotEmpty) {
      _wipePendingLiveInvite();
      _pendingLiveInviteUtf8 = parsed.inviteCodeUtf8;
      if (_inviteCodeController.text
          .trim()
          .toLowerCase()
          .startsWith('nostr+community://')) {
        _inviteCodeController.clear();
      }
    }

    setState(() {
      _isPreviewingLive = true;
      _communityBanner = null;
      _communityTraceId = null;
      _communityIsError = false;
    });

    try {
      final Nip11CommunityPreviewDto preview =
          await widget.facade.fetchCommunityNip11Preview(parsed.canonicalWssUrl);
      if (!mounted) return;
      setState(() {
        _isPreviewingLive = false;
        _livePreview = preview;
        _closedPreview = null;
        _communityBanner = null;
        _communityTraceId = null;
        _communityIsError = false;
      });
    } on RuntimeCommandException catch (err) {
      if (!mounted) return;
      setState(() {
        _isPreviewingLive = false;
        _livePreview = null;
        _communityBanner = _friendlyLiveCommunityError(err);
        _communityTraceId = err.traceId;
        _communityIsError = true;
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _isPreviewingLive = false;
        _livePreview = null;
        _communityBanner =
            "Couldn't reach this community. Check your internet connection and the address.";
        _communityTraceId = null;
        _communityIsError = true;
      });
    }
  }

  Future<void> _joinCommunityLive() async {
    if (_isCommunityBusy) return;
    final ParsedCommunityInviteUri? parsed = _extractLiveAddressAndInvite();
    final String? targetWssUrl =
        parsed?.canonicalWssUrl ?? _livePreview?.canonicalWssUrl;
    if (targetWssUrl == null || targetWssUrl.isEmpty) {
      setState(() {
        _communityBanner =
            'Enter a valid community address (for example relay.yourcommunity.org) or paste a nostr+community:// link.';
        _communityTraceId = null;
        _communityIsError = true;
      });
      return;
    }

    _communityRelayController.text = targetWssUrl;

    Uint8List? inviteBytes;
    final String typedInvite = _inviteCodeController.text.trim();
    if (typedInvite.isNotEmpty &&
        !typedInvite.toLowerCase().startsWith('nostr+community://')) {
      inviteBytes = Uint8List.fromList(utf8.encode(typedInvite));
      _inviteCodeController.clear();
      _wipePendingLiveInvite();
      parsed?.wipeInviteBytes();
    } else if (parsed?.inviteCodeUtf8 != null &&
        parsed!.inviteCodeUtf8!.isNotEmpty) {
      inviteBytes = parsed.inviteCodeUtf8;
      if (typedInvite.toLowerCase().startsWith('nostr+community://')) {
        _inviteCodeController.clear();
      }
      _wipePendingLiveInvite();
    } else if (_pendingLiveInviteUtf8 != null &&
        _pendingLiveInviteUtf8!.isNotEmpty) {
      inviteBytes = _pendingLiveInviteUtf8;
      _pendingLiveInviteUtf8 = null;
    }

    setState(() {
      _isJoiningLive = true;
      _communityBanner = null;
      _communityTraceId = null;
      _communityIsError = false;
    });

    try {
      Nip11CommunityPreviewDto? preview = _livePreview;
      if (preview == null ||
          preview.canonicalWssUrl.toLowerCase() != targetWssUrl.toLowerCase()) {
        preview = await widget.facade.fetchCommunityNip11Preview(targetWssUrl);
        if (!mounted) return;
        setState(() => _livePreview = preview);
      }
      final JoinCommunityLiveResultDto joined =
          await widget.facade.joinCommunityLive(
        relayUrl: preview.canonicalWssUrl,
        inviteCodeUtf8: inviteBytes,
        expectedBlossomUrl: preview.blossomUrl,
      );
      if (!mounted) return;
      setState(() {
        _isJoiningLive = false;
        _communityBanner = 'Joined ${joined.communityName}.';
        _communityTraceId = null;
        _communityIsError = false;
      });
      widget.onCommunityChanged();
      _syncNow().ignore();
    } on RuntimeCommandException catch (err) {
      if (!mounted) return;
      setState(() {
        _isJoiningLive = false;
        _communityBanner = _friendlyLiveCommunityError(err);
        _communityTraceId = err.traceId;
        _communityIsError = true;
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _isJoiningLive = false;
        _communityBanner =
            "Couldn't reach this community. Check your internet connection and the address.";
        _communityTraceId = null;
        _communityIsError = true;
      });
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(inviteBytes);
    }
  }

  Future<void> _syncNow() async {
    if (_syncingNow) return;
    setState(() => _syncingNow = true);
    try {
      final SyncActiveCommunityResultDto res =
          await widget.facade.syncActiveCommunity(
        includePublicInternational: true,
        flushOutboxFirst: true,
      );
      if (!mounted) return;
      setState(() {
        _syncingNow = false;
        _syncStatus = res.status;
        _relayBanner =
            'Synced (${res.pulledCommunityEvents} community, ${res.pulledPublicEvents} international, ${res.flushedOutboxCount} queued sent).';
        _relayTraceId = null;
        _relayIsError = false;
      });
      widget.onCommunityChanged();
    } on RuntimeCommandException catch (err) {
      if (!mounted) return;
      setState(() {
        _syncingNow = false;
        _relayBanner = '${err.message} (${err.errorCode})';
        _relayTraceId = err.traceId;
        _relayIsError = true;
      });
      _refreshSyncStatus().ignore();
    } on Object {
      if (!mounted) return;
      setState(() {
        _syncingNow = false;
        _relayBanner = 'Sync unavailable right now. Queued items stay safe.';
        _relayTraceId = null;
        _relayIsError = true;
      });
      _refreshSyncStatus().ignore();
    }
  }

  void _previewInvite() {
    if (_useLiveMode) {
      _previewInviteLive().ignore();
      return;
    }
    final String code = _inviteCodeController.text.trim();
    final CommunitySummaryModel preview =
        widget.facade.previewClosedCommunityByInvite(
      code.isEmpty ? 'KIJIJI-KILIFI-2026' : code,
    );
    setState(() {
      _closedPreview = preview;
      _communityRelayController.text = preview.relayUrl;
      _communityBanner = null;
      _communityTraceId = null;
      _communityIsError = false;
    });
  }

  void _switchCommunityWithInvite() {
    if (_useLiveMode) {
      _joinCommunityLive().ignore();
      return;
    }
    final String code = _inviteCodeController.text.trim();
    String relayUrl = _communityRelayController.text.trim();
    if (!_showCustomServerAddress && widget.initialRelayUrl == null) {
      relayUrl = code.isNotEmpty
          ? widget.facade.previewClosedCommunityByInvite(code).relayUrl
          : '';
      _communityRelayController.text = relayUrl;
    } else if (relayUrl.isEmpty && code.isNotEmpty) {
      relayUrl = widget.facade.previewClosedCommunityByInvite(code).relayUrl;
      _communityRelayController.text = relayUrl;
    }

    final CommunityOperationResult joinRes =
        widget.facade.joinCommunityWithInvite(
      relayUrl: relayUrl,
      inviteCode: code,
    );

    if (!joinRes.success || joinRes.community == null) {
      setState(() {
        _communityBanner = joinRes.errorCode != null
            ? '${joinRes.message} (${joinRes.errorCode})'
            : joinRes.message;
        _communityTraceId = joinRes.traceId;
        _communityIsError = true;
      });
      return;
    }

    final CommunityOperationResult switchRes =
        widget.facade.switchActiveCommunity(joinRes.community!.id);
    setState(() {
      if (switchRes.success) {
        _closedPreview = switchRes.community ?? joinRes.community;
        _communityBanner =
            'Switched active community to ${(switchRes.community ?? joinRes.community)!.name}.';
        _communityTraceId = null;
        _communityIsError = false;
      } else {
        _communityBanner = switchRes.errorCode != null
            ? '${switchRes.message} (${switchRes.errorCode})'
            : switchRes.message;
        _communityTraceId = switchRes.traceId;
        _communityIsError = true;
      }
    });
    if (switchRes.success) {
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
    final CommunitySummaryModel active = widget.facade.loadActiveCommunity();
    final List<String> publicRelays = widget.facade.loadPublicRelays();
    final double bottomSafe = effectiveBottomSafeInset(context);

    return AnnotatedRegion<SystemUiOverlayStyle>(
      value: KijijiTokens.darkHeaderOverlayStyle,
      child: Scaffold(
        key: const Key('community_relays_page'),
        backgroundColor: KijijiTokens.surfaceEspresso,
        resizeToAvoidBottomInset: true,
        body: Column(
          children: <Widget>[
            // Deep Espresso Top Bar
            SafeArea(
              bottom: false,
              child: Padding(
                padding: const EdgeInsets.fromLTRB(8, 8, 16, 12),
                child: Row(
                  children: <Widget>[
                    SizedBox(
                      width: 44,
                      height: 44,
                      child: IconButton(
                        key: const Key('communities_sheet_close_btn'),
                        tooltip: 'Back',
                        icon: const KijijiStiftIcon(
                          StiftIconId.arrowLeft,
                          color: Color(0xFFFFFFFF),
                        ),
                        onPressed: () => Navigator.of(context).pop(),
                      ),
                    ),
                    const SizedBox(width: 4),
                    const Expanded(
                      child: Text(
                        'Community & Relays',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 18,
                          fontWeight: FontWeight.w800,
                          color: Color(0xFFFFFFFF),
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
                  top: Radius.circular(KijijiTokens.sheetTopRadius),
                ),
                child: ColoredBox(
                  color: KijijiTokens.surfacePaper,
                  child: Padding(
                    key: const Key('community_relays_bottom_safe_inset'),
                    padding: EdgeInsets.only(bottom: bottomSafe),
                    child: SingleChildScrollView(
                      key: const Key('communities_relays_sheet'),
                      physics: const AlwaysScrollableScrollPhysics(),
                      keyboardDismissBehavior:
                          ScrollViewKeyboardDismissBehavior.onDrag,
                      padding: const EdgeInsets.fromLTRB(16, 16, 16, 40),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: <Widget>[
                          // P2: Calm Tourist role banner whenever visiting as a guest
                          if (widget.facade.isActiveMemberTourist) ...<Widget>[
                            BorderlessCard(
                              key: const Key('communities_tourist_role_banner'),
                              color: KijijiTokens.statusCautionTint,
                              padding: const EdgeInsets.all(14),
                              child: Row(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: <Widget>[
                                  const Padding(
                                    padding: EdgeInsets.only(top: 1),
                                    child: KijijiStiftIcon(
                                      StiftIconId.compass,
                                      size: 18,
                                      color: KijijiTokens.statusCaution,
                                    ),
                                  ),
                                  const SizedBox(width: 10),
                                  Expanded(
                                    child: Text(
                                      AppStrings.t(
                                        resolveAppLanguage(context),
                                        'tourist_mode_banner',
                                      ),
                                      style: const TextStyle(
                                        fontSize: 12.5,
                                        height: 1.4,
                                        fontWeight: FontWeight.w600,
                                        color: KijijiTokens.inkPrimary,
                                      ),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                            const SizedBox(height: 12),
                          ],

                          // Card 1: My Community (1 Active Community + 1-tap switcher when joined > 1!)
                          _buildMyCommunityCard(active),
                          const SizedBox(height: 12),

                          // Card 2: Switch Community
                          _buildSwitchCommunityCard(),
                          const SizedBox(height: 12),

                          // Card 3: Relays & Sync
                          _buildRelaysSyncCard(active, publicRelays),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildMyCommunityCard(CommunitySummaryModel active) {
    final bool hasJoinedLive = !_useLiveMode ||
        (active.isJoined &&
            active.relayUrl.trim().isNotEmpty &&
            !AppRuntimeFacade.isPlaceholderRelayUrl(active.relayUrl));

    return BorderlessCard(
      key: const Key('my_community_active_card'),
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                key: const Key('connections_community_emblem'),
                width: 48,
                height: 48,
                decoration: BoxDecoration(
                  color: KijijiTokens.surfaceSunGold,
                  borderRadius: BorderRadius.circular(14),
                ),
                alignment: Alignment.center,
                child: const KijijiStiftIcon(
                  StiftIconId.globe,
                  size: 24,
                  color: KijijiTokens.surfaceEspresso,
                  semanticLabel: 'My Community',
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    const Text(
                      'MY COMMUNITY',
                      style: TextStyle(
                        fontSize: 10.5,
                        fontWeight: FontWeight.w800,
                        letterSpacing: 0.7,
                        color: KijijiTokens.accentBitcoinInk,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      hasJoinedLive ? active.name : 'No community joined yet',
                      key: const Key('active_community_title'),
                      style: const TextStyle(
                        fontSize: 17,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          if (hasJoinedLive) ...<Widget>[
            const SizedBox(height: 12),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: <Widget>[
                Container(
                  key: Key('active_community_badge_${active.id}'),
                  padding:
                      const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceEspresso,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: const Text(
                    'Active',
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.accentBitcoin,
                    ),
                  ),
                ),
                if (!_useLiveMode || active.approxMemberCount > 0)
                  _infoPill('~${active.approxMemberCount} neighbors'),
                if (!_useLiveMode || active.verifiedMerchantCount > 0)
                  _infoPill('${active.verifiedMerchantCount} local shops'),
                _infoPill(active.localCurrency),
              ],
            ),
            const SizedBox(height: 12),
            const Text(
              'Your lessons, local market, community feed, and weather all follow your active community.',
              style: TextStyle(
                fontSize: 13,
                height: 1.4,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            Builder(
              builder: (BuildContext ctx) {
                final List<CommunitySummaryModel> joinedList = widget.facade
                    .loadJoinedCommunities()
                    .where((CommunitySummaryModel c) => c.isJoined)
                    .toList(growable: false);
                if (joinedList.length <= 1) {
                  return const SizedBox.shrink();
                }
                final AppLanguage lang = resolveAppLanguage(ctx);
                return Padding(
                  padding: const EdgeInsets.only(top: 12),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        AppStrings.t(lang, 'switch_community_title'),
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                      const SizedBox(height: 8),
                      SingleChildScrollView(
                        key: const Key('communities_quick_switcher_row'),
                        scrollDirection: Axis.horizontal,
                        child: Row(
                          children: joinedList.map((CommunitySummaryModel c) {
                            final bool isCurrent = c.id == active.id;
                            return Padding(
                              padding: const EdgeInsetsDirectional.only(end: 8),
                              child: ChoiceChip(
                                key: Key('quick_switch_community_${c.id}'),
                                label: Text(c.shortName.isNotEmpty
                                    ? c.shortName
                                    : c.name),
                                materialTapTargetSize:
                                    MaterialTapTargetSize.padded,
                                showCheckmark: false,
                                selected: isCurrent,
                                selectedColor: KijijiTokens.surfaceEspresso,
                                backgroundColor: KijijiTokens.surfacePaper,
                                side: BorderSide.none,
                                labelStyle: TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w800,
                                  color: isCurrent
                                      ? const Color(0xFFFFFFFF)
                                      : KijijiTokens.inkPrimary,
                                ),
                                onSelected: isCurrent
                                    ? null
                                    : (_) {
                                        final CommunityOperationResult res =
                                            widget.facade
                                                .switchActiveCommunity(c.id);
                                        if (!mounted) return;
                                        setState(() {
                                          _communityBanner = res.success
                                              ? 'Switched to ${c.name}.'
                                              : friendlyWalletErrorMessage(
                                                  lang,
                                                  res.errorCode,
                                                );
                                          _communityIsError = !res.success;
                                        });
                                        if (res.success) {
                                          widget.onCommunityChanged();
                                        }
                                      },
                              ),
                            );
                          }).toList(growable: false),
                        ),
                      ),
                    ],
                  ),
                );
              },
            ),
          ] else ...<Widget>[
            const SizedBox(height: 12),
            const Text(
              'Enter your community address and invite code below to join your local community.',
              style: TextStyle(
                fontSize: 13,
                height: 1.4,
                color: KijijiTokens.inkSecondary,
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildSwitchCommunityCard() {
    final bool liveMode = _useLiveMode;
    return BorderlessCard(
      key: const Key('switch_community_card'),
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                key: const Key('switch_community_medallion'),
                width: 42,
                height: 42,
                decoration: BoxDecoration(
                  color: KijijiTokens.surfaceSunGold,
                  borderRadius: BorderRadius.circular(13),
                ),
                child: Center(
                  child: KijijiStiftIcon(
                    liveMode ? StiftIconId.qrScan : StiftIconId.people,
                    size: 21,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  liveMode ? 'Join or Switch Community' : 'Switch Community',
                  style: const TextStyle(
                    fontSize: 15.5,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            liveMode
                ? 'Enter your community address (or paste a nostr+community:// invite link) and invite code to preview and join.'
                : 'Visiting or moving? Ask a local member or merchant for an invite code. Your messages, posts, and wallet history always stay safely saved on your device — you simply pause participating in your previous community until you switch back.',
            style: const TextStyle(
              fontSize: 12.5,
              height: 1.42,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          if (widget.suggestedCommunityName != null &&
              widget.suggestedCommunityName!.trim().isNotEmpty) ...<Widget>[
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
              decoration: BoxDecoration(
                color: KijijiTokens.surfaceSunGold,
                borderRadius: BorderRadius.circular(12),
              ),
              child: Text(
                'Switching to: ${widget.suggestedCommunityName!}',
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w800,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
            ),
          ],
          const SizedBox(height: 12),
          if (liveMode) ...<Widget>[
            const Text(
              'Community Address or Invite Link',
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 6),
            Directionality(
              textDirection: TextDirection.ltr,
              child: TextField(
                key: const Key('community_relay_url_input'),
                controller: _communityRelayController,
                autocorrect: false,
                enableSuggestions: false,
                keyboardType: TextInputType.url,
                scrollPadding: _keyboardSafeScrollPadding,
                decoration: InputDecoration(
                  hintText: 'relay.yourcommunity.org',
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
            const Text(
              'Invite Code',
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 6),
            Directionality(
              textDirection: TextDirection.ltr,
              child: TextField(
                key: const Key('community_invite_code_input'),
                controller: _inviteCodeController,
                autocorrect: false,
                enableSuggestions: false,
                scrollPadding: _keyboardSafeScrollPadding,
                decoration: InputDecoration(
                  hintText: 'KIJIJI-XXXX-XXXX',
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
          ] else ...<Widget>[
            const Text(
              'Invite Code',
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 6),
            TextField(
              key: const Key('community_invite_code_input'),
              controller: _inviteCodeController,
              autocorrect: false,
              enableSuggestions: false,
              scrollPadding: _keyboardSafeScrollPadding,
              decoration: InputDecoration(
                hintText: widget.facade.supportsDemoBackupUnlock
                    ? 'Demo code: KIJIJI-KILIFI-2026'
                    : 'Ask a local member or merchant',
                isDense: true,
                filled: true,
                fillColor: KijijiTokens.surfacePaper,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
            const SizedBox(height: 6),
            InkWell(
              key: const Key('community_relay_url_toggle'),
              onTap: () => setState(
                () => _showCustomServerAddress = !_showCustomServerAddress,
              ),
              borderRadius: BorderRadius.circular(10),
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 8),
                child: Row(
                  children: <Widget>[
                    const Expanded(
                      child: Text(
                        'Custom server address (optional)',
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w700,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ),
                    KijijiStiftIcon(
                      _showCustomServerAddress
                          ? StiftIconId.chevronUp
                          : StiftIconId.chevronDown,
                      size: 18,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ],
                ),
              ),
            ),
            if (_showCustomServerAddress) ...<Widget>[
              TextField(
                key: const Key('community_relay_url_input'),
                controller: _communityRelayController,
                autocorrect: false,
                enableSuggestions: false,
                scrollPadding: _keyboardSafeScrollPadding,
                decoration: InputDecoration(
                  labelText: 'Community Server Address',
                  hintText: 'relay.yourcommunity.org',
                  isDense: true,
                  filled: true,
                  fillColor: KijijiTokens.surfacePaper,
                  border: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(14),
                    borderSide: BorderSide.none,
                  ),
                ),
              ),
              const SizedBox(height: 10),
            ],
            const SizedBox(height: 6),
          ],
          Row(
            children: <Widget>[
              Expanded(
                child: OutlinedButton(
                  key: const Key('community_preview_invite_btn'),
                  onPressed: _isCommunityBusy ? null : _previewInvite,
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 8,
                    ),
                  ),
                  child: Text(
                    _isPreviewingLive ? 'Checking…' : 'Preview',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                flex: 2,
                child: FilledButton(
                  key: const Key('community_join_btn'),
                  onPressed:
                      _isCommunityBusy ? null : _switchCommunityWithInvite,
                  style: FilledButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 8,
                    ),
                  ),
                  child: Text(
                    _isJoiningLive
                        ? 'Joining…'
                        : (liveMode ? 'Join Community' : 'Switch Community'),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ),
            ],
          ),
          if (_communityBanner != null) ...<Widget>[
            const SizedBox(height: 10),
            Container(
              key: _communityIsError
                  ? const Key('community_error_banner')
                  : const Key('community_success_banner'),
              width: double.infinity,
              padding: const EdgeInsets.all(11),
              decoration: BoxDecoration(
                color: _communityIsError
                    ? KijijiTokens.statusDangerTint
                    : KijijiTokens.statusPositiveTint,
                borderRadius: BorderRadius.circular(14),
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
                          ? KijijiTokens.statusDanger
                          : KijijiTokens.statusPositiveInk,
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
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ],
          if (_livePreview != null) ...<Widget>[
            const SizedBox(height: 12),
            _buildLivePreviewCard(_livePreview!),
          ] else if (_closedPreview != null) ...<Widget>[
            const SizedBox(height: 12),
            Container(
              key: const Key('community_closed_preview_card'),
              width: double.infinity,
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: KijijiTokens.surfacePaper,
                borderRadius: BorderRadius.circular(16),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  const Text(
                    'COMMUNITY PREVIEW',
                    style: TextStyle(
                      fontSize: 10,
                      fontWeight: FontWeight.w800,
                      letterSpacing: 0.7,
                      color: KijijiTokens.accentBitcoinInk,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    _closedPreview!.name,
                    style: const TextStyle(
                      fontSize: 14.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    _closedPreview!.welcomeSummary,
                    style: const TextStyle(
                      fontSize: 12.5,
                      height: 1.35,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 6,
                    runSpacing: 4,
                    children: <Widget>[
                      _previewChip(
                        '~${_closedPreview!.approxMemberCount} neighbors',
                      ),
                      _previewChip(
                        '${_closedPreview!.verifiedMerchantCount} local shops',
                      ),
                      _previewChip(_closedPreview!.localCurrency),
                      _previewChip('Members Only'),
                    ],
                  ),
                  const SizedBox(height: 6),
                  const Text(
                    'Only basic public details are shown before you switch.',
                    style: TextStyle(
                      fontSize: 11.5,
                      color: KijijiTokens.inkMuted,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildLivePreviewCard(Nip11CommunityPreviewDto preview) {
    final DirectoryCard7Fields card = preview.directoryCard;
    return Container(
      key: const Key('community_closed_preview_card'),
      width: double.infinity,
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: KijijiTokens.surfacePaper,
        borderRadius: BorderRadius.circular(16),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Text(
            'COMMUNITY PREVIEW',
            style: TextStyle(
              fontSize: 10,
              fontWeight: FontWeight.w800,
              letterSpacing: 0.7,
              color: KijijiTokens.accentBitcoinInk,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            card.name,
            style: const TextStyle(
              fontSize: 14.5,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            card.welcomeSummary,
            style: const TextStyle(
              fontSize: 12.5,
              height: 1.35,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 6,
            runSpacing: 4,
            children: <Widget>[
              _previewChip('~${card.approxMemberCount} neighbors'),
              _previewChip('${card.verifiedMerchantCount} local shops'),
              _previewChip(card.localCurrency),
              if (card.supportedLanguages.isNotEmpty)
                _previewChip(card.supportedLanguages.join(', ').toUpperCase()),
              if (card.hasPublicClassroomPreview ||
                  card.publicClassroomPreviewRefs.isNotEmpty)
                _previewChip('Public lessons'),
              _previewChip(preview.authRequired ? 'Members Only' : 'Open'),
            ],
          ),
          const SizedBox(height: 6),
          Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              preview.canonicalWssUrl,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                fontSize: 11.5,
                fontFamily: 'monospace',
                color: KijijiTokens.inkMuted,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildRelaysSyncCard(
    CommunitySummaryModel active,
    List<String> publicRelays,
  ) {
    return BorderlessCard(
      key: const Key('relays_sync_card'),
      padding: const EdgeInsets.all(16),
      child: Column(
        key: const Key('relays_sync_section'),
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
                child: Text(
                  'Relays & Sync',
                  style: TextStyle(
                    fontSize: 15.5,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          const Text(
            'Your Community Server (Private) keeps your community\'s posts, lessons, and private chats strictly inside your community. Public Nostr Relays (International) let you follow and post on global Nostr without ever sharing private community posts.',
            style: TextStyle(
              fontSize: 12.5,
              height: 1.42,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 12),

          // Sprint K Bug #5: Sync & Outbox Status panel inside Connections (moved cleanly out of top header)
          Builder(
            builder: (BuildContext ctx) {
              final AppLanguage lang = resolveAppLanguage(ctx);
              final SyncStatusDto? sync = _syncStatus;
              final int localQ = sync?.pendingLocalOutboxCount ?? 0;
              final int publicQ = sync?.pendingPublicOutboxCount ?? 0;
              final int totalQ = sync?.pendingOutboxCount ?? 0;
              final bool isOffline =
                  sync?.connectivity == SyncConnectivityState.offline;
              final bool isDisconnected =
                  sync?.connectivity == SyncConnectivityState.disconnected;
              final String statusSummary;
              if (isOffline) {
                statusSummary = totalQ > 0
                    ? 'Offline · $totalQ queued'
                    : 'Offline';
              } else if (isDisconnected) {
                statusSummary = 'Disconnected';
              } else if (totalQ > 0) {
                final List<String> parts = <String>[
                  if (localQ > 0) '$localQ community queued',
                  if (publicQ > 0) '$publicQ public queued',
                ];
                statusSummary = parts.isNotEmpty
                    ? parts.join(' · ')
                    : '$totalQ queued';
              } else {
                statusSummary = 'Synced';
              }
              return Container(
                key: const Key('connections_sync_outbox_card'),
                width: double.infinity,
                margin: const EdgeInsets.only(bottom: 12),
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.circular(14),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        KijijiStiftIcon(
                          isOffline
                              ? StiftIconId.wifiOff
                              : (isDisconnected
                                  ? StiftIconId.cloudOff
                                  : StiftIconId.sync),
                          size: 18,
                          color: isOffline || isDisconnected
                              ? KijijiTokens.statusCaution
                              : (totalQ > 0
                                  ? KijijiTokens.accentBitcoinInk
                                  : KijijiTokens.statusPositiveInk),
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Text(
                                AppStrings.t(
                                  lang,
                                  'connections_sync_status_title',
                                ),
                                style: const TextStyle(
                                  fontSize: 12.5,
                                  fontWeight: FontWeight.w800,
                                  color: KijijiTokens.inkPrimary,
                                ),
                              ),
                              Text(
                                statusSummary,
                                key: const Key('connections_sync_status_text'),
                                style: const TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w700,
                                  color: KijijiTokens.inkSecondary,
                                  fontFeatures: KijijiTokens.tabularFigures,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 10),
                    SizedBox(
                      width: double.infinity,
                      child: OutlinedButton.icon(
                        key: const Key('connections_inspect_outbox_btn'),
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(44, 44),
                          backgroundColor: KijijiTokens.surfaceCardWhite,
                          foregroundColor: KijijiTokens.inkPrimary,
                          side: BorderSide.none,
                          shape: RoundedRectangleBorder(
                            borderRadius: BorderRadius.circular(12),
                          ),
                        ),
                        onPressed: () {
                          showOutboxQueueInspectorSheet(
                            context: ctx,
                            facade: widget.facade,
                            onChanged: () {
                              _refreshSyncStatus().ignore();
                              widget.onCommunityChanged();
                            },
                          ).ignore();
                        },
                        icon: const KijijiStiftIcon(
                          StiftIconId.sync,
                          size: 16,
                          color: KijijiTokens.inkPrimary,
                        ),
                        label: Text(
                          AppStrings.t(
                            lang,
                            'connections_inspect_outbox_btn',
                          ),
                          style: const TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w800,
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
              );
            },
          ),

          // Locked Private Community Server Row
          Container(
            key: const Key('locked_community_relay_card'),
            width: double.infinity,
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.padlock,
                  size: 18,
                  color: KijijiTokens.statusPositive,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Wrap(
                        spacing: 6,
                        runSpacing: 4,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: <Widget>[
                          const Text(
                            'Community Server (Private)',
                            style: TextStyle(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                          Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 7,
                              vertical: 2,
                            ),
                            decoration: BoxDecoration(
                              color: KijijiTokens.statusPositiveTint,
                              borderRadius: BorderRadius.circular(999),
                            ),
                            child: const Text(
                              'Members Only',
                              style: TextStyle(
                                fontSize: 10.5,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.statusPositiveInk,
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 3),
                      Directionality(
                        textDirection: TextDirection.ltr,
                        child: Text(
                          active.relayUrl.trim().isNotEmpty
                              ? active.relayUrl
                              : 'No community server connected yet',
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
              ],
            ),
          ),
          const SizedBox(height: 10),
          SizedBox(
            width: double.infinity,
            child: OutlinedButton.icon(
              key: const Key('communities_sync_now_btn'),
              onPressed: (_syncingNow ||
                      (_useLiveMode &&
                          active.relayUrl.trim().isEmpty &&
                          publicRelays.isEmpty))
                  ? null
                  : () => _syncNow().ignore(),
              style: OutlinedButton.styleFrom(
                minimumSize: const Size(double.infinity, 48),
              ),
              icon: const KijijiStiftIcon(StiftIconId.sync, size: 17),
              label: Text(_syncingNow ? 'Syncing…' : 'Sync Community Now'),
            ),
          ),
          const SizedBox(height: 14),

          const Text(
            'PUBLIC NOSTR RELAYS (INTERNATIONAL)',
            style: TextStyle(
              fontSize: 10.5,
              fontWeight: FontWeight.w800,
              letterSpacing: 0.6,
              color: KijijiTokens.inkMuted,
            ),
          ),
          const SizedBox(height: 8),

          if (publicRelays.isEmpty)
            const Padding(
              padding: EdgeInsets.only(bottom: 8),
              child: Text(
                'Add a public relay to browse International.',
                style: TextStyle(
                  fontSize: 12.5,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
            )
          else
            ...publicRelays.asMap().entries.map(
              (MapEntry<int, String> entry) {
                return Container(
                  margin: const EdgeInsets.only(bottom: 6),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 10,
                    vertical: 4,
                  ),
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfacePaper,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Row(
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.globe,
                        size: 16,
                        color: KijijiTokens.inkSecondary,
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
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                        ),
                      ),
                      SizedBox(
                        width: 44,
                        height: 44,
                        child: IconButton(
                          key: Key('remove_public_relay_${entry.key}'),
                          tooltip: 'Remove relay',
                          icon: const KijijiStiftIcon(
                            StiftIconId.trash,
                            size: 18,
                            color: KijijiTokens.inkMuted,
                          ),
                          onPressed: () {
                            setState(() {
                              widget.facade.removePublicRelay(entry.value);
                            });
                          },
                        ),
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
                  scrollPadding: _keyboardSafeScrollPadding,
                  decoration: InputDecoration(
                    hintText: 'wss://relay.example.org',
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
                key: const Key('add_public_relay_btn'),
                onPressed: _addPublicRelay,
                style: FilledButton.styleFrom(
                  minimumSize: const Size(44, 44),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 10,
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
                    ? KijijiTokens.statusDangerTint
                    : KijijiTokens.statusPositiveTint,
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
                          ? KijijiTokens.statusDanger
                          : KijijiTokens.statusPositiveInk,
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
    );
  }

  Widget _infoPill(String text) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
      decoration: BoxDecoration(
        color: KijijiTokens.surfacePaper,
        borderRadius: BorderRadius.circular(999),
      ),
      child: Text(
        text,
        style: const TextStyle(
          fontSize: 11.5,
          fontWeight: FontWeight.w700,
          color: KijijiTokens.inkSecondary,
        ),
      ),
    );
  }

  Widget _previewChip(String text) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceCardWhite,
        borderRadius: BorderRadius.circular(999),
      ),
      child: Text(
        text,
        style: const TextStyle(
          fontSize: 11,
          fontWeight: FontWeight.w700,
          color: KijijiTokens.inkSecondary,
        ),
      ),
    );
  }
}
