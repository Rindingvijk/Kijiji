/// Expandable Hybrid Group Chat Sheet (`ADR-0006` §10.2).
///
/// Supports Official Role Groups, Member Community Groups, and Private E2EE Groups:
/// - Smooth `DraggableScrollableSheet` (`0.84 -> 1.0`, `28px -> 0px` top corner radius)
/// - Per-screen `FLAG_SECURE` via `ScreenSecurityController` strictly whenever
///   `group.kind == ChatGroupKind.privateE2ee`
/// - Clean header with privacy badge + `⋯` overflow menu (**Leave Group**;
///   **Archive Group** with reason for Steward/Creator on `communityNip29` ONLY —
///   NEVER Steward-archive on `privateE2ee`!)
/// - Automatically calls `facade.markChatThreadRead(group.id)` on open & message send
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`,
/// `lib/core/security/`, or `rust_ffi_runtime_facade.dart` imports. Strictly Stift icons only.

import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

enum _GroupChatMenuAction { leave, archive }

Future<void> showGroupChatSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required ChatGroupModel initialGroup,
  required VoidCallback onStateChanged,
  VoidCallback? onThreadRead,
  ValueChanged<String>? onOpenProfile,
  ScreenSecurityController? screenSecurity,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return GroupChatSheet(
        facade: facade,
        initialGroup: initialGroup,
        onStateChanged: onStateChanged,
        onThreadRead: onThreadRead,
        onOpenProfile: onOpenProfile,
        screenSecurity: screenSecurity,
      );
    },
  );
}

class GroupChatSheet extends StatefulWidget {
  const GroupChatSheet({
    super.key,
    required this.facade,
    required this.initialGroup,
    required this.onStateChanged,
    this.onThreadRead,
    this.onOpenProfile,
    this.screenSecurity,
  });

  final AppRuntimeFacade facade;
  final ChatGroupModel initialGroup;
  final VoidCallback onStateChanged;
  final VoidCallback? onThreadRead;
  final ValueChanged<String>? onOpenProfile;
  final ScreenSecurityController? screenSecurity;

  @override
  State<GroupChatSheet> createState() => _GroupChatSheetState();
}

class _GroupChatSheetState extends State<GroupChatSheet> {
  static const double _kInitialExtent = 0.84;
  static const double _kMinExtent = 0.50;
  static const double _kMaxExtent = 1.0;

  final DraggableScrollableController _sheetController =
      DraggableScrollableController();
  final TextEditingController _messageController = TextEditingController();

  double _sheetExtent = _kInitialExtent;
  String? _errorMessage;
  String? _errorTraceId;
  ScreenSecurityController? _activeScreenSecurity;
  bool _securityLockHeld = false;

  static bool _requiresScreenSecurity(ChatGroupModel group) =>
      group.kind == ChatGroupKind.privateE2ee ||
      group.kind == ChatGroupKind.roleChannel;

  @override
  void initState() {
    super.initState();
    _sheetController.addListener(_onExtentChanged);
    widget.facade.markChatThreadRead(widget.initialGroup.id);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        (widget.onThreadRead ?? widget.onStateChanged)();
      }
    });
    if (_requiresScreenSecurity(widget.initialGroup)) {
      _activeScreenSecurity = widget.screenSecurity ??
          ScreenSecurityScope.readOf(context) ??
          ScreenSecurityController.shared;
      _securityLockHeld = true;
      _activeScreenSecurity!.acquireSensitiveLock().ignore();
    }
  }

  @override
  void didUpdateWidget(covariant GroupChatSheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (_securityLockHeld &&
        !identical(oldWidget.screenSecurity, widget.screenSecurity)) {
      final ScreenSecurityController? previous = _activeScreenSecurity;
      final ScreenSecurityController next = widget.screenSecurity ??
          ScreenSecurityScope.readOf(context) ??
          ScreenSecurityController.shared;
      if (!identical(previous, next)) {
        _activeScreenSecurity = next;
        next.acquireSensitiveLock().ignore();
        previous?.releaseSensitiveLock().ignore();
      }
    }
  }

  void _onExtentChanged() {
    if (!mounted || !_sheetController.isAttached) return;
    final double next = _sheetController.size.clamp(_kMinExtent, _kMaxExtent);
    if ((next - _sheetExtent).abs() > 0.004) {
      setState(() => _sheetExtent = next);
    }
  }

  @override
  void dispose() {
    _sheetController.removeListener(_onExtentChanged);
    _sheetController.dispose();
    if (_securityLockHeld) {
      _securityLockHeld = false;
      _activeScreenSecurity?.releaseSensitiveLock().ignore();
      _activeScreenSecurity = null;
    }
    _messageController.dispose();
    super.dispose();
  }

  ChatGroupModel _resolveCurrentGroup() {
    for (final ChatGroupModel g in widget.facade.loadChatGroups()) {
      if (g.id == widget.initialGroup.id) return g;
    }
    return widget.initialGroup;
  }

  void _sendMessage(ChatGroupModel group) {
    final String body = _messageController.text.trim();
    if (body.isEmpty) return;
    final GroupMessageOperationResult res = widget.facade.sendGroupChatMessage(
      groupId: group.id,
      content: body,
    );
    if (res.success) {
      widget.facade.markChatThreadRead(group.id);
      setState(() {
        _messageController.clear();
        _errorMessage = null;
        _errorTraceId = null;
      });
      widget.onStateChanged();
    } else {
      setState(() {
        _errorMessage = res.errorCode != null
            ? '${res.message} (${res.errorCode})'
            : res.message;
        _errorTraceId = res.traceId;
      });
    }
  }

  Future<void> _handleMenuAction(
    BuildContext context,
    ChatGroupModel group,
    _GroupChatMenuAction action,
  ) async {
    if (action == _GroupChatMenuAction.leave) {
      final bool? confirmed = await showDialog<bool>(
        context: context,
        builder: (BuildContext dialogContext) {
          return AlertDialog(
            key: const Key('group_chat_leave_confirm_dialog'),
            backgroundColor: KijijiTokens.surfaceCardWhite,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(22),
            ),
            title: Text(
              'Leave ${group.name}?',
              style: const TextStyle(
                fontSize: 16.5,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.inkPrimary,
              ),
            ),
            content: const Text(
              'You will stop receiving new messages from this group until you rejoin.',
              style: TextStyle(
                fontSize: 13.5,
                height: 1.4,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            actions: <Widget>[
              TextButton(
                key: const Key('group_chat_leave_cancel_btn'),
                style: TextButton.styleFrom(minimumSize: const Size(44, 44)),
                onPressed: () => Navigator.of(dialogContext).pop(false),
                child: const Text('Cancel'),
              ),
              FilledButton(
                key: const Key('group_chat_leave_confirm_btn'),
                style: FilledButton.styleFrom(
                  backgroundColor: KijijiTokens.statusDanger,
                  foregroundColor: const Color(0xFFFFFFFF),
                  minimumSize: const Size(44, 44),
                ),
                onPressed: () => Navigator.of(dialogContext).pop(true),
                child: const Text('Leave Group'),
              ),
            ],
          );
        },
      );
      if (!mounted || confirmed != true) return;
      final ChatGroupOperationResult res = widget.facade.joinOrLeaveChatGroup(
        groupId: group.id,
        join: false,
      );
      if (!mounted) return;
      if (res.success) {
        widget.onStateChanged();
        if (context.mounted) {
          Navigator.of(context).pop();
        }
      } else {
        setState(() {
          _errorMessage = res.message;
          _errorTraceId = res.traceId;
        });
      }
      return;
    }

    if (action == _GroupChatMenuAction.archive) {
      // Strictly never allow Steward archive on Private E2EE groups!
      if (group.kind != ChatGroupKind.communityNip29 || !group.canModerate) {
        return;
      }
      final String? confirmedReason = await showDialog<String>(
        context: context,
        builder: (BuildContext _) => const _ArchiveGroupReasonDialog(),
      );
      if (!mounted || confirmedReason == null || confirmedReason.isEmpty) {
        return;
      }
      final ChatGroupOperationResult res = widget.facade.archiveChatGroup(
        groupId: group.id,
        reason: confirmedReason,
      );
      if (!mounted) return;
      if (res.success) {
        widget.onStateChanged();
        Navigator.of(context).pop();
      } else {
        setState(() {
          _errorMessage = res.message;
          _errorTraceId = res.traceId;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final ChatGroupModel group = _resolveCurrentGroup();
    final List<GroupChatMessageModel> messages =
        widget.facade.loadGroupChatMessages(group.id);
    final bool isPrivateE2ee = group.kind == ChatGroupKind.privateE2ee;
    final bool isRoleChannel = group.kind == ChatGroupKind.roleChannel;
    final bool showArchive =
        group.kind == ChatGroupKind.communityNip29 && group.canModerate;
    final bool showLeave = !isRoleChannel && group.isJoined;

    final String privacyBadgeText = isPrivateE2ee
        ? 'E2EE · ${group.memberCount} members'
        : (isRoleChannel
            ? 'Role Group · ${group.memberCount} members'
            : 'Community · ${group.memberCount} members');

    final double expandProgress =
        ((_sheetExtent - _kInitialExtent) / (_kMaxExtent - _kInitialExtent))
            .clamp(0.0, 1.0);
    final double dynamicTopRadius =
        KijijiTokens.sheetTopRadius * (1.0 - expandProgress);
    final double padTop = MediaQuery.paddingOf(context).top;
    final double viewPadTop = MediaQuery.viewPaddingOf(context).top;
    final double topSafe = viewPadTop > padTop ? viewPadTop : padTop;
    final double effectiveTopSafe = topSafe * expandProgress;
    final double bottomInset = MediaQuery.viewInsetsOf(context).bottom;
    final double bottomSafe = effectiveBottomSafeInset(context);
    final double maxBubbleWidth =
        math.min(264.0, MediaQuery.sizeOf(context).width * 0.76);

    return DraggableScrollableSheet(
      controller: _sheetController,
      initialChildSize: _kInitialExtent,
      minChildSize: _kMinExtent,
      maxChildSize: _kMaxExtent,
      expand: false,
      builder: (BuildContext sheetContext, ScrollController scrollController) {
        return ClipRRect(
          key: const Key('group_chat_sheet'),
          borderRadius: BorderRadius.vertical(
            top: Radius.circular(dynamicTopRadius),
          ),
          child: Material(
            color: KijijiTokens.surfaceCardWhite,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Padding(
                  padding: EdgeInsets.only(top: effectiveTopSafe + 8, bottom: 4),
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
                Padding(
                  padding: const EdgeInsetsDirectional.fromSTEB(16, 2, 8, 8),
                  child: Row(
                    children: <Widget>[
                      Container(
                        width: 38,
                        height: 38,
                        decoration: BoxDecoration(
                          color: isPrivateE2ee
                              ? KijijiTokens.surfaceEspresso
                              : (isRoleChannel
                                  ? KijijiTokens.surfaceSunGold
                                  : KijijiTokens.surfacePaper),
                          shape: BoxShape.circle,
                        ),
                        child: KijijiStiftIcon(
                          isPrivateE2ee
                              ? StiftIconId.padlock
                              : (isRoleChannel
                                  ? StiftIconId.userShield
                                  : StiftIconId.people),
                          size: 18,
                          color: isPrivateE2ee
                              ? KijijiTokens.accentBitcoin
                              : KijijiTokens.surfaceEspresso,
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              group.name,
                              key: const Key('group_chat_title'),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 16,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                            Text(
                              privacyBadgeText,
                              key: const Key('group_chat_privacy_badge'),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.inkSecondary,
                              ),
                            ),
                          ],
                        ),
                      ),
                      if (showLeave || showArchive)
                        PopupMenuButton<_GroupChatMenuAction>(
                          key: const Key('group_chat_more_btn'),
                          tooltip: 'Group options',
                          onSelected: (_GroupChatMenuAction act) =>
                              _handleMenuAction(context, group, act),
                          itemBuilder: (_) =>
                              <PopupMenuEntry<_GroupChatMenuAction>>[
                            if (showLeave)
                              const PopupMenuItem<_GroupChatMenuAction>(
                                key: Key('group_chat_leave_item'),
                                value: _GroupChatMenuAction.leave,
                                child: Text('Leave Group'),
                              ),
                            if (showArchive)
                              const PopupMenuItem<_GroupChatMenuAction>(
                                key: Key('group_chat_archive_item'),
                                value: _GroupChatMenuAction.archive,
                                child: Text(
                                  'Archive Group',
                                  style: TextStyle(
                                    color: KijijiTokens.statusDanger,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                              ),
                          ],
                          icon: const KijijiStiftIcon(
                            StiftIconId.more,
                            size: 20,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      SizedBox(
                        width: 44,
                        height: 44,
                        child: IconButton(
                          key: const Key('group_chat_close_btn'),
                          tooltip: 'Close',
                          onPressed: () => Navigator.of(context).pop(),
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

                Expanded(
                  child: messages.isEmpty
                      ? ListView(
                          controller: scrollController,
                          padding: const EdgeInsets.all(24),
                          children: <Widget>[
                            Text(
                              group.description.isNotEmpty
                                  ? group.description
                                  : 'No messages yet. Say hello to the group!',
                              textAlign: TextAlign.center,
                              style: const TextStyle(
                                fontSize: 13.5,
                                color: KijijiTokens.inkMuted,
                              ),
                            ),
                          ],
                        )
                      : ListView.builder(
                          controller: scrollController,
                          padding:
                              const EdgeInsetsDirectional.fromSTEB(12, 12, 12, 14),
                          itemCount: messages.length,
                          itemBuilder: (_, int i) {
                            final GroupChatMessageModel msg = messages[i];
                            final bool outgoing = msg.isOutgoing;
                            final bool prevSameSender = i > 0 &&
                                messages[i - 1].isOutgoing == outgoing &&
                                messages[i - 1].senderPubkey ==
                                    msg.senderPubkey;
                            final bool nextSameSender =
                                (i + 1) < messages.length &&
                                    messages[i + 1].isOutgoing == outgoing &&
                                    messages[i + 1].senderPubkey ==
                                        msg.senderPubkey;
                            final double bottomGap =
                                nextSameSender ? 3.0 : 8.0;

                            final Widget timeWidget = Directionality(
                              textDirection: TextDirection.ltr,
                              child: Padding(
                                padding: const EdgeInsets.only(bottom: 2),
                                child: Text(
                                  msg.timestampLabel,
                                  key: Key('group_msg_time_${msg.id}'),
                                  style: const TextStyle(
                                    fontSize: 10,
                                    fontWeight: FontWeight.w600,
                                    color: KijijiTokens.inkMuted,
                                    fontFeatures: KijijiTokens.tabularFigures,
                                  ),
                                ),
                              ),
                            );

                            final Widget bubble = ConstrainedBox(
                              constraints: BoxConstraints(
                                maxWidth: math.max(120, maxBubbleWidth - 46),
                              ),
                              child: Container(
                                key: Key('group_msg_bubble_${msg.id}'),
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 11,
                                  vertical: 6,
                                ),
                                decoration: BoxDecoration(
                                  color: outgoing
                                      ? KijijiTokens.surfaceEspresso
                                      : KijijiTokens.surfacePaper,
                                  borderRadius: BorderRadiusDirectional.only(
                                    topStart: const Radius.circular(16),
                                    topEnd: const Radius.circular(16),
                                    bottomStart:
                                        Radius.circular(outgoing ? 16 : 5),
                                    bottomEnd:
                                        Radius.circular(outgoing ? 5 : 16),
                                  ),
                                ),
                                child: Column(
                                  mainAxisSize: MainAxisSize.min,
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: <Widget>[
                                    if (!outgoing && !prevSameSender) ...<Widget>[
                                      Text(
                                        msg.senderName,
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontSize: 11,
                                          fontWeight: FontWeight.w800,
                                          color: KijijiTokens.accentBitcoinInk,
                                        ),
                                      ),
                                      const SizedBox(height: 1),
                                    ],
                                    Text(
                                      msg.body,
                                      style: TextStyle(
                                        fontSize: 13.5,
                                        height: 1.32,
                                        color: outgoing
                                            ? const Color(0xFFFFFFFF)
                                            : KijijiTokens.inkPrimary,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            );

                            if (outgoing) {
                              return Padding(
                                padding: EdgeInsets.only(bottom: bottomGap),
                                child: Align(
                                  alignment: AlignmentDirectional.centerEnd,
                                  child: Row(
                                    mainAxisSize: MainAxisSize.min,
                                    crossAxisAlignment: CrossAxisAlignment.end,
                                    children: <Widget>[
                                      timeWidget,
                                      const SizedBox(width: 5),
                                      Flexible(child: bubble),
                                    ],
                                  ),
                                ),
                              );
                            }

                            final UserProfileModel? senderProfile =
                                msg.senderPubkey.isNotEmpty
                                    ? widget.facade
                                        .loadPublicProfile(msg.senderPubkey)
                                    : null;
                            final String? pinnedAvatarUrl =
                                AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
                              senderProfile?.pictureUrl,
                              allowedBlossomOriginUrl:
                                  widget.facade.activeBlossomOriginUrl,
                            );

                            final Widget avatarSlot = !prevSameSender
                                ? GestureDetector(
                                    key: Key('group_msg_avatar_${msg.id}'),
                                    onTap: widget.onOpenProfile != null &&
                                            msg.senderPubkey.isNotEmpty
                                        ? () {
                                            Navigator.of(context).pop();
                                            widget.onOpenProfile!(
                                              msg.senderPubkey,
                                            );
                                          }
                                        : null,
                                    child: CircleAvatar(
                                      radius: 14,
                                      backgroundColor:
                                          KijijiTokens.surfacePaper,
                                      child: pinnedAvatarUrl != null
                                          ? ClipOval(
                                              child: KijijiBlossomImage(
                                                facade: widget.facade,
                                                imageUrl: pinnedAvatarUrl,
                                                width: 28,
                                                height: 28,
                                                fit: BoxFit.cover,
                                                fallbackBuilder: (_) => Center(
                                                  child: Text(
                                                    msg.senderInitials,
                                                    style: const TextStyle(
                                                      fontSize: 10.5,
                                                      fontWeight:
                                                          FontWeight.w800,
                                                      color: KijijiTokens
                                                          .inkPrimary,
                                                    ),
                                                  ),
                                                ),
                                              ),
                                            )
                                          : Text(
                                              msg.senderInitials,
                                              style: const TextStyle(
                                                fontSize: 10.5,
                                                fontWeight: FontWeight.w800,
                                                color: KijijiTokens.inkPrimary,
                                              ),
                                            ),
                                    ),
                                  )
                                : const SizedBox(width: 28);

                            return Padding(
                              padding: EdgeInsets.only(bottom: bottomGap),
                              child: Align(
                                alignment: AlignmentDirectional.centerStart,
                                child: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  crossAxisAlignment: CrossAxisAlignment.end,
                                  children: <Widget>[
                                    avatarSlot,
                                    const SizedBox(width: 7),
                                    Flexible(child: bubble),
                                    const SizedBox(width: 5),
                                    timeWidget,
                                  ],
                                ),
                              ),
                            );
                          },
                        ),
                ),

                if (_errorMessage != null)
                  Padding(
                    padding:
                        const EdgeInsetsDirectional.fromSTEB(16, 4, 16, 4),
                    child: Container(
                      key: const Key('group_chat_error_banner'),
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
                  ),

                const Divider(height: 1, color: KijijiTokens.surfacePaper),
                Padding(
                  padding: EdgeInsetsDirectional.fromSTEB(
                    12,
                    8,
                    12,
                    bottomInset + bottomSafe + 10,
                  ),
                  child: Row(
                    children: <Widget>[
                      Expanded(
                        child: TextField(
                          key: const Key('group_chat_input'),
                          controller: _messageController,
                          minLines: 1,
                          maxLines: 3,
                          textInputAction: TextInputAction.send,
                          onSubmitted: (_) => _sendMessage(group),
                          decoration: InputDecoration(
                            hintText: 'Message ${group.name}…',
                            filled: true,
                            fillColor: KijijiTokens.surfacePaper,
                            isDense: true,
                            contentPadding: const EdgeInsets.symmetric(
                              horizontal: 14,
                              vertical: 10,
                            ),
                            border: OutlineInputBorder(
                              borderRadius: BorderRadius.circular(20),
                              borderSide: BorderSide.none,
                            ),
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Semantics(
                        label: 'Send message',
                        button: true,
                        child: Tooltip(
                          message: 'Send message',
                          excludeFromSemantics: true,
                          child: SizedBox(
                            width: 44,
                            height: 44,
                            child: FilledButton(
                              key: const Key('group_chat_send_btn'),
                              onPressed: () => _sendMessage(group),
                              style: FilledButton.styleFrom(
                                backgroundColor: KijijiTokens.surfaceEspresso,
                                foregroundColor: const Color(0xFFFFFFFF),
                                padding: EdgeInsets.zero,
                                shape: const CircleBorder(),
                              ),
                              child: const KijijiStiftIcon(
                                StiftIconId.send,
                                size: 18,
                                color: Color(0xFFFFFFFF),
                              ),
                            ),
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        );
      },
    );
  }
}

class _ArchiveGroupReasonDialog extends StatefulWidget {
  const _ArchiveGroupReasonDialog();

  @override
  State<_ArchiveGroupReasonDialog> createState() =>
      _ArchiveGroupReasonDialogState();
}

class _ArchiveGroupReasonDialogState extends State<_ArchiveGroupReasonDialog> {
  final TextEditingController _controller = TextEditingController();

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      key: const Key('archive_group_dialog'),
      backgroundColor: KijijiTokens.surfaceCardWhite,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(20),
      ),
      title: const Text(
        'Archive Community Group',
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
            'Provide a short moderation reason. This archives the group for all members and records an audit note.',
            style: TextStyle(
              fontSize: 13,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            key: const Key('archive_group_reason_input'),
            controller: _controller,
            decoration: InputDecoration(
              hintText: 'e.g. Off-topic spam or harassment',
              filled: true,
              fillColor: KijijiTokens.surfacePaper,
              isDense: true,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(12),
                borderSide: BorderSide.none,
              ),
            ),
          ),
        ],
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('archive_group_confirm_btn'),
          style: FilledButton.styleFrom(
            backgroundColor: KijijiTokens.statusDanger,
            foregroundColor: const Color(0xFFFFFFFF),
          ),
          onPressed: () => Navigator.of(context).pop(_controller.text.trim()),
          child: const Text('Archive Group'),
        ),
      ],
    );
  }
}
