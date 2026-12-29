/// Tab 5 Workshop Expandable Drawers (`ADR-0006` §11.1):
/// - `WorkshopNeighborInviteSheet`: `90 s` physical face-to-face QR invite (`ClockPort` + `EntropyPort`)
/// - `WorkshopCommunityInfoSheet`: Board house rules, market schedule & verified Stewards with 1-tap DM
/// - `WorkshopExternalLinkConfirmSheet`: Domain-verified external tool link confirmation (`SEC-EXP-05`)
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`,
/// `lib/core/security/`, or `rust_ffi_runtime_facade.dart` imports. Strictly Stift icons only.

import 'dart:async';

import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart' show BorderlessCard;
import '../widgets/qr_code_view.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

Future<void> showWorkshopNeighborInviteSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  ScreenSecurityController? screenSecurity,
}) {
  final ScreenSecurityController? resolvedSecurity =
      screenSecurity ?? ScreenSecurityScope.readOf(context);
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext _) => WorkshopNeighborInviteSheet(
      facade: facade,
      screenSecurity: resolvedSecurity,
    ),
  );
}

class WorkshopNeighborInviteSheet extends StatefulWidget {
  const WorkshopNeighborInviteSheet({
    super.key,
    required this.facade,
    this.screenSecurity,
  });

  final AppRuntimeFacade facade;
  final ScreenSecurityController? screenSecurity;

  @override
  State<WorkshopNeighborInviteSheet> createState() =>
      _WorkshopNeighborInviteSheetState();
}

class _WorkshopNeighborInviteSheetState
    extends State<WorkshopNeighborInviteSheet> {
  static const double _kInitialExtent = 0.82;
  static const double _kMaxExtent = 1.0;

  PhysicalQrInviteResult? _invite;
  bool _loadingInvite = false;
  int _inviteEpoch = 0;
  int _initialTtlSeconds = 90;
  int _secondsRemaining = 0;
  bool _showManualCode = false;
  Timer? _countdownTimer;
  final ValueNotifier<double> _sheetExtentNotifier =
      ValueNotifier<double>(_kInitialExtent);
  ScreenSecurityController? _activeScreenSecurity;
  bool _securityLockHeld = false;

  ScreenSecurityController _resolveScreenSecurity() =>
      widget.screenSecurity ??
      ScreenSecurityScope.readOf(context) ??
      ScreenSecurityController.shared;

  void _acquireSecurityLock() {
    if (_securityLockHeld) return;
    _activeScreenSecurity = _resolveScreenSecurity();
    _securityLockHeld = true;
    _activeScreenSecurity!.acquireSensitiveLock().ignore();
  }

  void _releaseSecurityLock() {
    if (!_securityLockHeld) return;
    _securityLockHeld = false;
    final ScreenSecurityController? controller = _activeScreenSecurity;
    _activeScreenSecurity = null;
    controller?.releaseSensitiveLock().ignore();
  }

  @override
  void initState() {
    super.initState();
    _acquireSecurityLock();
    _generateInvite().ignore();
  }

  @override
  void didUpdateWidget(covariant WorkshopNeighborInviteSheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.screenSecurity, widget.screenSecurity)) {
      final ScreenSecurityController nextController = _resolveScreenSecurity();
      if (identical(nextController, _activeScreenSecurity) &&
          _securityLockHeld) {
        return;
      }
      final ScreenSecurityController? previousController =
          _securityLockHeld ? _activeScreenSecurity : null;
      _activeScreenSecurity = nextController;
      _securityLockHeld = true;
      nextController.acquireSensitiveLock().ignore();
      previousController?.releaseSensitiveLock().ignore();
    }
  }

  @override
  void dispose() {
    _releaseSecurityLock();
    _countdownTimer?.cancel();
    _sheetExtentNotifier.dispose();
    super.dispose();
  }

  Future<void> _generateInvite() async {
    _countdownTimer?.cancel();
    final int epoch = ++_inviteEpoch;
    if (mounted) {
      setState(() {
        _loadingInvite = true;
        _showManualCode = false;
      });
    } else {
      _loadingInvite = true;
    }
    PhysicalQrInviteResult res;
    try {
      res = await widget.facade.issuePhysicalQrInviteAsync();
    } on Object {
      res = const PhysicalQrInviteResult(
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not reach the community relay to issue an invite QR.',
      );
    }
    if (!mounted || epoch != _inviteEpoch) return;
    final int ttl = res.success ? res.ttlSeconds.clamp(1, 300) : 90;
    setState(() {
      _invite = res;
      _loadingInvite = false;
      _initialTtlSeconds = ttl;
      _secondsRemaining = res.success ? ttl : 0;
      _showManualCode = false;
    });
    if (res.success && _secondsRemaining > 0) {
      _countdownTimer = Timer.periodic(const Duration(seconds: 1), (Timer t) {
        if (!mounted) {
          t.cancel();
          return;
        }
        if (_secondsRemaining <= 1) {
          t.cancel();
          setState(() => _secondsRemaining = 0);
        } else {
          setState(() => _secondsRemaining -= 1);
        }
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final PhysicalQrInviteResult? inv = _invite;
    final bool isActive =
        inv != null && inv.success && _secondsRemaining > 0 && inv.qrPayload != null;
    final double padTop = MediaQuery.paddingOf(context).top;
    final double viewPadTop = MediaQuery.viewPaddingOf(context).top;
    final double topSafe = viewPadTop > padTop ? viewPadTop : padTop;
    final double bottomSafe = effectiveBottomSafeInset(context);

    return DraggableScrollableSheet(
      initialChildSize: _kInitialExtent,
      minChildSize: 0.45,
      maxChildSize: _kMaxExtent,
      expand: false,
      snap: false,
      builder: (BuildContext context, ScrollController scrollController) {
        final Widget listView = ListView(
          controller: scrollController,
          physics: const AlwaysScrollableScrollPhysics(),
          padding: const EdgeInsets.fromLTRB(16, 6, 16, 32),
          children: <Widget>[
            if (inv != null && !inv.success) ...<Widget>[
              Container(
                key: const Key('workshop_qr_error_banner'),
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: KijijiTokens.statusDangerTint,
                  borderRadius: BorderRadius.circular(18),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      friendlyWalletErrorMessage(
                        resolveAppLanguage(context),
                        inv.errorCode,
                        inv.message,
                      ),
                      style: const TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.statusDanger,
                      ),
                    ),
                  ],
                ),
              ),
            ] else ...<Widget>[
              BorderlessCard(
                padding: const EdgeInsets.all(18),
                child: Column(
                  children: <Widget>[
                    Builder(
                      builder: (BuildContext badgeCtx) {
                        final AppLanguage lang = resolveAppLanguage(badgeCtx);
                        final bool isUrgent =
                            isActive && _secondsRemaining <= 15;
                        // DC-SJ-02: Announce `liveRegion` strictly at 30s, 15s, or Expired!
                        final bool announceLive = !isActive ||
                            _secondsRemaining == 30 ||
                            _secondsRemaining == 15;
                        final Color badgeBg = !isActive
                            ? KijijiTokens.statusCautionTint
                            : (isUrgent
                                ? KijijiTokens.statusDangerTint
                                : KijijiTokens.statusPositiveTint);
                        final Color badgeFg = !isActive
                            ? KijijiTokens.statusCaution
                            : (isUrgent
                                ? KijijiTokens.statusDanger
                                : KijijiTokens.statusPositiveInk);
                        final Color barFill = isUrgent
                            ? KijijiTokens.statusDanger
                            : KijijiTokens.statusPositive;
                        final double progress = isActive && _initialTtlSeconds > 0
                            ? (_secondsRemaining / _initialTtlSeconds)
                                .clamp(0.0, 1.0)
                            : 0.0;
                        return Column(
                          children: <Widget>[
                            Semantics(
                              liveRegion: announceLive,
                              child: Container(
                                key: const Key('workshop_qr_countdown_badge'),
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 12,
                                  vertical: 5,
                                ),
                                decoration: BoxDecoration(
                                  color: badgeBg,
                                  borderRadius: BorderRadius.circular(999),
                                ),
                                child: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: <Widget>[
                                    KijijiStiftIcon(
                                      StiftIconId.clock,
                                      size: 14,
                                      color: badgeFg,
                                    ),
                                    const SizedBox(width: 6),
                                    Flexible(
                                      child: Directionality(
                                        textDirection: TextDirection.ltr,
                                        child: Text(
                                          _loadingInvite
                                              ? AppStrings.t(
                                                  lang,
                                                  'physical_qr_generating',
                                                )
                                              : (isActive
                                                  ? AppStrings.t(
                                                      lang,
                                                      'physical_qr_expires_in_s',
                                                    ).replaceAll(
                                                      '{s}',
                                                      '$_secondsRemaining',
                                                    )
                                                  : AppStrings.t(
                                                      lang,
                                                      'physical_qr_expired',
                                                    )),
                                          maxLines: 2,
                                          softWrap: true,
                                          textAlign: TextAlign.center,
                                          style: TextStyle(
                                            fontSize: 12,
                                            fontWeight: FontWeight.w800,
                                            fontFeatures:
                                                KijijiTokens.tabularFigures,
                                            color: badgeFg,
                                          ),
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                            const SizedBox(height: 10),
                            ClipRRect(
                              borderRadius: BorderRadius.circular(999),
                              child: LinearProgressIndicator(
                                key: const Key('workshop_qr_countdown_bar'),
                                value: progress,
                                minHeight: 6,
                                backgroundColor: KijijiTokens.surfacePaper,
                                valueColor: AlwaysStoppedAnimation<Color>(
                                  barFill,
                                ),
                              ),
                            ),
                          ],
                        );
                      },
                    ),
                    const SizedBox(height: 16),
                    if (_loadingInvite)
                      Container(
                        key: const Key('workshop_physical_qr_loading'),
                        width: 196,
                        height: 196,
                        alignment: Alignment.center,
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfacePaper,
                          borderRadius: BorderRadius.circular(16),
                        ),
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            if (!MediaQuery.disableAnimationsOf(context))
                              const SizedBox(
                                width: 24,
                                height: 24,
                                child: CircularProgressIndicator(
                                  strokeWidth: 2.5,
                                  color: KijijiTokens.surfaceEspresso,
                                ),
                              ),
                            const SizedBox(height: 10),
                            Text(
                              AppStrings.t(
                                resolveAppLanguage(context),
                                'physical_qr_generating',
                              ),
                              textAlign: TextAlign.center,
                              style: const TextStyle(
                                fontSize: 12.5,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.inkSecondary,
                              ),
                            ),
                          ],
                        ),
                      )
                    else if (isActive)
                      Container(
                        padding: const EdgeInsets.all(16),
                        decoration: BoxDecoration(
                          color: KijijiTokens.qrQuietZoneBackground,
                          borderRadius: BorderRadius.circular(18),
                        ),
                        child: QrCodeView(
                          key: const Key('workshop_physical_qr_view'),
                          data: inv.qrPayload!,
                          size: 196,
                          semanticLabel: 'In-person neighbor invite QR',
                        ),
                      )
                    else
                      Container(
                        key: const Key('workshop_physical_qr_expired'),
                        width: 196,
                        height: 196,
                        alignment: Alignment.center,
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfacePaper,
                          borderRadius: BorderRadius.circular(16),
                        ),
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            const KijijiStiftIcon(
                              StiftIconId.hourglass,
                              size: 32,
                              color: KijijiTokens.inkMuted,
                            ),
                            const SizedBox(height: 8),
                            Text(
                              AppStrings.t(
                                resolveAppLanguage(context),
                                'physical_qr_expired',
                              ),
                              style: const TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.inkSecondary,
                              ),
                            ),
                          ],
                        ),
                      ),
                    if (!_loadingInvite && inv?.tokenPreview != null) ...<Widget>[
                      const SizedBox(height: 10),
                      TextButton(
                        key: const Key('workshop_qr_manual_code_toggle'),
                        onPressed: () => setState(
                          () => _showManualCode = !_showManualCode,
                        ),
                        style: TextButton.styleFrom(
                          minimumSize: const Size(44, 44),
                          foregroundColor: KijijiTokens.inkSecondary,
                        ),
                        child: Text(
                          AppStrings.t(
                            resolveAppLanguage(context),
                            _showManualCode
                                ? 'physical_qr_hide_manual'
                                : 'physical_qr_show_manual',
                          ),
                          style: const TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ),
                      if (_showManualCode)
                        Directionality(
                          textDirection: TextDirection.ltr,
                          child: Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 8,
                            ),
                            decoration: BoxDecoration(
                              color: KijijiTokens.surfacePaper,
                              borderRadius: BorderRadius.circular(12),
                            ),
                            child: Text(
                              inv!.tokenPreview!,
                              key: const Key('workshop_qr_token_preview'),
                              style: const TextStyle(
                                fontSize: 12,
                                fontFamily: 'monospace',
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                          ),
                        ),
                    ],
                    const SizedBox(height: 14),
                    SizedBox(
                      width: double.infinity,
                      child: FilledButton.icon(
                        key: const Key('workshop_qr_refresh_btn'),
                        style: FilledButton.styleFrom(
                          minimumSize: const Size(double.infinity, 48),
                          backgroundColor: KijijiTokens.surfaceEspresso,
                          foregroundColor: Colors.white,
                        ),
                        onPressed: _loadingInvite
                            ? null
                            : () => _generateInvite().ignore(),
                        icon: const KijijiStiftIcon(
                          StiftIconId.refresh,
                          size: 17,
                          color: Color(0xFFFFFFFF),
                        ),
                        label: Text(
                          AppStrings.t(
                            resolveAppLanguage(context),
                            'physical_qr_generate_fresh',
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfaceCardWhite,
                  borderRadius: BorderRadius.circular(18),
                ),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    const KijijiStiftIcon(
                      StiftIconId.locationOff,
                      size: 18,
                      color: KijijiTokens.accentBitcoin,
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        AppStrings.t(
                          resolveAppLanguage(context),
                          'physical_qr_face_to_face_note',
                        ),
                        style: const TextStyle(
                          fontSize: 12.5,
                          height: 1.4,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ],
        );

        return NotificationListener<DraggableScrollableNotification>(
          onNotification: (DraggableScrollableNotification n) {
            if ((n.extent - _sheetExtentNotifier.value).abs() > 0.004) {
              _sheetExtentNotifier.value = n.extent;
            }
            return false;
          },
          child: ValueListenableBuilder<double>(
            valueListenable: _sheetExtentNotifier,
            child: listView,
            builder: (BuildContext context, double extent, Widget? body) {
              final double expandProgress =
                  ((extent - _kInitialExtent) / (_kMaxExtent - _kInitialExtent))
                      .clamp(0.0, 1.0);
              final double topRadius =
                  KijijiTokens.sheetTopRadius * (1.0 - expandProgress);

              return Container(
                key: const Key('workshop_neighbor_invite_sheet'),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.vertical(
                    top: Radius.circular(topRadius),
                  ),
                ),
                child: ClipRRect(
                  borderRadius: BorderRadius.vertical(
                    top: Radius.circular(topRadius),
                  ),
                  child: Column(
                    children: <Widget>[
                      SizedBox(height: topSafe * expandProgress + 8),
                      Container(
                        width: 38,
                        height: 4,
                        decoration: BoxDecoration(
                          color: KijijiTokens.inkMuted.withValues(alpha: 0.35),
                          borderRadius: BorderRadius.circular(999),
                        ),
                      ),
                      Padding(
                        padding: const EdgeInsets.fromLTRB(16, 10, 10, 8),
                        child: Row(
                          children: <Widget>[
                            Container(
                              width: 36,
                              height: 36,
                              decoration: BoxDecoration(
                                color: KijijiTokens.surfaceSunGold,
                                borderRadius: BorderRadius.circular(12),
                              ),
                              child: const Center(
                                child: KijijiStiftIcon(
                                  StiftIconId.qrCode,
                                  size: 19,
                                  color: KijijiTokens.surfaceEspresso,
                                ),
                              ),
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: <Widget>[
                                  const Text(
                                    'Invite a Neighbor',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 15.5,
                                      fontWeight: FontWeight.w800,
                                      color: KijijiTokens.inkPrimary,
                                    ),
                                  ),
                                  Text(
                                    inv?.activeCommunityName.isNotEmpty == true
                                        ? inv!.activeCommunityName
                                        : 'Face-to-face community invite',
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
                            IconButton(
                              key: const Key(
                                'workshop_neighbor_invite_close_btn',
                              ),
                              tooltip: 'Close',
                              onPressed: () =>
                                  Navigator.of(context).maybePop(),
                              icon: const KijijiStiftIcon(
                                StiftIconId.close,
                                size: 20,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                          ],
                        ),
                      ),
                      Expanded(child: body!),
                      if (bottomSafe > 0)
                        SizedBox(
                          key: const Key('workshop_invite_bottom_safe_inset'),
                          height: bottomSafe,
                        ),
                    ],
                  ),
                ),
              );
            },
          ),
        );
      },
    );
  }
}

Future<void> showWorkshopCommunityInfoSheet({
  required BuildContext context,
  required WorkshopCommunityInfo communityInfo,
  required ValueChanged<String> onMessageSteward,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext _) {
      return WorkshopCommunityInfoSheet(
        communityInfo: communityInfo,
        onMessageSteward: onMessageSteward,
      );
    },
  );
}

class WorkshopCommunityInfoSheet extends StatefulWidget {
  const WorkshopCommunityInfoSheet({
    super.key,
    required this.communityInfo,
    required this.onMessageSteward,
  });

  final WorkshopCommunityInfo communityInfo;
  final ValueChanged<String> onMessageSteward;

  @override
  State<WorkshopCommunityInfoSheet> createState() =>
      _WorkshopCommunityInfoSheetState();
}

class _WorkshopCommunityInfoSheetState
    extends State<WorkshopCommunityInfoSheet> {
  static const double _kInitialExtent = 0.82;
  static const double _kMaxExtent = 1.0;

  final ValueNotifier<double> _sheetExtentNotifier =
      ValueNotifier<double>(_kInitialExtent);

  @override
  void dispose() {
    _sheetExtentNotifier.dispose();
    super.dispose();
  }

  static String _initials(String name) {
    final List<String> parts = name
        .trim()
        .split(RegExp(r'\s+'))
        .where((String p) => p.isNotEmpty)
        .toList();
    if (parts.isEmpty) return 'CS';
    if (parts.length == 1) {
      return parts.first.length >= 2
          ? parts.first.substring(0, 2).toUpperCase()
          : parts.first.toUpperCase();
    }
    return '${parts.first[0]}${parts[1][0]}'.toUpperCase();
  }

  static String _friendlyRole(String raw) {
    switch (raw.trim().toLowerCase()) {
      case 'owner':
        return 'Community Owner';
      case 'board_admin':
        return 'Board Admin';
      case 'moderator':
        return 'Community Steward';
      default:
        return 'Steward';
    }
  }

  @override
  Widget build(BuildContext context) {
    final WorkshopCommunityInfo info = widget.communityInfo;
    final double padTop = MediaQuery.paddingOf(context).top;
    final double viewPadTop = MediaQuery.viewPaddingOf(context).top;
    final double topSafe = viewPadTop > padTop ? viewPadTop : padTop;
    final double bottomSafe = effectiveBottomSafeInset(context);

    return DraggableScrollableSheet(
      initialChildSize: _kInitialExtent,
      minChildSize: 0.45,
      maxChildSize: _kMaxExtent,
      expand: false,
      snap: false,
      builder: (BuildContext context, ScrollController scrollController) {
        final Widget listView = ListView(
          controller: scrollController,
          physics: const AlwaysScrollableScrollPhysics(),
          padding: const EdgeInsets.fromLTRB(16, 4, 16, 32),
          children: <Widget>[
            if (info.marketDays.isNotEmpty) ...<Widget>[
              BorderlessCard(
                padding: const EdgeInsets.all(14),
                child: Row(
                  children: <Widget>[
                    const KijijiStiftIcon(
                      StiftIconId.calendar,
                      size: 18,
                      color: KijijiTokens.accentBitcoin,
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          const Text(
                            'Market Days',
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.inkMuted,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            info.marketDays,
                            style: const TextStyle(
                              fontSize: 13.5,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 10),
            ],
            BorderlessCard(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  const Text(
                    'House Rules',
                    style: TextStyle(
                      fontSize: 13.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                  const SizedBox(height: 8),
                  if (info.houseRules.isEmpty)
                    const Text(
                      'Community stewards have not published house rules yet.',
                      style: TextStyle(
                        fontSize: 12.5,
                        color: KijijiTokens.inkSecondary,
                      ),
                    )
                  else
                    for (int i = 0; i < info.houseRules.length; i++)
                      Padding(
                        padding: const EdgeInsets.only(bottom: 6),
                        child: Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              '${i + 1}.',
                              style: const TextStyle(
                                fontSize: 12.5,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.accentBitcoinInk,
                              ),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: Text(
                                info.houseRules[i],
                                style: const TextStyle(
                                  fontSize: 13,
                                  height: 1.38,
                                  color: KijijiTokens.inkPrimary,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                ],
              ),
            ),
            if (info.emergencyNote != null &&
                info.emergencyNote!.isNotEmpty) ...<Widget>[
              const SizedBox(height: 10),
              BorderlessCard(
                color: KijijiTokens.statusCautionTint,
                padding: const EdgeInsets.all(13),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    const KijijiStiftIcon(
                      StiftIconId.shield,
                      size: 17,
                      color: KijijiTokens.statusCaution,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        info.emergencyNote!,
                        style: const TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
            const SizedBox(height: 12),
            BorderlessCard(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  const Text(
                    'Verified Community Stewards',
                    style: TextStyle(
                      fontSize: 13.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                  const SizedBox(height: 8),
                  if (info.stewards.isEmpty)
                    const Text(
                      'No verified stewards listed for this community yet.',
                      style: TextStyle(
                        fontSize: 12.5,
                        color: KijijiTokens.inkSecondary,
                      ),
                    )
                  else
                    for (final WorkshopStewardContact steward in info.stewards)
                      Padding(
                        padding: const EdgeInsets.only(bottom: 8),
                        child: Row(
                          children: <Widget>[
                            CircleAvatar(
                              radius: 18,
                              backgroundColor: KijijiTokens.surfaceEspresso,
                              child: Text(
                                _initials(steward.displayName),
                                style: const TextStyle(
                                  fontSize: 11.5,
                                  fontWeight: FontWeight.w800,
                                  color: KijijiTokens.surfaceSunGold,
                                ),
                              ),
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: <Widget>[
                                  Text(
                                    steward.displayName,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontSize: 13.5,
                                      fontWeight: FontWeight.w800,
                                      color: KijijiTokens.inkPrimary,
                                    ),
                                  ),
                                  Text(
                                    _friendlyRole(steward.role),
                                    style: const TextStyle(
                                      fontSize: 11.5,
                                      color: KijijiTokens.inkSecondary,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                            FilledButton.tonal(
                              key: Key(
                                'workshop_message_steward_${steward.pubkey}',
                              ),
                              onPressed: () {
                                Navigator.of(context).maybePop();
                                widget.onMessageSteward(steward.pubkey);
                              },
                              style: FilledButton.styleFrom(
                                minimumSize: const Size(44, 44),
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 12,
                                ),
                                backgroundColor: KijijiTokens.surfacePaper,
                                foregroundColor: KijijiTokens.surfaceEspresso,
                              ),
                              child: const Text(
                                'Message',
                                style: TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w800,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                ],
              ),
            ),
          ],
        );

        return NotificationListener<DraggableScrollableNotification>(
          onNotification: (DraggableScrollableNotification n) {
            if ((n.extent - _sheetExtentNotifier.value).abs() > 0.004) {
              _sheetExtentNotifier.value = n.extent;
            }
            return false;
          },
          child: ValueListenableBuilder<double>(
            valueListenable: _sheetExtentNotifier,
            child: listView,
            builder: (BuildContext context, double extent, Widget? body) {
              final double expandProgress =
                  ((extent - _kInitialExtent) / (_kMaxExtent - _kInitialExtent))
                      .clamp(0.0, 1.0);
              final double topRadius =
                  KijijiTokens.sheetTopRadius * (1.0 - expandProgress);

              return Container(
                key: const Key('workshop_community_info_sheet'),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.vertical(
                    top: Radius.circular(topRadius),
                  ),
                ),
                child: ClipRRect(
                  borderRadius: BorderRadius.vertical(
                    top: Radius.circular(topRadius),
                  ),
                  child: Column(
                    children: <Widget>[
                      SizedBox(height: topSafe * expandProgress + 8),
                      Container(
                        width: 38,
                        height: 4,
                        decoration: BoxDecoration(
                          color: KijijiTokens.inkMuted.withValues(alpha: 0.35),
                          borderRadius: BorderRadius.circular(999),
                        ),
                      ),
                      Padding(
                        padding: const EdgeInsets.fromLTRB(16, 10, 10, 8),
                        child: Row(
                          children: <Widget>[
                            Container(
                              width: 36,
                              height: 36,
                              decoration: BoxDecoration(
                                color: KijijiTokens.surfaceSunGold,
                                borderRadius: BorderRadius.circular(12),
                              ),
                              child: const Center(
                                child: KijijiStiftIcon(
                                  StiftIconId.info,
                                  size: 19,
                                  color: KijijiTokens.surfaceEspresso,
                                ),
                              ),
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: <Widget>[
                                  const Text(
                                    'Community Info & Stewards',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 15.5,
                                      fontWeight: FontWeight.w800,
                                      color: KijijiTokens.inkPrimary,
                                    ),
                                  ),
                                  if (info.communityName.isNotEmpty)
                                    Text(
                                      info.communityName,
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
                            IconButton(
                              key: const Key(
                                'workshop_community_info_close_btn',
                              ),
                              tooltip: 'Close',
                              onPressed: () =>
                                  Navigator.of(context).maybePop(),
                              icon: const KijijiStiftIcon(
                                StiftIconId.close,
                                size: 20,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                          ],
                        ),
                      ),
                      Expanded(child: body!),
                      if (bottomSafe > 0)
                        SizedBox(
                          key: const Key('workshop_info_bottom_safe_inset'),
                          height: bottomSafe,
                        ),
                    ],
                  ),
                ),
              );
            },
          ),
        );
      },
    );
  }
}

/// Calm confirmation modal before opening/copying a Board-signed external link (`SEC-EXP-05`).
Future<void> showWorkshopExternalLinkConfirmSheet({
  required BuildContext context,
  required WorkshopToolItem tool,
  required Set<String> blockedHosts,
  ValueChanged<String>? onOpenValidatedUrl,
  Future<bool> Function(String url)? onOpenExternalHttpsUrl,
}) {
  final SanitizedExternalUrl? sanitized =
      ExternalMediaLinkSanitizer.sanitizeUrl(
    tool.url,
    blockedHosts: blockedHosts,
  );
  return showRoundedCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetCtx) {
      return RoundedSheetFrame(
        key: const Key('workshop_external_link_sheet'),
        closeButtonKey: const Key('workshop_external_link_close_btn'),
        title: tool.title,
        maxHeightFraction: 0.60,
        child: sanitized == null
            ? Container(
                key: const Key('workshop_external_link_blocked'),
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: KijijiTokens.statusDangerTint,
                  borderRadius: BorderRadius.circular(16),
                ),
                child: const Text(
                  'This link failed safety verification and cannot be opened.',
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.statusDanger,
                  ),
                ),
              )
            : Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Text(
                    'Open ${sanitized.host} in your browser?',
                    key: const Key('workshop_external_link_confirm_prompt'),
                    style: const TextStyle(
                      fontSize: 14,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                  const SizedBox(height: 10),
                  Container(
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: KijijiTokens.surfacePaper,
                      borderRadius: BorderRadius.circular(16),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        const Text(
                          'External website domain',
                          style: TextStyle(
                            fontSize: 11.5,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkMuted,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Directionality(
                          textDirection: TextDirection.ltr,
                          child: Text(
                            sanitized.host,
                            key: const Key('workshop_external_link_domain'),
                            style: const TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w800,
                              fontFamily: 'monospace',
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                        ),
                        const SizedBox(height: 6),
                        Directionality(
                          textDirection: TextDirection.ltr,
                          child: Text(
                            sanitized.url,
                            maxLines: 2,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 11.5,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 12),
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: KijijiTokens.statusPositiveTint,
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: const Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        KijijiStiftIcon(
                          StiftIconId.shield,
                          size: 16,
                          color: KijijiTokens.statusPositive,
                        ),
                        SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            'Kijiji never shares your wallet or keys with external websites.',
                            style: TextStyle(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 14),
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: OutlinedButton.icon(
                          key: const Key('workshop_external_copy_btn'),
                          onPressed: () {
                            Clipboard.setData(ClipboardData(text: sanitized.url))
                                .ignore();
                            Navigator.of(sheetCtx).maybePop();
                            ScaffoldMessenger.maybeOf(context)
                              ?..hideCurrentSnackBar()
                              ..showSnackBar(
                                const SnackBar(
                                  key: Key('workshop_external_copied_snackbar'),
                                  content: Text('Link copied'),
                                  behavior: SnackBarBehavior.floating,
                                ),
                              );
                          },
                          icon: const KijijiStiftIcon(
                            StiftIconId.copy,
                            size: 16,
                            color: KijijiTokens.inkPrimary,
                          ),
                          label: const Text('Copy Link'),
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: FilledButton.icon(
                          key: const Key('workshop_external_open_btn'),
                          onPressed: () async {
                            bool opened = false;
                            if (onOpenExternalHttpsUrl != null) {
                              opened =
                                  await onOpenExternalHttpsUrl(sanitized.url);
                            }
                            onOpenValidatedUrl?.call(sanitized.url);
                            if (!opened) {
                              Clipboard.setData(
                                ClipboardData(text: sanitized.url),
                              ).ignore();
                            }
                            if (sheetCtx.mounted) {
                              Navigator.of(sheetCtx).maybePop();
                            }
                            if (context.mounted) {
                              ScaffoldMessenger.maybeOf(context)
                                ?..hideCurrentSnackBar()
                                ..showSnackBar(
                                  SnackBar(
                                    content: Text(
                                      opened
                                          ? 'Opened ${sanitized.host} in your browser'
                                          : 'Copied link for ${sanitized.host} — paste in your browser',
                                    ),
                                    behavior: SnackBarBehavior.floating,
                                  ),
                                );
                            }
                          },
                          icon: const KijijiStiftIcon(
                            StiftIconId.externalLink,
                            size: 16,
                            color: Color(0xFFFFFFFF),
                          ),
                          label: const Text('Open Link'),
                        ),
                      ),
                    ],
                  ),
                ],
              ),
      );
    },
  );
}

/// Admin-Only Remote Invite Code Sheet (`ADR-0006` §19.1 #2, `A-P0-1`).
///
/// Strictly gated to authoritative `Owner | BoardAdmin | Moderator` (`steward_can_issue_role`),
/// completely separated from regular neighbor in-person 90s QR invites (`WorkshopNeighborInviteSheet`).
Future<void> showWorkshopAdminInviteCodeSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  ScreenSecurityController? screenSecurity,
}) {
  final ScreenSecurityController? resolvedSecurity =
      screenSecurity ?? ScreenSecurityScope.readOf(context);
  return showRoundedCommunitySheet<void>(
    context: context,
    builder: (BuildContext _) => WorkshopAdminInviteCodeSheet(
      facade: facade,
      screenSecurity: resolvedSecurity,
    ),
  );
}

class WorkshopAdminInviteCodeSheet extends StatefulWidget {
  const WorkshopAdminInviteCodeSheet({
    super.key,
    required this.facade,
    this.screenSecurity,
  });

  final AppRuntimeFacade facade;
  final ScreenSecurityController? screenSecurity;

  @override
  State<WorkshopAdminInviteCodeSheet> createState() =>
      _WorkshopAdminInviteCodeSheetState();
}

class _WorkshopAdminInviteCodeSheetState
    extends State<WorkshopAdminInviteCodeSheet> {
  late String _selectedRole;
  int _selectedTtlSeconds = 86400; // 24 hours default
  bool _generating = false;
  AdminRemoteInviteResult? _result;
  bool _copiedCode = false;
  bool _copiedLink = false;
  ScreenSecurityController? _security;

  @override
  void initState() {
    super.initState();
    final List<String> roles = widget.facade.grantableAdminInviteRoles;
    _selectedRole = roles.isNotEmpty ? roles.first : 'neighbor';
    _security = widget.screenSecurity ?? ScreenSecurityController.shared;
    _security!.acquireSensitiveLock().ignore();
  }

  @override
  void dispose() {
    _security?.releaseSensitiveLock().ignore();
    super.dispose();
  }

  static String _roleDisplayLabel(String slug) {
    switch (slug.trim().toLowerCase()) {
      case 'educator':
        return 'Educator';
      case 'probation_member':
        return 'Probation Member';
      case 'program_member':
        return 'Program Member';
      case 'verified_merchant':
        return 'Verified Merchant';
      case 'neighbor':
      default:
        return 'Neighbor';
    }
  }

  Future<void> _generateCode() async {
    if (_generating) return;
    setState(() {
      _generating = true;
      _copiedCode = false;
      _copiedLink = false;
    });
    try {
      final AdminRemoteInviteResult res =
          await widget.facade.issueAdminRemoteInvite(
        targetRole: _selectedRole,
        ttlSeconds: _selectedTtlSeconds,
        maxUses: 1,
      );
      if (!mounted) return;
      setState(() {
        _result = res;
        _generating = false;
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _result = const AdminRemoteInviteResult(
          success: false,
          errorCode: 'RELAY_UNREACHABLE',
          message: 'Could not generate invite code right now.',
        );
        _generating = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final AppLanguage lang = resolveAppLanguage(context);
    final List<String> allowedRoles = widget.facade.grantableAdminInviteRoles;
    final bool canIssue =
        widget.facade.canIssueAdminRemoteInvites && allowedRoles.isNotEmpty;
    final AdminRemoteInviteResult? res = _result;

    return RoundedSheetFrame(
      key: const Key('workshop_admin_invite_sheet'),
      closeButtonKey: const Key('workshop_admin_invite_close_btn'),
      title: AppStrings.t(lang, 'admin_invite_title'),
      scrollable: false,
      bodyPadding: EdgeInsets.zero,
      child: SingleChildScrollView(
        padding: EdgeInsets.fromLTRB(
          20,
          8,
          20,
          20 + effectiveBottomSafeInset(context),
        ),
        child: !canIssue
            ? Container(
                key: const Key('workshop_admin_invite_denied_banner'),
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: KijijiTokens.statusDangerTint,
                  borderRadius: BorderRadius.circular(16),
                ),
                child: Text(
                  AppStrings.t(lang, 'err_admin_invite_denied'),
                  style: const TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.statusDanger,
                  ),
                ),
              )
            : Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Text(
                    AppStrings.t(lang, 'admin_invite_subtitle'),
                    style: const TextStyle(
                      fontSize: 13,
                      height: 1.4,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                  const SizedBox(height: 14),
                  const Text(
                    'Role',
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: allowedRoles.map((String role) {
                      return ChoiceChip(
                        key: Key('admin_invite_role_$role'),
                        label: Text(_roleDisplayLabel(role)),
                        selected: _selectedRole == role,
                        selectedColor: KijijiTokens.surfaceSunGold,
                        backgroundColor: KijijiTokens.surfacePaper,
                        side: BorderSide.none,
                        onSelected: (_) => setState(() {
                          _selectedRole = role;
                          _result = null;
                        }),
                      );
                    }).toList(growable: false),
                  ),
                  const SizedBox(height: 14),
                  const Text(
                    'Expires in (single-use)',
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Row(
                    children: <Widget>[
                      ChoiceChip(
                        key: const Key('admin_invite_ttl_24h'),
                        label: const Text('24 hours'),
                        selected: _selectedTtlSeconds == 86400,
                        selectedColor: KijijiTokens.surfaceSunGold,
                        backgroundColor: KijijiTokens.surfacePaper,
                        side: BorderSide.none,
                        onSelected: (_) => setState(() {
                          _selectedTtlSeconds = 86400;
                          _result = null;
                        }),
                      ),
                      const SizedBox(width: 8),
                      ChoiceChip(
                        key: const Key('admin_invite_ttl_7d'),
                        label: const Text('7 days'),
                        selected: _selectedTtlSeconds == 604800,
                        selectedColor: KijijiTokens.surfaceSunGold,
                        backgroundColor: KijijiTokens.surfacePaper,
                        side: BorderSide.none,
                        onSelected: (_) => setState(() {
                          _selectedTtlSeconds = 604800;
                          _result = null;
                        }),
                      ),
                    ],
                  ),
                  const SizedBox(height: 16),
                  FilledButton.icon(
                    key: const Key('admin_invite_generate_btn'),
                    style: FilledButton.styleFrom(
                      minimumSize: const Size(double.infinity, 48),
                      backgroundColor: KijijiTokens.surfaceEspresso,
                      foregroundColor: Colors.white,
                    ),
                    onPressed: _generating ? null : () => _generateCode().ignore(),
                    icon: const KijijiStiftIcon(
                      StiftIconId.key,
                      size: 17,
                      color: Colors.white,
                    ),
                    label: Text(
                      _generating
                          ? 'Generating…'
                          : AppStrings.t(lang, 'admin_invite_title'),
                    ),
                  ),
                  if (res != null && !res.success) ...<Widget>[
                    const SizedBox(height: 12),
                    Container(
                      key: const Key('admin_invite_error_banner'),
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: KijijiTokens.statusDangerTint,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: Text(
                        friendlyWalletErrorMessage(
                          lang,
                          res.errorCode,
                          res.message,
                        ),
                        style: const TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w700,
                          color: KijijiTokens.statusDanger,
                        ),
                      ),
                    ),
                  ],
                  if (res != null &&
                      res.success &&
                      res.inviteCode != null) ...<Widget>[
                    const SizedBox(height: 16),
                    BorderlessCard(
                      key: const Key('admin_invite_result_card'),
                      color: KijijiTokens.surfacePaper,
                      padding: const EdgeInsets.all(14),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: <Widget>[
                          Directionality(
                            textDirection: TextDirection.ltr,
                            child: Text(
                              res.inviteCode!,
                              key: const Key('admin_invite_code_text'),
                              style: const TextStyle(
                                fontSize: 13.5,
                                fontWeight: FontWeight.w800,
                                fontFamily: 'monospace',
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                          ),
                          const SizedBox(height: 12),
                          Row(
                            children: <Widget>[
                              Expanded(
                                child: FilledButton.icon(
                                  key: const Key('admin_invite_copy_code_btn'),
                                  style: FilledButton.styleFrom(
                                    minimumSize: const Size(44, 44),
                                    backgroundColor: KijijiTokens.accentBitcoin,
                                    foregroundColor:
                                        KijijiTokens.surfaceEspresso,
                                  ),
                                  onPressed: () {
                                    widget.facade
                                        .copySensitiveToClipboard(
                                          res.inviteCode!,
                                        )
                                        .ignore();
                                    setState(() => _copiedCode = true);
                                  },
                                  icon: KijijiStiftIcon(
                                    _copiedCode
                                        ? StiftIconId.check
                                        : StiftIconId.copy,
                                    size: 15,
                                    color: KijijiTokens.surfaceEspresso,
                                  ),
                                  label: Text(
                                    _copiedCode
                                        ? 'Copied'
                                        : AppStrings.t(
                                            lang,
                                            'admin_invite_copy_code',
                                          ),
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                  ),
                                ),
                              ),
                              if (res.inviteUri != null &&
                                  res.inviteUri!.isNotEmpty) ...<Widget>[
                                const SizedBox(width: 8),
                                Expanded(
                                  child: OutlinedButton.icon(
                                    key:
                                        const Key('admin_invite_copy_link_btn'),
                                    style: OutlinedButton.styleFrom(
                                      minimumSize: const Size(44, 44),
                                    ),
                                    onPressed: () {
                                      widget.facade
                                          .copySensitiveToClipboard(
                                            res.inviteUri!,
                                          )
                                          .ignore();
                                      setState(() => _copiedLink = true);
                                    },
                                    icon: KijijiStiftIcon(
                                      _copiedLink
                                          ? StiftIconId.check
                                          : StiftIconId.link,
                                      size: 15,
                                    ),
                                    label: Text(
                                      _copiedLink ? 'Copied' : 'Copy Link',
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                    ),
                                  ),
                                ),
                              ],
                            ],
                          ),
                        ],
                      ),
                    ),
                  ],
                ],
              ),
      ),
    );
  }
}

/// Steward-only (`Owner | BoardAdmin | Moderator`) Confidential Reports drawer (`P1-8`).
///
/// Acquires `FLAG_SECURE` while open and lists encrypted NIP-59 safety reports
/// without leaking reporter PII or raw internal codes.
Future<void> showWorkshopConfidentialReportsSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  ScreenSecurityController? screenSecurity,
}) {
  final ScreenSecurityController? resolvedSec =
      screenSecurity ?? ScreenSecurityScope.readOf(context);
  return showRoundedCommunitySheet<void>(
    context: context,
    builder: (BuildContext _) => WorkshopConfidentialReportsSheet(
      facade: facade,
      screenSecurity: resolvedSec,
    ),
  );
}

class WorkshopConfidentialReportsSheet extends StatefulWidget {
  const WorkshopConfidentialReportsSheet({
    super.key,
    required this.facade,
    this.screenSecurity,
  });

  final AppRuntimeFacade facade;
  final ScreenSecurityController? screenSecurity;

  @override
  State<WorkshopConfidentialReportsSheet> createState() =>
      _WorkshopConfidentialReportsSheetState();
}

class _WorkshopConfidentialReportsSheetState
    extends State<WorkshopConfidentialReportsSheet> {
  ScreenSecurityController? _security;

  @override
  void initState() {
    super.initState();
    _security = widget.screenSecurity ?? ScreenSecurityController.shared;
    _security!.acquireSensitiveLock().ignore();
  }

  @override
  void dispose() {
    _security?.releaseSensitiveLock().ignore();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final AppLanguage lang = resolveAppLanguage(context);
    final bool isSteward = widget.facade.isActiveMemberSteward;
    final List<ConfidentialReportSummary> reports = isSteward
        ? widget.facade.loadReceivedConfidentialReports()
        : const <ConfidentialReportSummary>[];

    return RoundedSheetFrame(
      key: const Key('workshop_confidential_reports_sheet'),
      leading: Container(
        width: 38,
        height: 38,
        decoration: BoxDecoration(
          color: KijijiTokens.statusCautionTint,
          borderRadius: BorderRadius.circular(12),
        ),
        child: const KijijiStiftIcon(
          StiftIconId.shieldAlert,
          size: 20,
          color: KijijiTokens.statusCaution,
        ),
      ),
      title: AppStrings.t(lang, 'confidential_reports_title'),
      subtitle: AppStrings.t(lang, 'confidential_reports_subtitle'),
      closeButtonKey: const Key('workshop_confidential_reports_close_btn'),
      child: !isSteward
          ? Container(
              key: const Key('workshop_confidential_reports_denied'),
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: KijijiTokens.statusDangerTint,
                borderRadius: BorderRadius.circular(14),
              ),
              child: const Text(
                'Only community stewards can review confidential reports.',
                style: TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.statusDanger,
                ),
              ),
            )
          : reports.isEmpty
              ? const Padding(
                  padding: EdgeInsets.symmetric(vertical: 16),
                  child: Text(
                    'No confidential reports waiting for review.',
                    key: Key('workshop_confidential_reports_empty'),
                    style: TextStyle(
                      fontSize: 13,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                )
              : Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: reports.map((ConfidentialReportSummary report) {
                    return Container(
                      key: Key('workshop_report_card_${report.reportId}'),
                      margin: const EdgeInsets.only(bottom: 10),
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
                              const KijijiStiftIcon(
                                StiftIconId.shieldAlert,
                                size: 15,
                                color: KijijiTokens.statusCaution,
                              ),
                              const SizedBox(width: 6),
                              Expanded(
                                child: Text(
                                  formatCategoryLabel(report.category),
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 13.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 4),
                          Text(
                            'Target: ${report.targetRef}',
                            maxLines: 2,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 12,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                        ],
                      ),
                    );
                  }).toList(growable: false),
                ),
    );
  }
}
