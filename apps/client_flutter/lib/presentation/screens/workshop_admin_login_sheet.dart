/// Tab 5 Workshop — Same-Relay Admin Dashboard QR/Code Login Sheet (`ADR-0006` §12).
///
/// Allows community admins (`Owner`, `BoardAdmin`, `Moderator`, `Educator`) to
/// approve a Web Admin Dashboard sign-in either via:
/// - Native OS camera QR scan deep-link (`kijiji-admin-login://v1?relay=...&challenge=...&code=...`), or
/// - Manual 8-character pairing code (e.g., `KJ48-AF1C`) or pasted link.
///
/// Enforces:
/// - Anti-phishing relay origin pinning (verified in Rust / Facade before approval).
/// - Mandatory 4-digit Short Authentication String (SAS) confirmation screen.
/// - `FLAG_SECURE` screen lock via `ScreenSecurityController` while sheet is visible.
/// - Strictly Tier 3 (`DAG-03`) & Stift Icons Only (`0` Material/Cupertino icons).

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

/// Opens the expandable Same-Relay Admin Dashboard Login sheet.
Future<void> showWorkshopAdminLoginSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  String? initialInput,
  ScreenSecurityController? screenSecurity,
  VoidCallback? onClassroomEventSigned,
}) {
  final ScreenSecurityController? resolvedSecurity =
      screenSecurity ?? ScreenSecurityScope.readOf(context);
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext _) => WorkshopAdminLoginSheet(
      facade: facade,
      initialInput: initialInput,
      screenSecurity: resolvedSecurity,
      onClassroomEventSigned: onClassroomEventSigned,
    ),
  );
}

enum _AdminLoginStep {
  input,
  confirmSas,
  approved,
}

class WorkshopAdminLoginSheet extends StatefulWidget {
  const WorkshopAdminLoginSheet({
    super.key,
    required this.facade,
    this.initialInput,
    this.screenSecurity,
    this.onClassroomEventSigned,
  });

  final AppRuntimeFacade facade;
  final String? initialInput;
  final ScreenSecurityController? screenSecurity;
  final VoidCallback? onClassroomEventSigned;

  @override
  State<WorkshopAdminLoginSheet> createState() =>
      _WorkshopAdminLoginSheetState();
}

class _WorkshopAdminLoginSheetState extends State<WorkshopAdminLoginSheet> {
  static const double _kInitialExtent = 0.82;
  static const double _kMaxExtent = 1.0;

  final TextEditingController _inputController = TextEditingController();
  final ValueNotifier<double> _sheetExtentNotifier =
      ValueNotifier<double>(_kInitialExtent);

  _AdminLoginStep _step = _AdminLoginStep.input;
  bool _isBusy = false;
  String? _errorCode;
  String? _errorMessage;
  AdminQrLoginPreview? _preview;
  AdminQrLoginResult? _approvalResult;

  // Sprint F + Sprint H (`ADR-0006` §13.3 & §15.4): Unified Zero-Custody Phone Signing Queue
  // for Classroom (`srq_`: Course/Lesson) & Governance (`gsq_`: Announcement/Community Group).
  List<PendingAdminSignRequestModel> _pendingSignRequests =
      const <PendingAdminSignRequestModel>[];
  bool _isLoadingSignRequests = false;
  String? _signingReqId;
  String? _signSuccessMessage;
  String? _signErrorMessage;

  bool get _canSignAnyAdminRequests =>
      widget.facade.canSignClassroomAdminRequests ||
      widget.facade.canSignGovernanceAdminRequests;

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
    final String initial = (widget.initialInput ?? '').trim();
    if (initial.isNotEmpty) {
      _inputController.text = initial;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          _resolveInput().ignore();
        }
      });
    }
    if (_canSignAnyAdminRequests) {
      _loadPendingSignRequests().ignore();
    }
  }

  Future<void> _loadPendingSignRequests() async {
    if (!_canSignAnyAdminRequests || _isLoadingSignRequests) {
      return;
    }
    setState(() {
      _isLoadingSignRequests = true;
      _signErrorMessage = null;
    });
    try {
      final List<PendingAdminSignRequestModel> combined =
          <PendingAdminSignRequestModel>[];
      int failures = 0;
      int attempts = 0;
      if (widget.facade.canSignClassroomAdminRequests) {
        attempts++;
        try {
          combined.addAll(await widget.facade.loadPendingAdminSignRequests());
        } on Object {
          failures++;
        }
      }
      if (widget.facade.canSignGovernanceAdminRequests) {
        attempts++;
        try {
          combined
              .addAll(await widget.facade.loadPendingGovernanceSignRequests());
        } on Object {
          failures++;
        }
      }
      combined.sort(
        (PendingAdminSignRequestModel a, PendingAdminSignRequestModel b) =>
            b.createdAtUnix.compareTo(a.createdAtUnix),
      );
      if (!mounted) return;
      setState(() {
        _pendingSignRequests =
            List<PendingAdminSignRequestModel>.unmodifiable(combined);
        _isLoadingSignRequests = false;
        if (attempts > 0 && failures == attempts) {
          _signErrorMessage =
              'Could not refresh pending admin signatures right now.';
        }
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _isLoadingSignRequests = false;
        _signErrorMessage =
            'Could not refresh pending admin signatures right now.';
      });
    }
  }

  Future<void> _signAndPublishRequest(PendingAdminSignRequestModel req) async {
    if (_signingReqId != null) return;
    setState(() {
      _signingReqId = req.reqId;
      _signErrorMessage = null;
      _signSuccessMessage = null;
    });
    try {
      final AdminSignCompleteResult res = req.isGovernance
          ? await widget.facade.approveAndSignGovernanceRequest(req)
          : await widget.facade.approveAndSignAdminRequest(req);
      if (!mounted) return;
      if (res.success) {
        setState(() {
          _signingReqId = null;
          _pendingSignRequests = _pendingSignRequests
              .where((PendingAdminSignRequestModel r) => r.reqId != req.reqId)
              .toList(growable: false);
          _signSuccessMessage = req.isGovernance
              ? (req.isAnnouncement
                  ? 'Announcement signed & published!'
                  : 'Community group signed & published!')
              : (req.isPermanentDelete
                  ? 'Permanently deleted from Classroom.'
                  : 'Signed & published to Classroom!');
          _signErrorMessage = null;
        });
        // Trigger community sync (best-effort) so Classroom / Townsquare / Chats reflect the event immediately!
        _syncClassroomAfterSign().ignore();
        widget.onClassroomEventSigned?.call();
      } else {
        setState(() {
          _signingReqId = null;
          _signErrorMessage = res.message;
        });
      }
    } on Object {
      if (!mounted) return;
      setState(() {
        _signingReqId = null;
        _signErrorMessage =
            'Could not reach your community server to publish signature.';
      });
    }
  }

  Future<void> _syncClassroomAfterSign() async {
    try {
      await widget.facade.syncActiveCommunity(
        includePublicInternational: false,
        flushOutboxFirst: false,
      );
    } on Object {
      // Best-effort sync; signed event is already persisted on relay & local store.
    }
    if (mounted) {
      widget.onClassroomEventSigned?.call();
    }
  }

  @override
  void didUpdateWidget(covariant WorkshopAdminLoginSheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.screenSecurity, widget.screenSecurity)) {
      final ScreenSecurityController nextController = _resolveScreenSecurity();
      if (!identical(nextController, _activeScreenSecurity) ||
          !_securityLockHeld) {
        final ScreenSecurityController? previousController =
            _securityLockHeld ? _activeScreenSecurity : null;
        _activeScreenSecurity = nextController;
        _securityLockHeld = true;
        nextController.acquireSensitiveLock().ignore();
        previousController?.releaseSensitiveLock().ignore();
      }
    }
  }

  @override
  void dispose() {
    _releaseSecurityLock();
    _inputController.dispose();
    _sheetExtentNotifier.dispose();
    super.dispose();
  }

  Future<void> _scanAdminQr() async {
    if (_isBusy) return;
    final AppLanguage lang = resolveAppLanguage(context);
    final QrScanResult scan =
        await QrScannerBridge.shared.scanQr(QrScanMode.admin);
    if (!mounted || scan.isCancelled) return;
    if (!scan.isSuccess || scan.payload == null || scan.payload!.isEmpty) {
      setState(() {
        _errorCode = scan.errorCode;
        _errorMessage = friendlyWalletErrorMessage(
          lang,
          scan.errorCode ?? 'CAMERA_UNAVAILABLE',
        );
      });
      return;
    }
    _inputController.text = scan.payload!;
    await _resolveInput();
  }

  Future<void> _resolveInput() async {
    if (_isBusy) return;
    final String raw = _inputController.text.trim();
    if (raw.isEmpty) {
      setState(() {
        _errorCode = 'ADMISSION_INVITE_MALFORMED';
        _errorMessage =
            'Enter the 8-character pairing code shown on your Admin Dashboard, or paste a login link.';
      });
      return;
    }
    setState(() {
      _isBusy = true;
      _errorCode = null;
      _errorMessage = null;
    });
    try {
      final AdminQrLoginPreview preview =
          await widget.facade.resolveAdminQrLogin(raw);
      if (!mounted) return;
      if (preview.success &&
          preview.challengeId != null &&
          preview.sasCode != null &&
          preview.relayOrigin != null) {
        setState(() {
          _isBusy = false;
          _preview = preview;
          _step = _AdminLoginStep.confirmSas;
          _errorCode = null;
          _errorMessage = null;
        });
      } else {
        setState(() {
          _isBusy = false;
          _errorCode = preview.errorCode;
          _errorMessage = preview.message;
          _step = _AdminLoginStep.input;
        });
      }
    } on Object {
      if (!mounted) return;
      setState(() {
        _isBusy = false;
        _errorCode = 'RELAY_UNREACHABLE';
        _errorMessage =
            'Could not verify that Admin Dashboard sign-in code right now.';
      });
    }
  }

  Future<void> _approveLogin() async {
    final AdminQrLoginPreview? preview = _preview;
    if (_isBusy ||
        preview == null ||
        preview.challengeId == null ||
        preview.sasCode == null) {
      return;
    }
    setState(() {
      _isBusy = true;
      _errorCode = null;
      _errorMessage = null;
    });
    try {
      final AdminQrLoginResult result = await widget.facade.approveAdminQrLogin(
        challengeId: preview.challengeId!,
        sasCode: preview.sasCode!,
      );
      if (!mounted) return;
      if (result.success && result.approved) {
        setState(() {
          _isBusy = false;
          _approvalResult = result;
          _step = _AdminLoginStep.approved;
          _errorCode = null;
          _errorMessage = null;
        });
      } else {
        setState(() {
          _isBusy = false;
          _errorCode = result.errorCode;
          _errorMessage = result.message;
        });
      }
    } on Object {
      if (!mounted) return;
      setState(() {
        _isBusy = false;
        _errorCode = 'RELAY_UNREACHABLE';
        _errorMessage = 'Could not reach your community server to approve sign-in.';
      });
    }
  }

  void _resetToInput() {
    if (_isBusy) return;
    setState(() {
      _step = _AdminLoginStep.input;
      _preview = null;
      _errorCode = null;
      _errorMessage = null;
    });
  }

  @override
  Widget build(BuildContext context) {
    final double topSafe = MediaQuery.paddingOf(context).top;
    final double bottomSafe = effectiveBottomSafeInset(context);
    final double keyboardInset = MediaQuery.viewInsetsOf(context).bottom;

    return NotificationListener<DraggableScrollableNotification>(
      onNotification: (DraggableScrollableNotification n) {
        _sheetExtentNotifier.value = n.extent;
        return false;
      },
      child: DraggableScrollableSheet(
        initialChildSize: _kInitialExtent,
        minChildSize: 0.60,
        maxChildSize: _kMaxExtent,
        snap: true,
        snapSizes: const <double>[_kInitialExtent, _kMaxExtent],
        expand: false,
        builder: (BuildContext sheetContext, ScrollController scrollController) {
          return ValueListenableBuilder<double>(
            valueListenable: _sheetExtentNotifier,
            builder: (BuildContext ctx, double extent, Widget? child) {
              final double expandProgress = ((extent - _kInitialExtent) /
                      (_kMaxExtent - _kInitialExtent))
                  .clamp(0.0, 1.0);
              final double topRadius =
                  KijijiTokens.sheetTopRadius * (1.0 - expandProgress);
              final double headerTopInset = topSafe * expandProgress;

              return ClipRRect(
                key: const Key('workshop_admin_login_sheet'),
                clipBehavior: Clip.antiAlias,
                borderRadius: BorderRadius.vertical(
                  top: Radius.circular(topRadius),
                ),
                child: Material(
                  color: KijijiTokens.surfacePaper,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      _buildHeader(topInset: headerTopInset),
                      const Divider(
                        height: 1,
                        thickness: 1,
                        color: KijijiTokens.hairlineWarm,
                      ),
                      Expanded(
                        child: ListView(
                          controller: scrollController,
                          padding: EdgeInsets.fromLTRB(
                            18,
                            18,
                            18,
                            bottomSafe + keyboardInset + 24,
                          ),
                          children: <Widget>[
                            if (_errorMessage != null) ...<Widget>[
                              _buildErrorBanner(),
                              const SizedBox(height: 14),
                            ],
                            if (_step == _AdminLoginStep.input)
                              _buildInputStep()
                            else if (_step == _AdminLoginStep.confirmSas)
                              _buildConfirmSasStep()
                            else
                              _buildApprovedStep(),
                            if (_canSignAnyAdminRequests) ...<Widget>[
                              const SizedBox(height: 18),
                              _buildPendingAdminSignaturesSection(),
                            ],
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
              );
            },
          );
        },
      ),
    );
  }

  Widget _buildHeader({required double topInset}) {
    return Container(
      color: KijijiTokens.surfaceCardWhite,
      padding: EdgeInsets.only(top: topInset),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Padding(
            padding: const EdgeInsets.only(top: 10, bottom: 6),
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
            padding: const EdgeInsets.fromLTRB(16, 0, 8, 12),
            child: Row(
              children: <Widget>[
                Container(
                  width: 38,
                  height: 38,
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceSunGold,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: const Center(
                    child: KijijiStiftIcon(
                      StiftIconId.shield,
                      size: 20,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                const Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      Text(
                        'Admin Dashboard Login',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      Text(
                        'Same-relay verified sign-in',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
                SizedBox(
                  width: 44,
                  height: 44,
                  child: IconButton(
                    key: const Key('admin_login_close_btn'),
                    tooltip: 'Close',
                    icon: const KijijiStiftIcon(
                      StiftIconId.close,
                      size: 20,
                      color: KijijiTokens.inkPrimary,
                    ),
                    onPressed: () {
                      final NavigatorState nav = Navigator.of(context);
                      if (nav.canPop()) nav.pop();
                    },
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildErrorBanner() {
    final bool isPhishingBlock = _errorCode == 'SIGNER_RELAY_URL_MISMATCH';
    return Container(
      key: const Key('admin_login_error_banner'),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: KijijiTokens.statusDangerTint,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: KijijiTokens.statusDanger.withAlpha(90),
          width: 1,
        ),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const KijijiStiftIcon(
            StiftIconId.alertCircle,
            size: 20,
            color: KijijiTokens.statusDanger,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                if (isPhishingBlock)
                  const Padding(
                    padding: EdgeInsets.only(bottom: 3),
                    child: Text(
                      'Server mismatch blocked',
                      style: TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.statusDanger,
                      ),
                    ),
                  ),
                Text(
                  _errorMessage!,
                  style: const TextStyle(
                    fontSize: 12.5,
                    height: 1.35,
                    fontWeight: FontWeight.w600,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildInputStep() {
    return Container(
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceCardWhite,
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        boxShadow: KijijiTokens.cardShadow,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          const Row(
            children: <Widget>[
              KijijiStiftIcon(
                StiftIconId.qrCode,
                size: 18,
                color: KijijiTokens.surfaceEspresso,
              ),
              SizedBox(width: 8),
              Expanded(
                child: Text(
                  'Enter pairing code or login link',
                  style: TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          const Text(
            'Scan the QR code on your Admin Dashboard with your phone camera, or enter the 8-character pairing code shown in your browser.',
            style: TextStyle(
              fontSize: 13,
              height: 1.4,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 16),
          SizedBox(
            height: 48,
            child: OutlinedButton.icon(
              key: const Key('admin_login_scan_qr_btn'),
              onPressed: _isBusy ? null : () => _scanAdminQr().ignore(),
              style: OutlinedButton.styleFrom(
                minimumSize: const Size(double.infinity, 48),
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(14),
                ),
              ),
              icon: const KijijiStiftIcon(
                StiftIconId.qrScan,
                size: 18,
                color: KijijiTokens.surfaceEspresso,
              ),
              label: Text(
                AppStrings.t(resolveAppLanguage(context), 'qr_scan_button'),
                style: const TextStyle(fontWeight: FontWeight.w800),
              ),
            ),
          ),
          const SizedBox(height: 12),
          Directionality(
            textDirection: TextDirection.ltr,
            child: TextField(
              key: const Key('admin_login_input_field'),
              controller: _inputController,
              enabled: !_isBusy,
              autocorrect: false,
              enableSuggestions: false,
              textInputAction: TextInputAction.done,
              onSubmitted: (_) => _resolveInput().ignore(),
              decoration: InputDecoration(
                labelText: '8-character code or kijiji-admin-login:// link',
                hintText: 'KJ48-AF1C',
                filled: true,
                fillColor: KijijiTokens.surfacePaper,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
          ),
          const SizedBox(height: 16),
          SizedBox(
            height: 48,
            child: FilledButton(
              key: const Key('admin_login_continue_btn'),
              onPressed: _isBusy ? null : () => _resolveInput().ignore(),
              style: FilledButton.styleFrom(
                backgroundColor: KijijiTokens.surfaceEspresso,
                foregroundColor: const Color(0xFFFFFFFF),
              ),
              child: _isBusy
                  ? const SizedBox(
                      width: 20,
                      height: 20,
                      child: CircularProgressIndicator(
                        strokeWidth: 2.4,
                        color: Color(0xFFFFFFFF),
                      ),
                    )
                  : const Text(
                      'Continue',
                      style: TextStyle(
                        fontSize: 14.5,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
            ),
          ),
          const SizedBox(height: 14),
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceEditorialTint,
              borderRadius: BorderRadius.circular(14),
            ),
            child: const Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                KijijiStiftIcon(
                  StiftIconId.padlock,
                  size: 16,
                  color: KijijiTokens.inkSecondary,
                ),
                SizedBox(width: 8),
                Expanded(
                  child: Text(
                    'Your private key stays on this device. Kijiji strictly pins sign-in to your active community server.',
                    style: TextStyle(
                      fontSize: 12,
                      height: 1.35,
                      color: KijijiTokens.inkSecondary,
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

  Widget _buildConfirmSasStep() {
    final AdminQrLoginPreview preview = _preview!;
    return Container(
      key: const Key('admin_login_sas_card'),
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceCardWhite,
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        boxShadow: KijijiTokens.cardShadow,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.shield,
                  size: 17,
                  color: KijijiTokens.statusPositive,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      const Text(
                        'Community Host',
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w700,
                          color: KijijiTokens.inkMuted,
                        ),
                      ),
                      Text(
                        preview.relayOrigin ?? '',
                        key: const Key('admin_login_relay_origin'),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 18),
          const Text(
            'Verification Code',
            textAlign: TextAlign.center,
            style: TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 8),
          Container(
            padding: const EdgeInsets.symmetric(vertical: 18, horizontal: 16),
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceSunGold,
              borderRadius: BorderRadius.circular(20),
            ),
            child: Center(
              child: Directionality(
                textDirection: TextDirection.ltr,
                child: Text(
                  preview.sasCode ?? '',
                  key: const Key('admin_login_sas_code'),
                  style: const TextStyle(
                    fontSize: 40,
                    fontWeight: FontWeight.w900,
                    letterSpacing: 10,
                    color: KijijiTokens.surfaceEspresso,
                    fontFeatures: KijijiTokens.tabularFigures,
                  ),
                ),
              ),
            ),
          ),
          const SizedBox(height: 14),
          const Text(
            'Confirm this 4-digit code matches your Admin Dashboard browser before approving',
            textAlign: TextAlign.center,
            style: TextStyle(
              fontSize: 13,
              height: 1.4,
              fontWeight: FontWeight.w700,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 18),
          SizedBox(
            height: 50,
            child: FilledButton.icon(
              key: const Key('admin_login_approve_btn'),
              onPressed: _isBusy ? null : () => _approveLogin().ignore(),
              style: FilledButton.styleFrom(
                backgroundColor: KijijiTokens.surfaceEspresso,
                foregroundColor: const Color(0xFFFFFFFF),
              ),
              icon: _isBusy
                  ? const SizedBox(
                      width: 18,
                      height: 18,
                      child: CircularProgressIndicator(
                        strokeWidth: 2.2,
                        color: Color(0xFFFFFFFF),
                      ),
                    )
                  : const KijijiStiftIcon(
                      StiftIconId.checkCircle,
                      size: 18,
                      color: KijijiTokens.surfaceSunGold,
                    ),
              label: const Text(
                'Approve Admin Sign-In',
                style: TextStyle(
                  fontSize: 14.5,
                  fontWeight: FontWeight.w800,
                ),
              ),
            ),
          ),
          const SizedBox(height: 10),
          SizedBox(
            height: 44,
            child: OutlinedButton(
              key: const Key('admin_login_back_btn'),
              onPressed: _isBusy ? null : _resetToInput,
              child: const Text('Use a Different Code'),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildApprovedStep() {
    return Container(
      key: const Key('admin_login_success_card'),
      padding: const EdgeInsets.all(22),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceCardWhite,
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        boxShadow: KijijiTokens.cardShadow,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Center(
            child: Container(
              width: 58,
              height: 58,
              decoration: const BoxDecoration(
                color: KijijiTokens.statusPositiveTint,
                shape: BoxShape.circle,
              ),
              child: const Center(
                child: KijijiStiftIcon(
                  StiftIconId.checkCircle,
                  size: 30,
                  color: KijijiTokens.statusPositive,
                ),
              ),
            ),
          ),
          const SizedBox(height: 14),
          const Text(
            'Admin Sign-In Approved',
            textAlign: TextAlign.center,
            style: TextStyle(
              fontSize: 18,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 8),
          Text(
            _approvalResult?.message ??
                'Admin Dashboard sign-in approved. Return to your browser.',
            textAlign: TextAlign.center,
            style: const TextStyle(
              fontSize: 13.5,
              height: 1.4,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 20),
          SizedBox(
            height: 48,
            child: FilledButton(
              key: const Key('admin_login_done_btn'),
              onPressed: () {
                final NavigatorState nav = Navigator.of(context);
                if (nav.canPop()) nav.pop();
              },
              style: FilledButton.styleFrom(
                backgroundColor: KijijiTokens.surfaceEspresso,
                foregroundColor: const Color(0xFFFFFFFF),
              ),
              child: const Text(
                'Done',
                style: TextStyle(
                  fontSize: 14.5,
                  fontWeight: FontWeight.w800,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildPendingAdminSignaturesSection() {
    return Container(
      key: const Key('pending_admin_sign_requests_section'),
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceCardWhite,
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        boxShadow: KijijiTokens.cardShadow,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                width: 34,
                height: 34,
                decoration: BoxDecoration(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: const Center(
                  child: KijijiStiftIcon(
                    StiftIconId.key,
                    size: 18,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
              ),
              const SizedBox(width: 10),
              const Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      'Pending Admin Signatures',
                      style: TextStyle(
                        fontSize: 14.5,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    Text(
                      'Courses, lessons, announcements & groups · Zero server key custody',
                      style: TextStyle(
                        fontSize: 11.5,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  ],
                ),
              ),
              IconButton(
                key: const Key('refresh_pending_sign_requests_btn'),
                tooltip: 'Refresh pending signatures',
                onPressed: _isLoadingSignRequests
                    ? null
                    : () => _loadPendingSignRequests().ignore(),
                icon: const KijijiStiftIcon(
                  StiftIconId.refresh,
                  size: 18,
                  color: KijijiTokens.surfaceEspresso,
                ),
              ),
            ],
          ),
          if (_signSuccessMessage != null) ...<Widget>[
            const SizedBox(height: 12),
            Container(
              key: const Key('classroom_sign_success_banner'),
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: KijijiTokens.statusPositiveTint,
                borderRadius: BorderRadius.circular(14),
                border: Border.all(
                  color: KijijiTokens.statusPositive.withAlpha(90),
                ),
              ),
              child: Row(
                children: <Widget>[
                  const KijijiStiftIcon(
                    StiftIconId.checkCircle,
                    size: 18,
                    color: KijijiTokens.statusPositive,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      _signSuccessMessage!,
                      style: const TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
          if (_signErrorMessage != null) ...<Widget>[
            const SizedBox(height: 12),
            Container(
              key: const Key('classroom_sign_error_banner'),
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: KijijiTokens.statusDangerTint,
                borderRadius: BorderRadius.circular(14),
                border: Border.all(
                  color: KijijiTokens.statusDanger.withAlpha(90),
                ),
              ),
              child: Row(
                children: <Widget>[
                  const KijijiStiftIcon(
                    StiftIconId.alertCircle,
                    size: 18,
                    color: KijijiTokens.statusDanger,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      _signErrorMessage!,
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
          if (_isLoadingSignRequests && _pendingSignRequests.isEmpty)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 16),
              child: Center(
                child: SizedBox(
                  width: 22,
                  height: 22,
                  child: CircularProgressIndicator(
                    strokeWidth: 2.2,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
              ),
            )
          else if (_pendingSignRequests.isEmpty)
            Container(
              key: const Key('pending_admin_sign_requests_empty'),
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: KijijiTokens.surfacePaper,
                borderRadius: BorderRadius.circular(14),
              ),
              child: const Text(
                'No pending drafts waiting for your signature. Queue a course, lesson, announcement, or group in your Web Admin Dashboard to sign it here in 1 tap.',
                style: TextStyle(
                  fontSize: 12,
                  height: 1.4,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
            )
          else
            ..._pendingSignRequests.map(_buildPendingSignRequestCard),
        ],
      ),
    );
  }

  Widget _buildPendingSignRequestCard(PendingAdminSignRequestModel req) {
    final bool isSigningThis = _signingReqId == req.reqId;
    final bool isDelete = req.isPermanentDelete;
    final List<String> roleLabels = req.roleDisplayLabels;

    return Container(
      key: Key('pending_sign_request_card_${req.reqId}'),
      margin: const EdgeInsets.only(bottom: 10),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: isDelete
            ? KijijiTokens.surfaceCardWhite
            : KijijiTokens.surfacePaper,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: isDelete
              ? KijijiTokens.statusDanger.withAlpha(130)
              : KijijiTokens.surfaceCappuccino,
          width: isDelete ? 1.5 : 1,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                key: Key('pending_sign_kind_${req.reqId}'),
                padding:
                    const EdgeInsets.symmetric(horizontal: 9, vertical: 3),
                decoration: BoxDecoration(
                  color: isDelete
                      ? KijijiTokens.statusDangerTint
                      : ((req.isCourse || req.isAnnouncement)
                          ? KijijiTokens.surfaceSunGold
                          : KijijiTokens.surfaceCardWhite),
                  borderRadius: BorderRadius.circular(999),
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    KijijiStiftIcon(
                      isDelete
                          ? StiftIconId.trash
                          : (req.isCourse
                              ? StiftIconId.graduationCap
                              : (req.isLesson
                                  ? StiftIconId.book
                                  : (req.isAnnouncement
                                      ? StiftIconId.megaphone
                                      : StiftIconId.people))),
                      size: 12,
                      color: isDelete
                          ? KijijiTokens.statusDanger
                          : KijijiTokens.surfaceEspresso,
                    ),
                    const SizedBox(width: 4),
                    Text(
                      req.kindLabel,
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w800,
                        color: isDelete
                            ? KijijiTokens.statusDanger
                            : KijijiTokens.surfaceEspresso,
                      ),
                    ),
                  ],
                ),
              ),
              if (req.isAnnouncement && req.pinAfterPublish) ...<Widget>[
                const SizedBox(width: 6),
                Container(
                  key: Key('pending_sign_pin_badge_${req.reqId}'),
                  padding:
                      const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceEspresso,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: const Text(
                    'Pin',
                    style: TextStyle(
                      fontSize: 10.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.surfaceSunGold,
                    ),
                  ),
                ),
              ],
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  req.targetSlug,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 11.5,
                    fontWeight: FontWeight.w600,
                    color: KijijiTokens.inkMuted,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            req.summaryLabel,
            style: const TextStyle(
              fontSize: 14.5,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          if (isDelete) ...<Widget>[
            const SizedBox(height: 6),
            const Text(
              'Permanently deletes this Classroom item from your community relay. This action cannot be undone.',
              style: TextStyle(
                fontSize: 12,
                height: 1.35,
                fontWeight: FontWeight.w600,
                color: KijijiTokens.statusDanger,
              ),
            ),
          ],
          if (roleLabels.isNotEmpty) ...<Widget>[
            const SizedBox(height: 6),
            Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.people,
                  size: 13,
                  color: KijijiTokens.inkSecondary,
                ),
                const SizedBox(width: 5),
                Expanded(
                  child: Text(
                    roleLabels.join(' · '),
                    key: Key('pending_sign_roles_${req.reqId}'),
                    style: const TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                ),
              ],
            ),
          ],
          const SizedBox(height: 12),
          SizedBox(
            height: 44,
            child: FilledButton.icon(
              key: Key('sign_publish_admin_req_${req.reqId}'),
              onPressed: _signingReqId != null
                  ? null
                  : () => _signAndPublishRequest(req).ignore(),
              style: FilledButton.styleFrom(
                backgroundColor: isDelete
                    ? KijijiTokens.statusDanger
                    : KijijiTokens.surfaceEspresso,
                foregroundColor: const Color(0xFFFFFFFF),
              ),
              icon: isSigningThis
                  ? const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(
                        strokeWidth: 2,
                        color: Color(0xFFFFFFFF),
                      ),
                    )
                  : KijijiStiftIcon(
                      isDelete ? StiftIconId.trash : StiftIconId.key,
                      size: 16,
                      color: isDelete
                          ? const Color(0xFFFFFFFF)
                          : KijijiTokens.surfaceSunGold,
                    ),
              label: Text(
                isDelete ? 'Sign & Delete Permanently' : 'Sign & Publish',
                style: const TextStyle(
                  fontSize: 13.5,
                  fontWeight: FontWeight.w800,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
