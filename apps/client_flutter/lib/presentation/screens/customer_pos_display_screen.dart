/// Read-Only Countertop 2nd-Screen Customer POS Display (`FINETUNE_ROUND_1_UX_SPEC.md` §7).
///
/// Mountable BOTH via 1-tap "Open Customer Screen" from Shop POS / Settings AND
/// standalone via `/?pos_display=<token>` on a second browser tab or tablet.
///
/// Security Isolation Invariants:
/// - Strictly read-only: ZERO wallet keys, ZERO wallet balance, ZERO transaction
///   history, ZERO navigation dock, ZERO owner settings access.
/// - 3 clean visual states:
///   1. Idle (`pos_display_idle`) — Shop name + "Ready for Bitcoin payment" + Daylight/Dark toggle
///   2. Active Invoice (`pos_display_active_qr`) — Giant price + pure `#FFFFFF` QR quiet zone
///   3. Paid (`pos_display_paid_green`) — Instant vibrant green (`#15803D`) celebration with
///      white checkmark, auto-returning to Idle cleanly after 5 seconds.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi` or `lib/core/security/` imports.

import 'dart:async';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:flutter/services.dart' show SystemUiOverlayStyle;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/qr_code_view.dart';
import '../widgets/stift_icon.dart';

/// Maximum satoshis accepted for a Customer POS Display invoice (`1 BTC`).
const int maxPosDisplaySats = maxBolt11AmountSats;

/// Maximum fiat major amount accepted for a Customer POS Display invoice.
const int maxPosDisplayFiatMajor = 100000000;

class CustomerPosDisplayScreen extends StatefulWidget {
  /// Preview / same-device counter mode backed by volatile read-only POS display state.
  const CustomerPosDisplayScreen({
    super.key,
    required AppRuntimeFacade facade,
    this.isPreviewMode = true,
    this.initialDaylightMode = false,
    this.paidResetDuration = const Duration(seconds: 5),
  })  : _facade = facade,
        _standaloneToken = null,
        _sessionClient = null,
        pollInterval = null;

  /// Standalone strictly read-only Web/tablet mode booted from `/?pos_display=pos_<32hex>`.
  /// Holds ZERO [AppRuntimeFacade], ZERO wallet keys, ZERO balance, ZERO owner navigation,
  /// and ZERO URL-injected invoice/amount parameters (`SEC-P4S6-SPEC-05`).
  const CustomerPosDisplayScreen.readOnlyFromToken({
    super.key,
    required String displayToken,
    PosDisplaySessionClient? sessionClient,
    this.pollInterval = const Duration(seconds: 3),
    this.initialDaylightMode = false,
    this.paidResetDuration = const Duration(seconds: 5),
  })  : _facade = null,
        isPreviewMode = false,
        _standaloneToken = displayToken,
        _sessionClient = sessionClient;

  final AppRuntimeFacade? _facade;
  final bool isPreviewMode;
  final bool initialDaylightMode;
  final Duration paidResetDuration;
  final Duration? pollInterval;

  final String? _standaloneToken;
  final PosDisplaySessionClient? _sessionClient;

  @override
  State<CustomerPosDisplayScreen> createState() =>
      _CustomerPosDisplayScreenState();
}

class _CustomerPosDisplayScreenState extends State<CustomerPosDisplayScreen> {
  static final RegExp _validTokenPattern = validPosDisplayTokenPattern;
  static final RegExp _validCurrencyPattern = RegExp(r'^[A-Z]{3,5}$');
  static final RegExp _validMainnetSparkPattern = RegExp(
    r'^spark1[02-9ac-hj-np-z]{6,200}$',
  );
  static final RegExp _unsafeTextPattern = RegExp(
    r'[<>]|[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\u200B-\u200D\u2060\uFEFF\u00AD\u0000-\u001F\u007F-\u009F]',
  );

  late bool _isDaylightMode = widget.initialDaylightMode;
  late PosDisplayInvoiceState _state;
  bool _tokenInvalid = false;
  bool _dismissedPaidSession = false;
  bool _fetchInFlight = false;
  int _fetchEpoch = 0;
  PosDisplaySessionClient? _ownedSessionClient;
  Uint8List? _shopPhotoBytes;
  Timer? _paidResetTimer;
  Timer? _countdownTicker;
  Timer? _pollTimer;
  int _secondsRemaining = 5;

  PosDisplaySessionClient _resolveSessionClient() {
    if (widget._sessionClient != null) {
      return widget._sessionClient!;
    }
    return _ownedSessionClient ??= createDefaultPosDisplaySessionClient();
  }

  @override
  void initState() {
    super.initState();
    _initDisplayState();
    if (_state.isPaid) {
      _startPaidResetTimers();
    }
  }

  @override
  void didUpdateWidget(covariant CustomerPosDisplayScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget._standaloneToken != widget._standaloneToken ||
        oldWidget._sessionClient != widget._sessionClient ||
        oldWidget.pollInterval != widget.pollInterval ||
        oldWidget._facade != widget._facade) {
      _cancelTimers();
      _cancelPolling();
      _fetchEpoch++;
      _tokenInvalid = false;
      _dismissedPaidSession = false;
      _initDisplayState();
      if (_state.isPaid) {
        _startPaidResetTimers();
      }
    }
  }

  @override
  void dispose() {
    _fetchEpoch++;
    _cancelTimers();
    _cancelPolling();
    _ownedSessionClient?.dispose();
    _ownedSessionClient = null;
    super.dispose();
  }

  static String _sanitizeQueryText(
    String raw, {
    required int maxLen,
    required String fallback,
  }) {
    final String cleaned = raw.replaceAll(_unsafeTextPattern, '').trim();
    if (cleaned.isEmpty) return fallback;
    return cleaned.length > maxLen ? cleaned.substring(0, maxLen) : cleaned;
  }

  void _initDisplayState() {
    final AppRuntimeFacade? facade = widget._facade;
    if (facade != null) {
      _state = facade.loadPosDisplayState();
      try {
        _shopPhotoBytes = facade.loadOwnProfile(isShop: true).pictureBytes;
      } on StateError {
        _shopPhotoBytes = null;
      }
      return;
    }

    final String rawToken = (widget._standaloneToken ?? '').trim();
    if (!_validTokenPattern.hasMatch(rawToken)) {
      _tokenInvalid = true;
      _state = const PosDisplayInvoiceState(
        shopName: 'Customer Display',
        displayToken: '',
      );
      return;
    }

    _state = PosDisplayInvoiceState(
      shopName: 'Community Shop',
      displayToken: rawToken,
      fiatCurrency: 'KES',
    );
    unawaited(_fetchStandaloneSession());
    final Duration? interval = widget.pollInterval;
    if (interval != null && interval > Duration.zero) {
      _pollTimer = Timer.periodic(interval, (_) {
        unawaited(_fetchStandaloneSession());
      });
    }
  }

  Future<void> _fetchStandaloneSession() async {
    if (widget._facade != null || _tokenInvalid || _fetchInFlight) {
      return;
    }
    final String token = (widget._standaloneToken ?? '').trim();
    if (!_validTokenPattern.hasMatch(token)) {
      return;
    }
    _fetchInFlight = true;
    final int epoch = _fetchEpoch;
    try {
      final PosDisplaySessionSnapshot? snap =
          await _resolveSessionClient().fetchSession(token);
      if (!mounted || epoch != _fetchEpoch) {
        return;
      }
      _applyStandaloneSnapshot(token, snap);
    } on Object {
      if (!mounted || epoch != _fetchEpoch) {
        return;
      }
      if (_state.hasActiveInvoice) {
        setState(() {
          _state = _state.copyWith(
            clearAmountSats: true,
            clearFiatMajor: true,
            clearInvoice: true,
            isPaid: false,
            clearCreatedAtLabel: true,
            clearItemMemo: true,
          );
        });
      }
    } finally {
      _fetchInFlight = false;
    }
  }

  void _applyStandaloneSnapshot(
    String token,
    PosDisplaySessionSnapshot? snap,
  ) {
    if (snap == null || snap.isExpired || snap.isNotFound) {
      if (_state.isPaid) {
        // Allow active 5s green celebration to complete naturally; QR is already cleared.
        return;
      }
      if (_state.hasActiveInvoice || _state.invoice != null) {
        setState(() {
          _state = _state.copyWith(
            clearAmountSats: true,
            clearFiatMajor: true,
            clearInvoice: true,
            isPaid: false,
            clearCreatedAtLabel: true,
            clearItemMemo: true,
          );
        });
      }
      return;
    }

    final String safeShop = _sanitizeQueryText(
      snap.shopName,
      maxLen: 64,
      fallback: 'Community Shop',
    );
    final String cleanedCurrency = _sanitizeQueryText(
      snap.fiatCurrency,
      maxLen: 5,
      fallback: 'KES',
    ).toUpperCase();
    final String safeCurrency = _validCurrencyPattern.hasMatch(cleanedCurrency)
        ? cleanedCurrency
        : 'KES';
    final int? rawSats = snap.amountSats;
    final int? safeSats =
        (rawSats != null && rawSats >= 1 && rawSats <= maxPosDisplaySats)
            ? rawSats
            : null;
    final int? rawFiat = snap.fiatMajor;
    final int? safeFiat =
        (rawFiat != null && rawFiat >= 1 && rawFiat <= maxPosDisplayFiatMajor)
            ? rawFiat
            : null;

    if (snap.isPaid) {
      if (_state.isPaid || _dismissedPaidSession) {
        return;
      }
      setState(() {
        _state = PosDisplayInvoiceState(
          shopName: safeShop,
          displayToken: token,
          amountSats: safeSats,
          fiatMajor: safeFiat,
          fiatCurrency: safeCurrency,
          invoice: null,
          isPaid: true,
        );
      });
      _startPaidResetTimers();
      return;
    }

    if (snap.isActive) {
      _dismissedPaidSession = false;
      final String? rawMemo = snap.itemMemo?.trim();
      final String? safeMemo = (rawMemo != null && rawMemo.isNotEmpty)
          ? _sanitizeQueryText(rawMemo, maxLen: 80, fallback: '')
          : null;

      // Client-side invoice integrity defense-in-depth (`SEC-P4S6-SPEC-05`, `SEC-FT2-01`):
      // verify BIP-173 mainnet BOLT11 amount == snapshot.amountSats OR strict mainnet Spark address!
      final String? rawInvoice = snap.invoice?.trim();
      String? validatedInvoice;
      if (rawInvoice != null && rawInvoice.isNotEmpty) {
        final int? decodedSats = decodeMainnetBolt11Sats(rawInvoice);
        if (decodedSats != null &&
            safeSats != null &&
            decodedSats == safeSats) {
          validatedInvoice = rawInvoice.toLowerCase();
        } else if (_validMainnetSparkPattern.hasMatch(rawInvoice) &&
            safeSats != null) {
          validatedInvoice = rawInvoice;
        }
      }

      setState(() {
        _state = PosDisplayInvoiceState(
          shopName: safeShop,
          displayToken: token,
          amountSats: validatedInvoice != null ? safeSats : null,
          fiatMajor: validatedInvoice != null ? safeFiat : null,
          fiatCurrency: safeCurrency,
          invoice: validatedInvoice,
          isPaid: false,
          createdAtLabel: validatedInvoice != null ? 'Just now' : null,
          itemMemo: (validatedInvoice != null &&
                  safeMemo != null &&
                  safeMemo.isNotEmpty)
              ? safeMemo
              : null,
        );
      });
    }
  }

  void _cancelPolling() {
    _pollTimer?.cancel();
    _pollTimer = null;
  }

  void _cancelTimers() {
    _paidResetTimer?.cancel();
    _paidResetTimer = null;
    _countdownTicker?.cancel();
    _countdownTicker = null;
  }

  void _startPaidResetTimers() {
    _cancelTimers();
    final int totalSecs =
        math.max(1, (widget.paidResetDuration.inMilliseconds / 1000).ceil());
    _secondsRemaining = totalSecs;

    _countdownTicker = Timer.periodic(const Duration(seconds: 1), (Timer t) {
      if (!mounted) {
        t.cancel();
        return;
      }
      if (_secondsRemaining > 1) {
        setState(() => _secondsRemaining -= 1);
      } else {
        t.cancel();
      }
    });

    _paidResetTimer = Timer(widget.paidResetDuration, () {
      _cancelTimers();
      _dismissedPaidSession = true;
      widget._facade?.clearPosDisplay();
      if (mounted) {
        setState(() {
          _state = _state.copyWith(
            clearAmountSats: true,
            clearFiatMajor: true,
            clearInvoice: true,
            isPaid: false,
            clearCreatedAtLabel: true,
            clearItemMemo: true,
          );
        });
      }
    });
  }

  void _simulatePaymentReceived() {
    widget._facade?.markPosDisplayPaid();
    setState(() {
      _state = _state.copyWith(isPaid: true);
    });
    _startPaidResetTimers();
  }

  void _cancelActiveInvoice() {
    _cancelTimers();
    widget._facade?.clearPosDisplay();
    setState(() {
      _state = _state.copyWith(
        clearAmountSats: true,
        clearFiatMajor: true,
        clearInvoice: true,
        isPaid: false,
        clearCreatedAtLabel: true,
        clearItemMemo: true,
      );
    });
  }

  String _shopInitials(String name) {
    final List<String> parts = name
        .trim()
        .split(RegExp(r'\s+'))
        .where((String s) => s.isNotEmpty)
        .toList();
    if (parts.isEmpty) return 'SH';
    if (parts.length == 1) {
      final String w = parts.first;
      return w.length >= 2 ? w.substring(0, 2).toUpperCase() : w.toUpperCase();
    }
    return '${parts.first[0]}${parts[1][0]}'.toUpperCase();
  }

  @override
  Widget build(BuildContext context) {
    final Widget screen;
    if (_tokenInvalid) {
      screen = _buildInvalidTokenView();
    } else if (_state.isPaid) {
      screen = _buildPaidCelebrationView(context);
    } else {
      screen = _buildMainDisplayScaffold(context);
    }
    return AnnotatedRegion<SystemUiOverlayStyle>(
      value: KijijiTokens.darkHeaderOverlayStyle,
      child: screen,
    );
  }

  Widget _buildMainDisplayScaffold(BuildContext context) {
    final Color bg = _isDaylightMode
        ? KijijiTokens.surfacePaper
        : KijijiTokens.surfaceEspresso;
    final Color primaryInk = _isDaylightMode
        ? KijijiTokens.inkPrimary
        : const Color(0xFFFFFFFF);
    final Color secondaryInk = _isDaylightMode
        ? KijijiTokens.inkSecondary
        : KijijiTokens.inkOnEspressoMuted;
    final Color pillBg = _isDaylightMode
        ? KijijiTokens.surfaceCardWhite
        : KijijiTokens.surfaceEspressoElevated;

    return Scaffold(
      key: const Key('customer_pos_display_screen'),
      backgroundColor: bg,
      body: SafeArea(
        child: Column(
          children: <Widget>[
            // Top bar: Exit Preview (in preview mode) / Customer Display badge + Contrast Toggle
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
              child: Row(
                children: <Widget>[
                  Expanded(
                    child: Align(
                      alignment: AlignmentDirectional.centerStart,
                      child: widget.isPreviewMode
                          ? Material(
                              color: pillBg,
                              borderRadius: BorderRadius.circular(999),
                              child: InkWell(
                                key: const Key('pos_display_exit_preview_btn'),
                                onTap: () => Navigator.of(context).pop(),
                                borderRadius: BorderRadius.circular(999),
                                child: Padding(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 12,
                                    vertical: 8,
                                  ),
                                  child: Row(
                                    mainAxisSize: MainAxisSize.min,
                                    children: <Widget>[
                                      KijijiStiftIcon(
                                        StiftIconId.arrowLeft,
                                        size: 16,
                                        color: primaryInk,
                                      ),
                                      const SizedBox(width: 6),
                                      Flexible(
                                        child: Text(
                                          'Exit Preview',
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: TextStyle(
                                            fontSize: 12.5,
                                            fontWeight: FontWeight.w700,
                                            color: primaryInk,
                                          ),
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                              ),
                            )
                          : Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 12,
                                vertical: 7,
                              ),
                              decoration: BoxDecoration(
                                color: pillBg,
                                borderRadius: BorderRadius.circular(999),
                              ),
                              child: Row(
                                mainAxisSize: MainAxisSize.min,
                                children: <Widget>[
                                  const KijijiStiftIcon(
                                    StiftIconId.tv,
                                    size: 15,
                                    color: KijijiTokens.accentBitcoin,
                                  ),
                                  const SizedBox(width: 6),
                                  Flexible(
                                    child: Text(
                                      'Customer Display',
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        fontSize: 12,
                                        fontWeight: FontWeight.w700,
                                        color: primaryInk,
                                      ),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                    ),
                  ),
                  if (widget.isPreviewMode &&
                      MediaQuery.sizeOf(context).width >= 460) ...<Widget>[
                    const SizedBox(width: 8),
                    Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 6,
                      ),
                      decoration: BoxDecoration(
                        color: pillBg,
                        borderRadius: BorderRadius.circular(999),
                      ),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: <Widget>[
                          const KijijiStiftIcon(
                            StiftIconId.tv,
                            size: 14,
                            color: KijijiTokens.accentBitcoin,
                          ),
                          const SizedBox(width: 5),
                          Text(
                            'Customer Display',
                            style: TextStyle(
                              fontSize: 11.5,
                              fontWeight: FontWeight.w700,
                              color: secondaryInk,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                  const SizedBox(width: 8),
                  Material(
                    color: pillBg,
                    shape: const CircleBorder(),
                    child: IconButton(
                      key: const Key('pos_display_contrast_toggle'),
                      tooltip: _isDaylightMode
                          ? 'Switch to Deep Espresso'
                          : 'Switch to Warm Paper Daylight Mode',
                      constraints: const BoxConstraints(
                        minWidth: 44,
                        minHeight: 44,
                      ),
                      icon: KijijiStiftIcon(
                        _isDaylightMode ? StiftIconId.moon : StiftIconId.sun,
                        size: 20,
                        color: KijijiTokens.accentBitcoin,
                      ),
                      onPressed: () =>
                          setState(() => _isDaylightMode = !_isDaylightMode),
                    ),
                  ),
                ],
              ),
            ),
            Expanded(
              child: _state.hasActiveInvoice
                  ? _buildActiveInvoiceBody(
                      context,
                      primaryInk: primaryInk,
                      secondaryInk: secondaryInk,
                      pillBg: pillBg,
                    )
                  : _buildIdleBody(
                      primaryInk: primaryInk,
                      secondaryInk: secondaryInk,
                      pillBg: pillBg,
                    ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildInvalidTokenView() {
    return Scaffold(
      key: const Key('pos_display_invalid_token'),
      backgroundColor: KijijiTokens.surfaceEspresso,
      body: SafeArea(
        child: Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Container(
              constraints: const BoxConstraints(maxWidth: 360),
              padding: const EdgeInsets.all(24),
              decoration: BoxDecoration(
                color: KijijiTokens.surfaceEspressoElevated,
                borderRadius:
                    BorderRadius.circular(KijijiTokens.cardRadius),
              ),
              child: const Column(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.linkOff,
                    size: 44,
                    color: KijijiTokens.accentBitcoin,
                  ),
                  SizedBox(height: 14),
                  Text(
                    'Display link expired',
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      fontSize: 20,
                      fontWeight: FontWeight.w800,
                      color: Color(0xFFFFFFFF),
                    ),
                  ),
                  SizedBox(height: 8),
                  Text(
                    'Ask the shop owner for a new customer display link.',
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      fontSize: 14,
                      height: 1.4,
                      color: KijijiTokens.inkOnEspressoMuted,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildIdleBody({
    required Color primaryInk,
    required Color secondaryInk,
    required Color pillBg,
  }) {
    return Center(
      key: const Key('pos_display_idle'),
      child: SingleChildScrollView(
        padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 20),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Container(
              width: 88,
              height: 88,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: KijijiTokens.surfaceSunGold,
                border: Border.all(
                  color: KijijiTokens.surfaceSunGold,
                  width: 3,
                ),
                boxShadow: KijijiTokens.medallionShadow,
              ),
              clipBehavior: Clip.antiAlias,
              alignment: Alignment.center,
              child: _shopPhotoBytes != null
                  ? Image.memory(
                      _shopPhotoBytes!,
                      width: 88,
                      height: 88,
                      fit: BoxFit.cover,
                    )
                  : Text(
                      _shopInitials(_state.shopName),
                      style: const TextStyle(
                        fontSize: 28,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ),
            ),
            const SizedBox(height: 20),
            Text(
              _state.shopName,
              textAlign: TextAlign.center,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 26,
                fontWeight: FontWeight.w800,
                color: primaryInk,
                letterSpacing: -0.3,
              ),
            ),
            const SizedBox(height: 18),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
              decoration: BoxDecoration(
                color: pillBg,
                borderRadius: BorderRadius.circular(999),
              ),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Container(
                    width: 10,
                    height: 10,
                    decoration: const BoxDecoration(
                      color: KijijiTokens.accentBitcoin,
                      shape: BoxShape.circle,
                    ),
                  ),
                  const SizedBox(width: 10),
                  Flexible(
                    child: Text(
                      'Ready for Bitcoin payment',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w700,
                        color: primaryInk,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 12),
            Text(
              'Read-only counter screen · No wallet balance or keys shown',
              textAlign: TextAlign.center,
              style: TextStyle(
                fontSize: 12,
                color: secondaryInk,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildActiveInvoiceBody(
    BuildContext context, {
    required Color primaryInk,
    required Color secondaryInk,
    required Color pillBg,
  }) {
    final double screenW = MediaQuery.sizeOf(context).width;
    final double qrSize = math.min(screenW * 0.56, 224.0).clamp(160.0, 224.0);
    final int sats = _state.amountSats ?? 0;
    final int? fiat = _state.fiatMajor;
    final bool canSimulatePaid =
        widget._facade?.supportsDemoBackupUnlock == true;

    return Center(
      key: const Key('pos_display_active_qr'),
      child: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(20, 8, 20, 24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Text(
              _state.shopName,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 15,
                fontWeight: FontWeight.w700,
                color: secondaryInk,
              ),
            ),
            const SizedBox(height: 6),
            Directionality(
              textDirection: TextDirection.ltr,
              child: FittedBox(
                fit: BoxFit.scaleDown,
                child: Text(
                  fiat != null
                      ? '${formatGroupedInt(fiat)} ${_state.fiatCurrency}'
                      : '${formatGroupedInt(sats)} sats',
                  key: const Key('pos_display_primary_price'),
                  maxLines: 1,
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontSize: 40,
                    fontWeight: FontWeight.w800,
                    color: primaryInk,
                    letterSpacing: -0.6,
                    fontFeatures: KijijiTokens.tabularFigures,
                  ),
                ),
              ),
            ),
            if (fiat != null) ...<Widget>[
              const SizedBox(height: 2),
              Directionality(
                textDirection: TextDirection.ltr,
                child: Text(
                  '${formatGroupedInt(sats)} sats',
                  key: const Key('pos_display_sats_subtitle'),
                  style: TextStyle(
                    fontSize: 18,
                    fontWeight: FontWeight.w700,
                    color: _isDaylightMode
                        ? KijijiTokens.inkSecondary
                        : KijijiTokens.surfaceSunGold,
                    fontFeatures: KijijiTokens.tabularFigures,
                  ),
                ),
              ),
            ],
            if (_state.itemMemo != null &&
                _state.itemMemo!.isNotEmpty) ...<Widget>[
              const SizedBox(height: 6),
              Text(
                _state.itemMemo!,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 14,
                  fontWeight: FontWeight.w600,
                  color: secondaryInk,
                ),
              ),
            ],
            const SizedBox(height: 18),
            // Massive pure #FFFFFF real scannable ISO/IEC 18004 QR quiet zone card
            Container(
              key: const Key('customer_pos_qr_card'),
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                color: KijijiTokens.qrQuietZoneBackground,
                borderRadius:
                    BorderRadius.circular(KijijiTokens.sheetTopRadius),
                boxShadow: KijijiTokens.dockShadow,
              ),
              child: QrCodeView(
                data: _qrPayloadForInvoice(_state.invoice ?? ''),
                size: qrSize,
                semanticLabel:
                    'Scannable payment QR code for ${formatGroupedInt(sats)} sats',
              ),
            ),
            const SizedBox(height: 18),
            Row(
              mainAxisAlignment: MainAxisAlignment.center,
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.qrScan,
                  size: 19,
                  color: KijijiTokens.accentBitcoin,
                ),
                const SizedBox(width: 8),
                Flexible(
                  child: Text(
                    'Scan with any Bitcoin wallet',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 16,
                      fontWeight: FontWeight.w800,
                      color: primaryInk,
                    ),
                  ),
                ),
              ],
            ),
            if (canSimulatePaid || widget.isPreviewMode) ...<Widget>[
              const SizedBox(height: 20),
              Wrap(
                spacing: 10,
                runSpacing: 8,
                alignment: WrapAlignment.center,
                children: <Widget>[
                  if (canSimulatePaid)
                    FilledButton.icon(
                      key: const Key('pos_display_simulate_paid_btn'),
                      onPressed: _simulatePaymentReceived,
                      style: FilledButton.styleFrom(
                        backgroundColor: KijijiTokens.statusPaidCelebration,
                        foregroundColor: const Color(0xFFFFFFFF),
                        minimumSize: const Size(48, 44),
                      ),
                      icon: const KijijiStiftIcon(
                        StiftIconId.checkCircle,
                        size: 18,
                      ),
                      label: const Text('Simulate Payment Received'),
                    ),
                  if (widget.isPreviewMode)
                    OutlinedButton(
                      key: const Key('pos_display_cancel_btn'),
                      onPressed: _cancelActiveInvoice,
                      style: OutlinedButton.styleFrom(
                        foregroundColor: primaryInk,
                        side: BorderSide(color: secondaryInk),
                        backgroundColor: pillBg,
                        minimumSize: const Size(48, 44),
                      ),
                      child: const Text('Cancel'),
                    ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }

  static String _qrPayloadForInvoice(String invoice) {
    final String trimmed = invoice.trim();
    if (trimmed.isEmpty) return '';
    final String lower = trimmed.toLowerCase();
    if (lower.startsWith('lightning:')) {
      return trimmed.toUpperCase();
    }
    if (lower.startsWith('lnbc')) {
      return 'LIGHTNING:${trimmed.toUpperCase()}';
    }
    return trimmed.toUpperCase();
  }

  Widget _buildPaidCelebrationView(BuildContext context) {
    final bool disableAnimations = MediaQuery.disableAnimationsOf(context);
    final int sats = _state.amountSats ?? 0;
    final int? fiat = _state.fiatMajor;

    return Scaffold(
      key: const Key('pos_display_paid_green'),
      backgroundColor: KijijiTokens.statusPaidCelebration,
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(28),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                TweenAnimationBuilder<double>(
                  tween: Tween<double>(
                    begin: disableAnimations ? 1.0 : 0.72,
                    end: 1.0,
                  ),
                  duration: disableAnimations
                      ? Duration.zero
                      : const Duration(milliseconds: 260),
                  curve: Curves.easeOutBack,
                  builder: (BuildContext ctx, double scale, Widget? child) {
                    return Transform.scale(scale: scale, child: child);
                  },
                  child: const KijijiStiftIcon(
                    StiftIconId.checkCircle,
                    size: 72,
                    color: Color(0xFFFFFFFF),
                  ),
                ),
                const SizedBox(height: 18),
                const Text(
                  'Payment Received!',
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontSize: 30,
                    fontWeight: FontWeight.w800,
                    color: Color(0xFFFFFFFF),
                    letterSpacing: -0.3,
                  ),
                ),
                const SizedBox(height: 14),
                if (fiat != null) ...<Widget>[
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      '${formatGroupedInt(fiat)} ${_state.fiatCurrency}',
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        fontSize: 26,
                        fontWeight: FontWeight.w800,
                        color: Color(0xFFFFFFFF),
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  ),
                  const SizedBox(height: 4),
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      '${formatGroupedInt(sats)} sats',
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.statusPaidCelebrationSub,
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  ),
                ] else if (sats > 0) ...<Widget>[
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      '${formatGroupedInt(sats)} sats',
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        fontSize: 26,
                        fontWeight: FontWeight.w800,
                        color: Color(0xFFFFFFFF),
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  ),
                ],
                const SizedBox(height: 18),
                Text(
                  'Thank you for supporting ${_state.shopName}!',
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w600,
                    color: Color(0xFFFFFFFF),
                  ),
                ),
                const SizedBox(height: 22),
                Text(
                  'Ready for next customer in ${_secondsRemaining}s…',
                  key: const Key('pos_display_paid_countdown'),
                  style: const TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                    color: KijijiTokens.statusPaidCelebrationSub,
                    fontFeatures: KijijiTokens.tabularFigures,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
