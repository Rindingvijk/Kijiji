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

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';

/// Maximum satoshis accepted for a Customer POS Display invoice (`1 BTC`).
const int maxPosDisplaySats = 100000000;

/// Maximum fiat major amount accepted for a Customer POS Display invoice.
const int maxPosDisplayFiatMajor = 100000000;

final RegExp _mainnetBolt11CapturePattern = RegExp(
  r'^lnbc([0-9]{1,12})([munp])?1[02-9ac-hj-np-z]{6,480}$',
);

/// Pure-Dart decoder for lowercase mainnet BOLT11 HRP satoshi amounts (`SEC-FT1-02`).
///
/// Decodes `m` (`* 100000`), `u` (`* 100`), `n` (`/ 10`, must divide evenly),
/// `p` (`/ 10000`, must divide evenly), and no multiplier (`* 100000000`).
/// Returns `null` if malformed, non-mainnet, sub-satoshi, zero, or > [maxPosDisplaySats].
int? decodeMainnetBolt11Sats(String invoice) {
  final Match? match = _mainnetBolt11CapturePattern.firstMatch(invoice);
  if (match == null) {
    return null;
  }
  final String digitsStr = match.group(1)!;
  final String? multiplier = match.group(2);
  if (digitsStr.startsWith('0')) {
    return null;
  }
  final BigInt? value = BigInt.tryParse(digitsStr);
  if (value == null || value <= BigInt.zero) {
    return null;
  }

  final BigInt sats;
  switch (multiplier) {
    case null:
      sats = value * BigInt.from(100000000);
      break;
    case 'm':
      sats = value * BigInt.from(100000);
      break;
    case 'u':
      sats = value * BigInt.from(100);
      break;
    case 'n':
      if (value % BigInt.from(10) != BigInt.zero) {
        return null;
      }
      sats = value ~/ BigInt.from(10);
      break;
    case 'p':
      if (value % BigInt.from(10000) != BigInt.zero) {
        return null;
      }
      sats = value ~/ BigInt.from(10000);
      break;
    default:
      return null;
  }

  if (sats <= BigInt.zero || sats > BigInt.from(maxPosDisplaySats)) {
    return null;
  }
  return sats.toInt();
}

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
        _standaloneShopName = null,
        _standaloneAmountSats = null,
        _standaloneFiatMajor = null,
        _standaloneFiatCurrency = 'KES',
        _standaloneInvoice = null,
        _standaloneItemMemo = null;

  /// Standalone strictly read-only Web/tablet mode booted from `/?pos_display=<token>`.
  /// Holds ZERO [AppRuntimeFacade], ZERO wallet keys, ZERO balance, ZERO owner navigation.
  const CustomerPosDisplayScreen.readOnlyFromToken({
    super.key,
    required String displayToken,
    String shopName = 'Community Shop',
    int? initialAmountSats,
    int? initialFiatMajor,
    String fiatCurrency = 'KES',
    String? initialInvoice,
    String? itemMemo,
    this.initialDaylightMode = false,
    this.paidResetDuration = const Duration(seconds: 5),
  })  : _facade = null,
        isPreviewMode = false,
        _standaloneToken = displayToken,
        _standaloneShopName = shopName,
        _standaloneAmountSats = initialAmountSats,
        _standaloneFiatMajor = initialFiatMajor,
        _standaloneFiatCurrency = fiatCurrency,
        _standaloneInvoice = initialInvoice,
        _standaloneItemMemo = itemMemo;

  final AppRuntimeFacade? _facade;
  final bool isPreviewMode;
  final bool initialDaylightMode;
  final Duration paidResetDuration;

  final String? _standaloneToken;
  final String? _standaloneShopName;
  final int? _standaloneAmountSats;
  final int? _standaloneFiatMajor;
  final String _standaloneFiatCurrency;
  final String? _standaloneInvoice;
  final String? _standaloneItemMemo;

  @override
  State<CustomerPosDisplayScreen> createState() =>
      _CustomerPosDisplayScreenState();
}

class _CustomerPosDisplayScreenState extends State<CustomerPosDisplayScreen> {
  static final RegExp _validTokenPattern = RegExp(r'^[A-Za-z0-9_-]{16,128}$');
  static final RegExp _validCurrencyPattern = RegExp(r'^[A-Z]{3,5}$');
  static final RegExp _validMainnetBolt11Pattern = RegExp(
    r'^lnbc[0-9]{1,12}[munp]?1[02-9ac-hj-np-z]{6,480}$',
  );
  static final RegExp _validMainnetSparkPattern = RegExp(
    r'^spark1[02-9ac-hj-np-z]{6,200}$',
  );
  static final RegExp _unsafeTextPattern = RegExp(
    r'[<>]|[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\u200B-\u200D\u2060\uFEFF\u00AD\u0000-\u001F\u007F-\u009F]',
  );

  late bool _isDaylightMode = widget.initialDaylightMode;
  late PosDisplayInvoiceState _state;
  bool _tokenInvalid = false;
  Uint8List? _shopPhotoBytes;
  Timer? _paidResetTimer;
  Timer? _countdownTicker;
  int _secondsRemaining = 5;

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
        oldWidget._standaloneInvoice != widget._standaloneInvoice ||
        oldWidget._standaloneAmountSats != widget._standaloneAmountSats ||
        oldWidget._standaloneFiatMajor != widget._standaloneFiatMajor ||
        oldWidget._standaloneShopName != widget._standaloneShopName ||
        oldWidget._standaloneFiatCurrency != widget._standaloneFiatCurrency ||
        oldWidget._standaloneItemMemo != widget._standaloneItemMemo ||
        oldWidget._facade != widget._facade) {
      _cancelTimers();
      _tokenInvalid = false;
      _initDisplayState();
      if (_state.isPaid) {
        _startPaidResetTimers();
      }
    }
  }

  @override
  void dispose() {
    _cancelTimers();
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

    final String safeShop = _sanitizeQueryText(
      widget._standaloneShopName ?? 'Community Shop',
      maxLen: 64,
      fallback: 'Community Shop',
    );
    final String cleanedCurrency = _sanitizeQueryText(
      widget._standaloneFiatCurrency,
      maxLen: 5,
      fallback: 'KES',
    ).toUpperCase();
    final String safeCurrency = _validCurrencyPattern.hasMatch(cleanedCurrency)
        ? cleanedCurrency
        : 'KES';
    final String? rawMemo = widget._standaloneItemMemo?.trim();
    final String? safeMemo = (rawMemo != null && rawMemo.isNotEmpty)
        ? _sanitizeQueryText(rawMemo, maxLen: 80, fallback: '')
        : null;
    final int? rawSats = widget._standaloneAmountSats;
    final int? safeSats =
        (rawSats != null && rawSats >= 1 && rawSats <= maxPosDisplaySats)
            ? rawSats
            : null;
    final int? rawFiat = widget._standaloneFiatMajor;
    final int? safeFiat =
        (rawFiat != null && rawFiat >= 1 && rawFiat <= maxPosDisplayFiatMajor)
            ? rawFiat
            : null;

    // Strict fail-closed invoice allowlist + BOLT11-vs-sats amount integrity check (`SEC-FT1-02`)
    final String? rawInvoice = widget._standaloneInvoice?.trim();
    String? validatedInvoice;
    if (rawInvoice != null && rawInvoice.isNotEmpty) {
      if (_validMainnetBolt11Pattern.hasMatch(rawInvoice)) {
        final int? decodedSats = decodeMainnetBolt11Sats(rawInvoice);
        if (decodedSats != null && safeSats != null && decodedSats == safeSats) {
          validatedInvoice = rawInvoice;
        }
      } else if (_validMainnetSparkPattern.hasMatch(rawInvoice) &&
          safeSats != null) {
        validatedInvoice = rawInvoice;
      }
    }

    _state = PosDisplayInvoiceState(
      shopName: safeShop,
      displayToken: rawToken,
      amountSats: validatedInvoice != null ? safeSats : null,
      fiatMajor: validatedInvoice != null ? safeFiat : null,
      fiatCurrency: safeCurrency,
      invoice: validatedInvoice,
      isPaid: false,
      createdAtLabel: validatedInvoice != null ? 'Just now' : null,
      itemMemo: (validatedInvoice != null && safeMemo != null && safeMemo.isNotEmpty)
          ? safeMemo
          : null,
    );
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
    if (_tokenInvalid) {
      return _buildInvalidTokenView();
    }

    if (_state.isPaid) {
      return _buildPaidCelebrationView(context);
    }

    final Color bg = _isDaylightMode
        ? BitcoinBabiesTokens.surfacePaper
        : BitcoinBabiesTokens.surfaceEspresso;
    final Color primaryInk = _isDaylightMode
        ? BitcoinBabiesTokens.inkPrimary
        : const Color(0xFFFFFFFF);
    final Color secondaryInk = _isDaylightMode
        ? BitcoinBabiesTokens.inkSecondary
        : BitcoinBabiesTokens.inkOnEspressoMuted;
    final Color pillBg = _isDaylightMode
        ? BitcoinBabiesTokens.surfaceCardWhite
        : BitcoinBabiesTokens.surfaceEspressoElevated;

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
                                      Icon(
                                        Icons.arrow_back,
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
                                  const Icon(
                                    Icons.tv_outlined,
                                    size: 15,
                                    color: BitcoinBabiesTokens.accentBitcoin,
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
                          const Icon(
                            Icons.tv_outlined,
                            size: 14,
                            color: BitcoinBabiesTokens.accentBitcoin,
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
                      icon: Icon(
                        _isDaylightMode
                            ? Icons.dark_mode_outlined
                            : Icons.wb_sunny_outlined,
                        size: 20,
                        color: BitcoinBabiesTokens.accentBitcoin,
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
      backgroundColor: BitcoinBabiesTokens.surfaceEspresso,
      body: SafeArea(
        child: Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Container(
              constraints: const BoxConstraints(maxWidth: 360),
              padding: const EdgeInsets.all(24),
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.surfaceEspressoElevated,
                borderRadius:
                    BorderRadius.circular(BitcoinBabiesTokens.cardRadius),
              ),
              child: const Column(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Icon(
                    Icons.link_off_outlined,
                    size: 44,
                    color: BitcoinBabiesTokens.accentBitcoin,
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
                      color: BitcoinBabiesTokens.inkOnEspressoMuted,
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
                color: BitcoinBabiesTokens.surfaceSunGold,
                border: Border.all(
                  color: BitcoinBabiesTokens.surfaceSunGold,
                  width: 3,
                ),
                boxShadow: BitcoinBabiesTokens.medallionShadow,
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
                        color: BitcoinBabiesTokens.surfaceEspresso,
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
                      color: BitcoinBabiesTokens.accentBitcoin,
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
                    fontFeatures: BitcoinBabiesTokens.tabularFigures,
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
                        ? BitcoinBabiesTokens.inkSecondary
                        : BitcoinBabiesTokens.surfaceSunGold,
                    fontFeatures: BitcoinBabiesTokens.tabularFigures,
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
            // Massive pure #FFFFFF QR quiet zone card
            Container(
              key: const Key('customer_pos_qr_card'),
              padding: const EdgeInsets.all(24),
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.qrQuietZoneBackground,
                borderRadius:
                    BorderRadius.circular(BitcoinBabiesTokens.sheetTopRadius),
                boxShadow: BitcoinBabiesTokens.dockShadow,
              ),
              child: Icon(
                Icons.qr_code_2,
                size: qrSize,
                color: BitcoinBabiesTokens.qrQuietZoneModules,
              ),
            ),
            const SizedBox(height: 18),
            Row(
              mainAxisAlignment: MainAxisAlignment.center,
              children: <Widget>[
                const Icon(
                  Icons.qr_code_scanner_outlined,
                  size: 19,
                  color: BitcoinBabiesTokens.accentBitcoin,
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
                        backgroundColor: BitcoinBabiesTokens.statusPaidCelebration,
                        foregroundColor: const Color(0xFFFFFFFF),
                        minimumSize: const Size(48, 44),
                      ),
                      icon: const Icon(Icons.check_circle_outline, size: 18),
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

  Widget _buildPaidCelebrationView(BuildContext context) {
    final bool disableAnimations = MediaQuery.disableAnimationsOf(context);
    final int sats = _state.amountSats ?? 0;
    final int? fiat = _state.fiatMajor;

    return Scaffold(
      key: const Key('pos_display_paid_green'),
      backgroundColor: BitcoinBabiesTokens.statusPaidCelebration,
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
                  child: const Icon(
                    Icons.check_circle_outline,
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
                        fontFeatures: BitcoinBabiesTokens.tabularFigures,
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
                        color: BitcoinBabiesTokens.statusPaidCelebrationSub,
                        fontFeatures: BitcoinBabiesTokens.tabularFigures,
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
                        fontFeatures: BitcoinBabiesTokens.tabularFigures,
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
                    color: BitcoinBabiesTokens.statusPaidCelebrationSub,
                    fontFeatures: BitcoinBabiesTokens.tabularFigures,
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
