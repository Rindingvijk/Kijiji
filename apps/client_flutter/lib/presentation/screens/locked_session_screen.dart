/// Tier-3 Iconic Full-Screen SunGold In-App Locked Session Re-Unlock & Quick Pay Screen
/// (`ARCH-M2S2-001` §3, `CR-M21-N4(b)`, `Sprint K` Bugs #2, #3 & #7, `Sprint N` Lock-Screen Quick Pay).
///
/// Shown after manual `Lock App`, foreground resume after `autoLockSeconds`,
/// or cold-start reopen after `>= autoLockSeconds` since `lastActiveAtUnix`.
/// Re-unlock invokes native storage bootstrap + Spend PIN or Hardware Biometric
/// verification (`SEC-SJ-01`) before restoring [SovereignCommunityApp].
///
/// When opt-in Lock-Screen Quick Pay is enabled (`Sprint N`), subtle tonal
/// `Receive` and `Scan` shortcuts appear beneath `Unlock`:
/// - `Receive` operates strictly on public Lightning Address(es) + cached rate
///   + zero-vault SSRF-pinned LNURL-pay/LUD-21 endpoints (`0` balance/history/seed!).
/// - `Scan` captures a payment target into a dismissible preview chip so one
///   PIN/biometric unlock opens pre-filled Send immediately.
///
/// Security & Layer Invariants:
/// - Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, or `lib/core/security/**` imports.
/// - Enforces Android `FLAG_SECURE` silently & continuously via Tier-2 `ScreenSecurityController`.
/// - Stores entered PIN digits strictly as mutable ASCII codes wiped with zero on submit, mode switch, & `dispose()`.
/// - Full-bleed SunGold (`#F9C53D`) with `SystemUiOverlayStyle.dark` (`16.3:1` AAA warm-white keys + `#1E1512` ink).

import 'dart:async' show Timer;
import 'dart:typed_data';

import 'package:flutter/services.dart'
    show Clipboard, ClipboardData, HapticFeedback, SystemUiOverlayStyle;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/kijiji_pin_numpad.dart';
import '../widgets/qr_code_view.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

/// Callback invoked when the user submits their Spend PIN as a string.
typedef SpendPinUnlockCallback = Future<WalletOperationResult> Function(
  String spendPin,
);

/// Callback invoked when the user unlocks via wipeable ASCII UTF-8 [pinBytes]
/// (used by both Biometrics and zeroizable PIN numpad submission, `SEC-SJ-01`).
typedef SpendPinBytesUnlockCallback = Future<WalletOperationResult> Function(
  Uint8List pinBytes,
);

/// Zero-vault LNURL-pay invoice requester injected by root host / tests (`Sprint N`).
typedef LockedQuickInvoiceRequester = Future<LockedQuickInvoiceResult> Function({
  required String lud16,
  required int amountSats,
});

/// Zero-vault LUD-21 payment status poller injected by root host / tests (`Sprint N`).
typedef LockedQuickPaymentVerifier = Future<bool> Function({
  required String verifyUrl,
});

enum _LockedViewMode {
  unlock,
  receiveStaticQr,
  receiveAmount,
  receiveInvoiceQr,
  receivePaid,
}

class KijijiLockedSessionScreen extends StatefulWidget {
  const KijijiLockedSessionScreen({
    super.key,
    required this.onUnlockWithPin,
    this.onUnlockWithPinBytes,
    this.screenSecurity,
    this.biometricBridge,
    this.isWebSurface = false,
    this.quickPayConfig,
    this.onRequestQuickInvoice,
    this.onVerifyQuickPayment,
    this.onScanPaymentQr,
    this.onUnlockWithScannedTarget,
    this.nowProvider,
  });

  final SpendPinUnlockCallback onUnlockWithPin;
  final SpendPinBytesUnlockCallback? onUnlockWithPinBytes;
  final ScreenSecurityController? screenSecurity;
  final BiometricAuthBridge? biometricBridge;
  final bool isWebSurface;
  final LockScreenQuickPayConfig? quickPayConfig;
  final LockedQuickInvoiceRequester? onRequestQuickInvoice;
  final LockedQuickPaymentVerifier? onVerifyQuickPayment;
  final Future<QrScanResult> Function()? onScanPaymentQr;
  final ValueChanged<String>? onUnlockWithScannedTarget;
  final DateTime Function()? nowProvider;

  @override
  State<KijijiLockedSessionScreen> createState() =>
      _KijijiLockedSessionScreenState();
}

class _KijijiLockedSessionScreenState extends State<KijijiLockedSessionScreen> {
  static const Duration _pollInterval = Duration(milliseconds: 2500);
  static const Duration _maxPollLifetime = Duration(minutes: 5);
  static const int _maxAmountDigits = 9;
  static const Color _tonalSurface = Color(0x181E1512);
  static const Color _tonalBorder = Color(0x281E1512);
  static const Color _tonalActiveSurface = Color(0xFF1E1512);

  final List<int> _digitCodes = <int>[];
  ScreenSecurityController? _activeScreenSecurity;
  bool _unlocking = false;
  bool _biometricEnrolled = false;
  bool _biometricInvalidated = false;
  bool _autoBiometricTriggered = false;
  String? _errorMessage;

  // Sprint N Quick Pay volatile UI state (strictly zero balance/history/keys).
  _LockedViewMode _viewMode = _LockedViewMode.unlock;
  bool _selectedShopSlot = false;
  bool _amountInFiat = false;
  String _amountDigits = '';
  bool _requestingInvoice = false;
  int _invoiceRequestSeq = 0;
  LockedQuickInvoiceResult? _activeInvoice;
  String? _quickPayError;
  String? _pendingScannedTarget;
  bool _copiedFeedback = false;
  Timer? _copiedResetTimer;
  Timer? _verifyPollTimer;
  DateTime? _pollStartedAt;
  bool _pollInFlight = false;

  DateTime _now() => (widget.nowProvider ?? DateTime.now)();
  int _nowUnix() => _now().millisecondsSinceEpoch ~/ 1000;

  BiometricAuthBridge get _biometrics =>
      widget.biometricBridge ?? BiometricAuthBridge.shared;

  bool get _isQuickPayEnabled =>
      !widget.isWebSurface &&
      widget.quickPayConfig != null &&
      widget.quickPayConfig!.enabled;

  @override
  void initState() {
    super.initState();
    _activeScreenSecurity =
        widget.screenSecurity ??
        ScreenSecurityScope.readOf(context) ??
        ScreenSecurityController.shared;
    _activeScreenSecurity!.acquireSensitiveLock().ignore();
    _biometricInvalidated =
        _biometrics.hasInvalidationNotice(ProfileSlot.personal);
    if (!widget.isWebSurface) {
      _probeAndAutoTriggerBiometrics().ignore();
    }
  }

  @override
  void didUpdateWidget(covariant KijijiLockedSessionScreen oldWidget) {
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
    if (!_isQuickPayEnabled && _viewMode != _LockedViewMode.unlock) {
      _stopVerifyPolling();
      _viewMode = _LockedViewMode.unlock;
    }
  }

  void _wipeLocalDigits() {
    for (int i = 0; i < _digitCodes.length; i++) {
      _digitCodes[i] = 0;
    }
    _digitCodes.clear();
  }

  void _stopVerifyPolling() {
    _verifyPollTimer?.cancel();
    _verifyPollTimer = null;
    _pollStartedAt = null;
    _pollInFlight = false;
  }

  void _clearCopyFeedback() {
    _copiedResetTimer?.cancel();
    _copiedResetTimer = null;
    _copiedFeedback = false;
  }

  @override
  void dispose() {
    _stopVerifyPolling();
    _clearCopyFeedback();
    _activeScreenSecurity?.releaseSensitiveLock().ignore();
    _activeScreenSecurity = null;
    _wipeLocalDigits();
    super.dispose();
  }

  Future<void> _probeAndAutoTriggerBiometrics() async {
    final bool available = await _biometrics.isBiometricAvailable(
      isWebSurface: widget.isWebSurface,
    );
    if (!available || !mounted) return;
    final bool enrolled = await _biometrics.hasEnrolledBiometricPin(
      slot: ProfileSlot.personal,
      isWebSurface: widget.isWebSurface,
    );
    if (!mounted) return;
    setState(() {
      _biometricEnrolled = enrolled;
      _biometricInvalidated =
          _biometrics.hasInvalidationNotice(ProfileSlot.personal);
    });
    if (enrolled &&
        !_autoBiometricTriggered &&
        !_unlocking &&
        _viewMode == _LockedViewMode.unlock &&
        _digitCodes.isEmpty) {
      _autoBiometricTriggered = true;
      await _triggerBiometrics();
    }
  }

  void _dispatchScannedTargetIfReady() {
    final String? target = _pendingScannedTarget?.trim();
    if (target != null && target.isNotEmpty) {
      widget.onUnlockWithScannedTarget?.call(target);
    }
  }

  Future<void> _triggerBiometrics() async {
    if (_unlocking || !_biometricEnrolled || widget.isWebSurface) return;
    final AppLanguage lang = resolveAppLanguage(context);
    setState(() {
      _unlocking = true;
      _errorMessage = null;
    });
    try {
      final BiometricActionResult bio =
          await _biometrics.unlockWithPinBytesCallback(
        slot: ProfileSlot.personal,
        isWebSurface: widget.isWebSurface,
        onUnlockPinBytes: (Uint8List pinBytes) async {
          if (widget.onUnlockWithPinBytes != null) {
            return widget.onUnlockWithPinBytes!(pinBytes);
          }
          // Fallback strictly when a legacy test passes only onUnlockWithPin.
          return widget.onUnlockWithPin(String.fromCharCodes(pinBytes));
        },
      );
      if (bio.success) {
        _dispatchScannedTargetIfReady();
        _wipeLocalDigits();
        return;
      }
      if (!mounted) return;
      setState(() {
        _unlocking = false;
        if (bio.invalidated) {
          _biometricEnrolled = false;
          _biometricInvalidated = true;
          _errorMessage = null;
          _pendingScannedTarget = null;
        } else if (!bio.cancelled) {
          _pendingScannedTarget = null;
          _errorMessage = friendlyWalletErrorMessage(
            lang,
            bio.errorCode,
            bio.message,
          );
        }
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _unlocking = false;
        _pendingScannedTarget = null;
        _errorMessage = AppStrings.t(lang, 'err_pin_locked_cooldown');
      });
    }
  }

  Future<void> _submitUnlock() async {
    if (_unlocking) return;
    final AppLanguage lang = resolveAppLanguage(context);
    if (_digitCodes.length < 4 || _digitCodes.length > 12) {
      setState(() {
        _errorMessage = AppStrings.t(lang, 'unlock_enter_pin_error');
      });
      return;
    }

    final Uint8List pinBytes = Uint8List.fromList(_digitCodes);
    _wipeLocalDigits();

    setState(() {
      _unlocking = true;
      _errorMessage = null;
    });

    try {
      final WalletOperationResult res;
      if (widget.onUnlockWithPinBytes != null) {
        res = await widget.onUnlockWithPinBytes!(pinBytes);
      } else {
        res = await widget.onUnlockWithPin(String.fromCharCodes(pinBytes));
      }
      if (res.success) {
        _dispatchScannedTargetIfReady();
        return;
      }
      if (!mounted) return;
      setState(() {
        _unlocking = false;
        // LOW-SN-02: Clear pending scan target on failed unlock so a wrong PIN never retains stale payment intent.
        _pendingScannedTarget = null;
        _errorMessage = friendlyWalletErrorMessage(
          lang,
          res.errorCode,
          res.message,
        );
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _unlocking = false;
        _pendingScannedTarget = null;
        _errorMessage = AppStrings.t(lang, 'unlock_storage_unavailable_error');
      });
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(pinBytes);
    }
  }

  void _appendPinDigit(int digit) {
    if (_unlocking || _digitCodes.length >= 12) return;
    setState(() {
      _digitCodes.add(0x30 + digit);
      _errorMessage = null;
    });
  }

  void _backspacePinDigit() {
    if (_unlocking || _digitCodes.isEmpty) return;
    setState(() {
      _digitCodes[_digitCodes.length - 1] = 0;
      _digitCodes.removeLast();
      _errorMessage = null;
    });
  }

  // ---- Sprint N: Quick Scan & Quick Receive Flows ----

  Future<void> _handleQuickScanTap() async {
    if (_unlocking || !_isQuickPayEnabled) return;
    final AppLanguage lang = resolveAppLanguage(context);
    try {
      final QrScanResult scan = widget.onScanPaymentQr != null
          ? await widget.onScanPaymentQr!()
          : await QrScannerBridge.shared.scanQr(QrScanMode.payment);
      if (!mounted) return;
      if (scan.isCancelled) return;
      if (scan.isSuccess && (scan.payload ?? '').trim().isNotEmpty) {
        // LOW-SN-01: Unconditionally re-validate payment QR payload through mode-partitioned sanitizer.
        final QrScanResult sanitized = QrScannerBridge.sanitizePayloadForMode(
          scan.payload!,
          QrScanMode.payment,
        );
        if (sanitized.isSuccess &&
            (sanitized.payload ?? '').trim().isNotEmpty) {
          setState(() {
            _pendingScannedTarget = sanitized.payload!.trim();
            _errorMessage = null;
          });
          return;
        }
        setState(() {
          _errorMessage = friendlyWalletErrorMessage(
            lang,
            sanitized.errorCode ?? 'QR_PAYLOAD_REJECTED',
            null,
          );
        });
        return;
      }
      setState(() {
        _errorMessage = friendlyWalletErrorMessage(
          lang,
          scan.errorCode ?? 'QR_PAYLOAD_REJECTED',
          null,
        );
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _errorMessage = AppStrings.t(lang, 'qr_camera_unavailable');
      });
    }
  }

  void _enterReceiveStaticQr() {
    if (!_isQuickPayEnabled) return;
    _wipeLocalDigits();
    _stopVerifyPolling();
    _clearCopyFeedback();
    final LockScreenQuickPayConfig cfg = widget.quickPayConfig!;
    setState(() {
      _viewMode = _LockedViewMode.receiveStaticQr;
      _selectedShopSlot = !cfg.hasPersonalAddress && cfg.hasShopAddress;
      _pendingScannedTarget = null;
      _activeInvoice = null;
      _quickPayError = null;
      _requestingInvoice = false;
      _invoiceRequestSeq++;
    });
  }

  void _handleSystemBack() {
    if (_viewMode == _LockedViewMode.receiveAmount ||
        _viewMode == _LockedViewMode.receiveInvoiceQr) {
      _stopVerifyPolling();
      _clearCopyFeedback();
      setState(() {
        _activeInvoice = null;
        _quickPayError = null;
        _requestingInvoice = false;
        _invoiceRequestSeq++;
        _viewMode = _LockedViewMode.receiveStaticQr;
      });
      return;
    }
    if (_viewMode == _LockedViewMode.receiveStaticQr ||
        _viewMode == _LockedViewMode.receivePaid) {
      _returnToUnlockMode();
    }
  }

  void _returnToUnlockMode() {
    _stopVerifyPolling();
    _clearCopyFeedback();
    setState(() {
      _viewMode = _LockedViewMode.unlock;
      _activeInvoice = null;
      _quickPayError = null;
      _requestingInvoice = false;
      _invoiceRequestSeq++;
    });
  }

  void _selectReceiveSlot({required bool isShop}) {
    if (_selectedShopSlot == isShop) return;
    _stopVerifyPolling();
    _clearCopyFeedback();
    setState(() {
      _selectedShopSlot = isShop;
      _activeInvoice = null;
      _quickPayError = null;
      _requestingInvoice = false;
      _invoiceRequestSeq++;
    });
  }

  void _enterAmountMode() {
    final LockScreenQuickPayConfig? cfg = widget.quickPayConfig;
    if (cfg == null) return;
    _stopVerifyPolling();
    _clearCopyFeedback();
    final bool canFiat = cfg.canShowFiatAmount(_nowUnix());
    setState(() {
      _viewMode = _LockedViewMode.receiveAmount;
      _amountInFiat = canFiat;
      _amountDigits = '';
      _quickPayError = null;
      _requestingInvoice = false;
      _invoiceRequestSeq++;
    });
  }

  void _appendAmountDigit(int digit) {
    if (_requestingInvoice) return;
    if (_amountDigits.isEmpty && digit == 0) return;
    if (_amountDigits.length >= _maxAmountDigits) return;
    setState(() {
      _amountDigits = '$_amountDigits$digit';
      _quickPayError = null;
    });
  }

  void _backspaceAmountDigit() {
    if (_requestingInvoice || _amountDigits.isEmpty) return;
    setState(() {
      _amountDigits = _amountDigits.substring(0, _amountDigits.length - 1);
      _quickPayError = null;
    });
  }

  void _toggleAmountUnit() {
    final LockScreenQuickPayConfig? cfg = widget.quickPayConfig;
    if (_requestingInvoice || cfg == null || !cfg.canShowFiatAmount(_nowUnix())) {
      return;
    }
    final int currentVal = int.tryParse(_amountDigits) ?? 0;
    String convertedDigits = '';
    if (currentVal > 0) {
      if (_amountInFiat) {
        final int? sats = cfg.fiatMajorToSats(currentVal);
        if (sats != null && sats > 0) {
          convertedDigits = '$sats';
        }
      } else {
        final int? fiat = cfg.satsToFiatMajor(currentVal, nowUnix: _nowUnix());
        if (fiat != null && fiat > 0) {
          convertedDigits = '$fiat';
        }
      }
    }
    if (convertedDigits.length > _maxAmountDigits) {
      convertedDigits = convertedDigits.substring(0, _maxAmountDigits);
    }
    setState(() {
      _amountInFiat = !_amountInFiat;
      _amountDigits = convertedDigits;
      _quickPayError = null;
    });
  }

  int _computedAmountSats(LockScreenQuickPayConfig cfg, int nowUnix) {
    final int raw = int.tryParse(_amountDigits) ?? 0;
    if (raw <= 0) return 0;
    if (_amountInFiat && cfg.canShowFiatAmount(nowUnix)) {
      return cfg.fiatMajorToSats(raw) ?? 0;
    }
    return raw;
  }

  Future<void> _requestDynamicInvoice() async {
    final LockScreenQuickPayConfig? cfg = widget.quickPayConfig;
    if (_requestingInvoice || cfg == null) return;
    final AppLanguage lang = resolveAppLanguage(context);
    final String? lud16 = cfg.activeAddressForSlot(isShop: _selectedShopSlot);
    final int amountSats = _computedAmountSats(cfg, _nowUnix());
    if (lud16 == null || amountSats <= 0) return;

    final LockedQuickInvoiceRequester? requester = widget.onRequestQuickInvoice;
    if (requester == null) {
      setState(() {
        _quickPayError = friendlyWalletErrorMessage(lang, 'WALLET_OFFLINE', null);
      });
      return;
    }

    final int reqSeq = ++_invoiceRequestSeq;
    setState(() {
      _requestingInvoice = true;
      _quickPayError = null;
    });

    try {
      final LockedQuickInvoiceResult res = await requester(
        lud16: lud16,
        amountSats: amountSats,
      );
      if (!mounted || reqSeq != _invoiceRequestSeq) return;
      if (!res.success || (res.bolt11 ?? '').trim().isEmpty) {
        setState(() {
          _requestingInvoice = false;
          _quickPayError = friendlyWalletErrorMessage(
            lang,
            res.errorCode,
            res.message,
          );
        });
        return;
      }
      _clearCopyFeedback();
      _startVerifyPolling(res);
      setState(() {
        _requestingInvoice = false;
        _activeInvoice = res;
        _viewMode = _LockedViewMode.receiveInvoiceQr;
        _quickPayError = null;
      });
    } on Object {
      if (!mounted || reqSeq != _invoiceRequestSeq) return;
      setState(() {
        _requestingInvoice = false;
        _quickPayError = friendlyWalletErrorMessage(lang, 'WALLET_OFFLINE', null);
      });
    }
  }

  void _startVerifyPolling(LockedQuickInvoiceResult invoice) {
    _stopVerifyPolling();
    final String? verifyUrl = invoice.verifyUrl?.trim();
    if (verifyUrl == null ||
        verifyUrl.isEmpty ||
        widget.onVerifyQuickPayment == null) {
      return;
    }
    _pollStartedAt = _now();
    _verifyPollTimer = Timer.periodic(_pollInterval, (_) {
      _pollInvoiceStatus(invoice, verifyUrl).ignore();
    });
  }

  Future<void> _pollInvoiceStatus(
    LockedQuickInvoiceResult invoice,
    String verifyUrl,
  ) async {
    if (!mounted ||
        _pollInFlight ||
        _viewMode != _LockedViewMode.receiveInvoiceQr ||
        !identical(_activeInvoice, invoice)) {
      return;
    }
    final DateTime? startedAt = _pollStartedAt;
    if (startedAt != null &&
        _now().difference(startedAt) >= _maxPollLifetime) {
      _stopVerifyPolling();
      if (mounted) setState(() {});
      return;
    }
    final LockedQuickPaymentVerifier? verifier = widget.onVerifyQuickPayment;
    if (verifier == null) return;

    _pollInFlight = true;
    try {
      final bool settled = await verifier(verifyUrl: verifyUrl);
      if (!mounted ||
          _viewMode != _LockedViewMode.receiveInvoiceQr ||
          !identical(_activeInvoice, invoice)) {
        return;
      }
      if (settled) {
        _stopVerifyPolling();
        HapticFeedback.heavyImpact().ignore();
        setState(() {
          _viewMode = _LockedViewMode.receivePaid;
        });
      }
    } on Object {
      // Transient network hiccup; keep polling quietly until timeout.
    } finally {
      _pollInFlight = false;
    }
  }

  void _copyTextWithFeedback(String value) {
    final String trimmed = value.trim();
    if (trimmed.isEmpty) return;
    Clipboard.setData(ClipboardData(text: trimmed)).ignore();
    HapticFeedback.selectionClick().ignore();
    _copiedResetTimer?.cancel();
    setState(() => _copiedFeedback = true);
    _copiedResetTimer = Timer(const Duration(seconds: 2), () {
      if (mounted) {
        setState(() => _copiedFeedback = false);
      }
    });
  }

  static String _formatScannedTargetPreview(String raw) {
    final String trimmed = raw.trim();
    final ChatPaymentCardMatch? parsed = scanLinearChatPaymentRequest(trimmed);
    if (parsed != null) {
      if (parsed.verifiedAmountSats != null) {
        return '${formatGroupedInt(parsed.verifiedAmountSats!)} sats · ${parsed.displayTarget}';
      }
      return parsed.displayTarget;
    }
    String clean = trimmed;
    final String lower = clean.toLowerCase();
    if (lower.startsWith('lightning:')) {
      clean = clean.substring('lightning:'.length);
    } else if (lower.startsWith('bitcoin:')) {
      clean = clean.substring('bitcoin:'.length);
    }
    if (clean.length <= 26) {
      return clean;
    }
    return '${clean.substring(0, 12)}…${clean.substring(clean.length - 8)}';
  }

  Widget _buildTonalButton({
    required Key key,
    required StiftIconId icon,
    required String label,
    required VoidCallback? onPressed,
    double minHeight = 48,
    EdgeInsetsGeometry padding = const EdgeInsets.symmetric(horizontal: 14),
  }) {
    return OutlinedButton(
      key: key,
      onPressed: onPressed,
      style: OutlinedButton.styleFrom(
        backgroundColor: _tonalSurface,
        foregroundColor: KijijiTokens.surfaceEspresso,
        disabledForegroundColor: const Color(0x801E1512),
        side: const BorderSide(color: _tonalBorder, width: 1),
        minimumSize: Size(44, minHeight),
        padding: padding,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
        ),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        mainAxisAlignment: MainAxisAlignment.center,
        children: <Widget>[
          KijijiStiftIcon(
            icon,
            size: 18,
            color: KijijiTokens.surfaceEspresso,
          ),
          const SizedBox(width: 8),
          Flexible(
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                fontSize: 14,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.surfaceEspresso,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildSlotSwitcher(AppLanguage lang, LockScreenQuickPayConfig cfg) {
    final String shopLabel = (cfg.shopName ?? '').trim().isNotEmpty &&
            cfg.shopName!.trim().length <= 12
        ? cfg.shopName!.trim()
        : AppStrings.t(lang, 'quick_pay_slot_shop');

    Widget buildChip({
      required Key key,
      required String label,
      required bool active,
      required VoidCallback onTap,
    }) {
      return Semantics(
        button: true,
        selected: active,
        label: label,
        child: Material(
          color: active ? _tonalActiveSurface : Colors.transparent,
          borderRadius: BorderRadius.circular(12),
          clipBehavior: Clip.antiAlias,
          child: InkWell(
            key: key,
            onTap: onTap,
            child: ConstrainedBox(
              constraints: const BoxConstraints(minHeight: 44, minWidth: 44),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 12),
                child: Center(
                  child: Text(
                    label,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w800,
                      color: active
                          ? const Color(0xFFFFFFFF)
                          : KijijiTokens.surfaceEspresso,
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      );
    }

    return Container(
      padding: const EdgeInsets.all(2),
      decoration: BoxDecoration(
        color: _tonalSurface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _tonalBorder),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Flexible(
            child: buildChip(
              key: const Key('kijiji_locked_receive_slot_personal'),
              label: AppStrings.t(lang, 'quick_pay_slot_personal'),
              active: !_selectedShopSlot,
              onTap: () => _selectReceiveSlot(isShop: false),
            ),
          ),
          Flexible(
            child: buildChip(
              key: const Key('kijiji_locked_receive_slot_shop'),
              label: shopLabel,
              active: _selectedShopSlot,
              onTap: () => _selectReceiveSlot(isShop: true),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildUnlockView(AppLanguage lang, bool disableAnim) {
    final int pinLen = _digitCodes.length;
    final bool canSubmit = !_unlocking && pinLen >= 4;

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Center(
          child: Container(
            key: const Key('kijiji_locked_k_emblem'),
            width: 72,
            height: 72,
            decoration: const BoxDecoration(
              color: Color(0x1A1E1512),
              shape: BoxShape.circle,
            ),
            alignment: Alignment.center,
            child: const KijijiStiftIcon(
              StiftIconId.kijijiK,
              size: 46,
              color: KijijiTokens.surfaceEspresso,
            ),
          ),
        ),
        const SizedBox(height: 16),
        Text(
          AppStrings.t(lang, 'unlock_your_kijiji'),
          key: const Key('kijiji_locked_title'),
          textAlign: TextAlign.center,
          style: const TextStyle(
            fontSize: 24,
            fontWeight: FontWeight.w800,
            letterSpacing: -0.3,
            color: KijijiTokens.surfaceEspresso,
          ),
        ),
        if (_pendingScannedTarget != null) ...<Widget>[
          const SizedBox(height: 10),
          Container(
            key: const Key('kijiji_locked_scan_preview_chip'),
            padding: const EdgeInsetsDirectional.fromSTEB(12, 4, 4, 4),
            decoration: BoxDecoration(
              color: KijijiUnifiedPinNumpad.warmWhiteKeyColor,
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: _tonalBorder),
            ),
            child: Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.qrScan,
                  size: 16,
                  color: KijijiTokens.surfaceEspresso,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      Text(
                        AppStrings.t(lang, 'quick_pay_scan_ready_prefix'),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w700,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                      Directionality(
                        textDirection: TextDirection.ltr,
                        child: Text(
                          _formatScannedTargetPreview(_pendingScannedTarget!),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.surfaceEspresso,
                            fontFeatures: KijijiTokens.tabularFigures,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
                Semantics(
                  button: true,
                  label: AppStrings.t(lang, 'quick_pay_clear_scan'),
                  child: InkWell(
                    key: const Key('kijiji_locked_scan_preview_clear_btn'),
                    borderRadius: BorderRadius.circular(12),
                    onTap: _unlocking
                        ? null
                        : () => setState(() => _pendingScannedTarget = null),
                    child: const SizedBox(
                      width: 44,
                      height: 44,
                      child: Center(
                        child: KijijiStiftIcon(
                          StiftIconId.close,
                          size: 16,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 12),
        KijijiPinDotsRow(
          pinLength: pinLen,
          surface: KijijiNumpadSurface.onSunGold,
          dotsRowKey: const Key('kijiji_unlock_pin_dots_row'),
          language: lang,
        ),
        if (_biometricInvalidated) ...<Widget>[
          const SizedBox(height: 10),
          Semantics(
            liveRegion: true,
            child: Container(
              key: const Key('kijiji_unlock_biometric_invalidated_banner'),
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: KijijiUnifiedPinNumpad.warmWhiteKeyColor,
                borderRadius: BorderRadius.circular(14),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  const Padding(
                    padding: EdgeInsets.only(top: 1),
                    child: KijijiStiftIcon(
                      StiftIconId.warning,
                      size: 18,
                      color: KijijiTokens.statusCaution,
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      AppStrings.t(lang, 'biometric_invalidated_banner'),
                      style: const TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w700,
                        height: 1.35,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
        if (_errorMessage != null) ...<Widget>[
          const SizedBox(height: 10),
          Semantics(
            liveRegion: true,
            child: Container(
              key: const Key('kijiji_unlock_error_banner'),
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: KijijiTokens.statusDangerTint,
                borderRadius: BorderRadius.circular(14),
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
                      _errorMessage!,
                      style: const TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
        const SizedBox(height: 16),
        KijijiUnifiedPinNumpad(
          language: lang,
          pinLength: pinLen,
          surface: KijijiNumpadSurface.onSunGold,
          disabled: _unlocking,
          showBiometricKey: _biometricEnrolled,
          onBiometricPressed: () => _triggerBiometrics().ignore(),
          onDigitPressed: _appendPinDigit,
          onBackspacePressed: _backspacePinDigit,
        ),
        const SizedBox(height: 20),
        FilledButton(
          key: const Key('kijiji_unlock_submit_btn'),
          style: FilledButton.styleFrom(
            backgroundColor: KijijiTokens.surfaceEspresso,
            foregroundColor: const Color(0xFFFFFFFF),
            disabledBackgroundColor: const Color(0x261E1512),
            disabledForegroundColor: const Color(0xB31E1512),
            minimumSize: const Size(double.infinity, 54),
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(999),
            ),
          ),
          onPressed: canSubmit ? () => _submitUnlock().ignore() : null,
          child: _unlocking
              ? (disableAnim
                  ? Text(
                      AppStrings.t(lang, 'unlocking_cta'),
                      style: const TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w800,
                      ),
                    )
                  : const SizedBox(
                      width: 20,
                      height: 20,
                      child: CircularProgressIndicator(
                        strokeWidth: 2.2,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ))
              : Text(
                  AppStrings.t(lang, 'unlock_cta'),
                  style: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w800,
                  ),
                ),
        ),
        if (_isQuickPayEnabled) ...<Widget>[
          const SizedBox(height: 14),
          Row(
            children: <Widget>[
              Expanded(
                child: _buildTonalButton(
                  key: const Key('kijiji_locked_quick_receive_btn'),
                  icon: StiftIconId.qrCode,
                  label: AppStrings.t(lang, 'quick_pay_receive_cta'),
                  onPressed: _unlocking ? null : _enterReceiveStaticQr,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: _buildTonalButton(
                  key: const Key('kijiji_locked_quick_scan_btn'),
                  icon: StiftIconId.qrScan,
                  label: AppStrings.t(lang, 'quick_pay_scan_cta'),
                  onPressed:
                      _unlocking ? null : () => _handleQuickScanTap().ignore(),
                ),
              ),
            ],
          ),
        ],
      ],
    );
  }

  Widget _buildReceiveStaticQrView(
    AppLanguage lang,
    LockScreenQuickPayConfig cfg,
    double maxWidth,
  ) {
    final String? activeLud16 = cfg.activeAddressForSlot(
      isShop: _selectedShopSlot,
    );
    final double qrSize = maxWidth < 340 ? 184.0 : 210.0;

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            _buildTonalButton(
              key: const Key('kijiji_locked_receive_back_btn'),
              icon: StiftIconId.arrowLeft,
              label: AppStrings.t(lang, 'quick_pay_back_to_unlock'),
              onPressed: _returnToUnlockMode,
              minHeight: 44,
              padding: const EdgeInsets.symmetric(horizontal: 12),
            ),
            if (cfg.hasShopAddress) _buildSlotSwitcher(lang, cfg),
          ],
        ),
        const SizedBox(height: 20),
        if (activeLud16 != null) ...<Widget>[
          Center(
            child: Container(
              key: const Key('kijiji_locked_receive_qr_card'),
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                color: KijijiTokens.qrQuietZoneBackground,
                borderRadius: BorderRadius.circular(24),
              ),
              child: QrCodeView(
                data: 'lightning:$activeLud16',
                size: qrSize,
                semanticLabel: 'Lightning Address QR code',
              ),
            ),
          ),
          const SizedBox(height: 16),
          Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              activeLud16,
              key: const Key('kijiji_locked_receive_address_text'),
              textAlign: TextAlign.center,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.surfaceEspresso,
              ),
            ),
          ),
          const SizedBox(height: 10),
          Center(
            child: _buildTonalButton(
              key: const Key('kijiji_locked_receive_copy_btn'),
              icon: _copiedFeedback ? StiftIconId.check : StiftIconId.copy,
              label: _copiedFeedback
                  ? AppStrings.t(lang, 'quick_pay_copied')
                  : AppStrings.t(lang, 'quick_pay_copy_address'),
              onPressed: () => _copyTextWithFeedback(activeLud16),
              minHeight: 44,
            ),
          ),
          const SizedBox(height: 20),
          FilledButton(
            key: const Key('kijiji_locked_receive_set_amount_btn'),
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.surfaceEspresso,
              foregroundColor: const Color(0xFFFFFFFF),
              minimumSize: const Size(double.infinity, 52),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(999),
              ),
            ),
            onPressed: _enterAmountMode,
            child: Text(
              AppStrings.t(lang, 'quick_pay_set_amount'),
              style: const TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w800,
              ),
            ),
          ),
        ] else ...<Widget>[
          Container(
            key: const Key('kijiji_locked_receive_no_address'),
            padding: const EdgeInsets.all(20),
            decoration: BoxDecoration(
              color: KijijiUnifiedPinNumpad.warmWhiteKeyColor,
              borderRadius: BorderRadius.circular(20),
            ),
            child: Column(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.qrCode,
                  size: 36,
                  color: KijijiTokens.surfaceEspresso,
                ),
                const SizedBox(height: 12),
                Text(
                  AppStrings.t(lang, 'quick_pay_no_address_hint'),
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w700,
                    height: 1.4,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 18),
          FilledButton(
            key: const Key('kijiji_locked_no_address_unlock_btn'),
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.surfaceEspresso,
              foregroundColor: const Color(0xFFFFFFFF),
              minimumSize: const Size(double.infinity, 52),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(999),
              ),
            ),
            onPressed: _returnToUnlockMode,
            child: Text(
              AppStrings.t(lang, 'unlock_cta'),
              style: const TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w800,
              ),
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildReceiveAmountView(
    AppLanguage lang,
    LockScreenQuickPayConfig cfg,
    bool disableAnim,
  ) {
    final int nowUnix = _nowUnix();
    final bool canFiat = cfg.canShowFiatAmount(nowUnix);
    final bool usingFiat = _amountInFiat && canFiat;
    final int rawVal = int.tryParse(_amountDigits) ?? 0;
    final int computedSats = _computedAmountSats(cfg, nowUnix);

    final String primaryAmountText = usingFiat
        ? '${formatGroupedInt(rawVal)} ${cfg.fiatCurrency}'
        : '${formatGroupedInt(computedSats)} sats';

    final String? secondaryAmountText = usingFiat
        ? '≈ ${formatGroupedInt(computedSats)} sats'
        : (canFiat
            ? '≈ ${formatGroupedInt(cfg.satsToFiatMajor(computedSats, nowUnix: nowUnix) ?? 0)} ${cfg.fiatCurrency}'
            : null);

    final String slotBadge = _selectedShopSlot
        ? ((cfg.shopName ?? '').trim().isNotEmpty
            ? cfg.shopName!.trim()
            : AppStrings.t(lang, 'quick_pay_slot_shop'))
        : AppStrings.t(lang, 'quick_pay_slot_personal');

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            _buildTonalButton(
              key: const Key('kijiji_locked_amount_back_btn'),
              icon: StiftIconId.arrowLeft,
              label: AppStrings.t(lang, 'quick_pay_back_to_qr'),
              onPressed: _requestingInvoice
                  ? null
                  : () {
                      setState(() {
                        _viewMode = _LockedViewMode.receiveStaticQr;
                        _quickPayError = null;
                      });
                    },
              minHeight: 44,
              padding: const EdgeInsets.symmetric(horizontal: 12),
            ),
            if (cfg.hasShopAddress)
              Container(
                padding: const EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: 8,
                ),
                decoration: BoxDecoration(
                  color: _tonalSurface,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Text(
                  slotBadge,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
              ),
          ],
        ),
        const SizedBox(height: 16),
        Directionality(
          textDirection: TextDirection.ltr,
          child: Text(
            primaryAmountText,
            key: const Key('kijiji_locked_amount_primary_text'),
            textAlign: TextAlign.center,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(
              fontSize: 34,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.surfaceEspresso,
              fontFeatures: KijijiTokens.tabularFigures,
            ),
          ),
        ),
        if (secondaryAmountText != null || canFiat) ...<Widget>[
          const SizedBox(height: 6),
          Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: <Widget>[
              if (secondaryAmountText != null)
                Flexible(
                  child: Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      secondaryAmountText,
                      key: const Key('kijiji_locked_amount_secondary_text'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.surfaceEspresso,
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  ),
                ),
              if (canFiat) ...<Widget>[
                const SizedBox(width: 8),
                Semantics(
                  button: true,
                  label: AppStrings.t(lang, 'quick_pay_swap_unit'),
                  child: Material(
                    color: _tonalSurface,
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(12),
                      side: const BorderSide(color: _tonalBorder),
                    ),
                    clipBehavior: Clip.antiAlias,
                    child: InkWell(
                      key: const Key('kijiji_locked_amount_unit_swap_btn'),
                      onTap: _requestingInvoice ? null : _toggleAmountUnit,
                      child: const SizedBox(
                        width: 44,
                        height: 44,
                        child: Center(
                          child: KijijiStiftIcon(
                            StiftIconId.swap,
                            size: 18,
                            color: KijijiTokens.surfaceEspresso,
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ],
            ],
          ),
        ],
        if (_quickPayError != null) ...<Widget>[
          const SizedBox(height: 10),
          Semantics(
            liveRegion: true,
            child: Container(
              key: const Key('kijiji_locked_quick_error_banner'),
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: KijijiTokens.statusDangerTint,
                borderRadius: BorderRadius.circular(14),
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
                      _quickPayError!,
                      style: const TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
        const SizedBox(height: 14),
        KijijiUnifiedPinNumpad(
          language: lang,
          pinLength: _amountDigits.length,
          surface: KijijiNumpadSurface.onSunGold,
          disabled: _requestingInvoice,
          showBiometricKey: false,
          onDigitPressed: _appendAmountDigit,
          onBackspacePressed: _backspaceAmountDigit,
        ),
        const SizedBox(height: 18),
        FilledButton(
          key: const Key('kijiji_locked_create_invoice_btn'),
          style: FilledButton.styleFrom(
            backgroundColor: KijijiTokens.surfaceEspresso,
            foregroundColor: const Color(0xFFFFFFFF),
            disabledBackgroundColor: const Color(0x261E1512),
            disabledForegroundColor: const Color(0xB31E1512),
            minimumSize: const Size(double.infinity, 52),
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(999),
            ),
          ),
          onPressed: (!_requestingInvoice && computedSats > 0)
              ? () => _requestDynamicInvoice().ignore()
              : null,
          child: _requestingInvoice
              ? (disableAnim
                  ? Text(
                      AppStrings.t(lang, 'quick_pay_creating_invoice'),
                      style: const TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w800,
                      ),
                    )
                  : const SizedBox(
                      width: 20,
                      height: 20,
                      child: CircularProgressIndicator(
                        strokeWidth: 2.2,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                    ))
              : Text(
                  AppStrings.t(lang, 'quick_pay_create_invoice'),
                  style: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w800,
                  ),
                ),
        ),
      ],
    );
  }

  Widget _buildReceiveInvoiceQrView(
    AppLanguage lang,
    LockScreenQuickPayConfig cfg,
    double maxWidth,
  ) {
    final LockedQuickInvoiceResult? inv = _activeInvoice;
    if (inv == null || (inv.bolt11 ?? '').trim().isEmpty) {
      return _buildReceiveStaticQrView(lang, cfg, maxWidth);
    }
    final String bolt11 = inv.bolt11!.trim();
    final int nowUnix = _nowUnix();
    final int? fiat = cfg.satsToFiatMajor(inv.amountSats, nowUnix: nowUnix);
    final double qrSize = maxWidth < 340 ? 184.0 : 210.0;
    final bool hasVerifyUrl = (inv.verifyUrl ?? '').trim().isNotEmpty;

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            _buildTonalButton(
              key: const Key('kijiji_locked_invoice_new_amount_btn'),
              icon: StiftIconId.arrowLeft,
              label: AppStrings.t(lang, 'quick_pay_new_amount'),
              onPressed: _enterAmountMode,
              minHeight: 44,
              padding: const EdgeInsets.symmetric(horizontal: 12),
            ),
            _buildTonalButton(
              key: const Key('kijiji_locked_invoice_clear_btn'),
              icon: StiftIconId.close,
              label: AppStrings.t(lang, 'quick_pay_clear_amount'),
              onPressed: () {
                _stopVerifyPolling();
                _clearCopyFeedback();
                setState(() {
                  _activeInvoice = null;
                  _viewMode = _LockedViewMode.receiveStaticQr;
                });
              },
              minHeight: 44,
              padding: const EdgeInsets.symmetric(horizontal: 12),
            ),
          ],
        ),
        const SizedBox(height: 16),
        Directionality(
          textDirection: TextDirection.ltr,
          child: Text(
            '${formatGroupedInt(inv.amountSats)} sats',
            key: const Key('kijiji_locked_invoice_sats_text'),
            textAlign: TextAlign.center,
            style: const TextStyle(
              fontSize: 30,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.surfaceEspresso,
              fontFeatures: KijijiTokens.tabularFigures,
            ),
          ),
        ),
        if (fiat != null) ...<Widget>[
          const SizedBox(height: 4),
          Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              '≈ ${formatGroupedInt(fiat)} ${cfg.fiatCurrency}',
              key: const Key('kijiji_locked_invoice_fiat_text'),
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontSize: 15,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.surfaceEspresso,
                fontFeatures: KijijiTokens.tabularFigures,
              ),
            ),
          ),
        ],
        const SizedBox(height: 16),
        Center(
          child: Container(
            key: const Key('kijiji_locked_invoice_qr_card'),
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: KijijiTokens.qrQuietZoneBackground,
              borderRadius: BorderRadius.circular(24),
            ),
            child: QrCodeView(
              data: 'lightning:$bolt11',
              size: qrSize,
              semanticLabel: 'Lightning invoice QR code',
            ),
          ),
        ),
        const SizedBox(height: 14),
        Center(
          child: _buildTonalButton(
            key: const Key('kijiji_locked_copy_invoice_btn'),
            icon: _copiedFeedback ? StiftIconId.check : StiftIconId.copy,
            label: _copiedFeedback
                ? AppStrings.t(lang, 'quick_pay_copied')
                : AppStrings.t(lang, 'quick_pay_copy_invoice'),
            onPressed: () => _copyTextWithFeedback(bolt11),
            minHeight: 44,
          ),
        ),
        if (hasVerifyUrl && _verifyPollTimer != null) ...<Widget>[
          const SizedBox(height: 14),
          Center(
            child: Container(
              key: const Key('kijiji_locked_waiting_payment_pill'),
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
              decoration: BoxDecoration(
                color: _tonalSurface,
                borderRadius: BorderRadius.circular(999),
              ),
              child: Text(
                AppStrings.t(lang, 'quick_pay_waiting_payment'),
                style: const TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.surfaceEspresso,
                ),
              ),
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildReceivePaidView(
    AppLanguage lang,
    LockScreenQuickPayConfig cfg,
  ) {
    final int paidSats = _activeInvoice?.amountSats ?? 0;
    final int? fiat = cfg.satsToFiatMajor(paidSats, nowUnix: _nowUnix());

    return Semantics(
      liveRegion: true,
      child: Column(
        key: const Key('kijiji_locked_paid_confirmation'),
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Center(
            child: Container(
              width: 88,
              height: 88,
              decoration: BoxDecoration(
                color: KijijiTokens.surfaceEspresso.withAlpha(22),
                shape: BoxShape.circle,
              ),
              child: const Center(
                child: KijijiStiftIcon(
                  StiftIconId.checkCircle,
                  size: 52,
                  color: KijijiTokens.surfaceEspresso,
                ),
              ),
            ),
          ),
          const SizedBox(height: 18),
          Text(
            AppStrings.t(lang, 'quick_pay_paid_title'),
            textAlign: TextAlign.center,
            style: const TextStyle(
              fontSize: 32,
              fontWeight: FontWeight.w800,
              letterSpacing: -0.4,
              color: KijijiTokens.surfaceEspresso,
            ),
          ),
          const SizedBox(height: 10),
          Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              '+${formatGroupedInt(paidSats)} sats',
              key: const Key('kijiji_locked_paid_sats_text'),
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontSize: 36,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.surfaceEspresso,
                fontFeatures: KijijiTokens.tabularFigures,
              ),
            ),
          ),
          if (fiat != null) ...<Widget>[
            const SizedBox(height: 6),
            Directionality(
              textDirection: TextDirection.ltr,
              child: Text(
                '≈ ${formatGroupedInt(fiat)} ${cfg.fiatCurrency}',
                key: const Key('kijiji_locked_paid_fiat_text'),
                textAlign: TextAlign.center,
                style: const TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.surfaceEspresso,
                  fontFeatures: KijijiTokens.tabularFigures,
                ),
              ),
            ),
          ],
          const SizedBox(height: 28),
          FilledButton(
            key: const Key('kijiji_locked_paid_new_payment_btn'),
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.surfaceEspresso,
              foregroundColor: const Color(0xFFFFFFFF),
              minimumSize: const Size(double.infinity, 52),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(999),
              ),
            ),
            onPressed: _enterReceiveStaticQr,
            child: Text(
              AppStrings.t(lang, 'quick_pay_new_payment'),
              style: const TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w800,
              ),
            ),
          ),
          const SizedBox(height: 12),
          _buildTonalButton(
            key: const Key('kijiji_locked_paid_back_unlock_btn'),
            icon: StiftIconId.lockOpen,
            label: AppStrings.t(lang, 'quick_pay_back_unlock_btn'),
            onPressed: _returnToUnlockMode,
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final AppLanguage lang = resolveAppLanguage(context);
    final bool disableAnim = MediaQuery.disableAnimationsOf(context);
    final double bottomSafe = effectiveBottomSafeInset(context);
    final LockScreenQuickPayConfig? cfg = widget.quickPayConfig;

    return PopScope(
      canPop: _viewMode == _LockedViewMode.unlock,
      onPopInvokedWithResult: (bool didPop, Object? _) {
        if (!didPop) {
          _handleSystemBack();
        }
      },
      child: AnnotatedRegion<SystemUiOverlayStyle>(
        key: const Key('kijiji_locked_overlay_style_region'),
        value: SystemUiOverlayStyle.dark,
        child: Scaffold(
          key: const Key('kijiji_locked_session_screen'),
          backgroundColor: KijijiTokens.surfaceSunGold,
          resizeToAvoidBottomInset: false,
          body: SafeArea(
            bottom: false,
            child: LayoutBuilder(
              builder: (BuildContext context, BoxConstraints constraints) {
                Widget body;
                if (_viewMode == _LockedViewMode.unlock || cfg == null) {
                  body = _buildUnlockView(lang, disableAnim);
                } else if (_viewMode == _LockedViewMode.receiveStaticQr) {
                  body = _buildReceiveStaticQrView(
                    lang,
                    cfg,
                    constraints.maxWidth,
                  );
                } else if (_viewMode == _LockedViewMode.receiveAmount) {
                  body = _buildReceiveAmountView(lang, cfg, disableAnim);
                } else if (_viewMode == _LockedViewMode.receiveInvoiceQr) {
                  body = _buildReceiveInvoiceQrView(
                    lang,
                    cfg,
                    constraints.maxWidth,
                  );
                } else {
                  body = _buildReceivePaidView(lang, cfg);
                }

                return SingleChildScrollView(
                  padding: EdgeInsets.fromLTRB(24, 24, 24, 24 + bottomSafe),
                  child: ConstrainedBox(
                    constraints: BoxConstraints(
                      minHeight: (constraints.maxHeight - 48 - bottomSafe)
                          .clamp(0.0, double.infinity),
                    ),
                    child: Center(
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(maxWidth: 400),
                        child: body,
                      ),
                    ),
                  ),
                );
              },
            ),
          ),
        ),
      ),
    );
  }
}
