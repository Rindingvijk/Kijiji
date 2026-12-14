/// Universal Shared Bitcoin Amount, Payment, Receive & Shop POS Sheet
/// (`FINETUNE_ROUND_1_UX_SPEC.md` §6).
///
/// One shared, zero-jumping 3×4 numeric keypad sheet covering all 5 payment modes:
/// - [BitcoinAmountSheetMode.send]
/// - [BitcoinAmountSheetMode.receive] (`Lightning / Instant` vs `Bitcoin Address (On-Chain)`)
/// - [BitcoinAmountSheetMode.marketPay] (inline green `✓ Paid!` — stays on Market!)
/// - [BitcoinAmountSheetMode.profileZap] (inline green `✓ Paid!` — stays on current tab!)
/// - [BitcoinAmountSheetMode.shopPos] (publishes to 2nd-screen Customer POS Display!)
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi` or `lib/core/security/` imports.

import 'package:flutter/services.dart'
    show
        Clipboard,
        ClipboardData,
        KeyDownEvent,
        LogicalKeyboardKey;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/rounded_sheet.dart';
import 'customer_pos_display_screen.dart';

enum BitcoinAmountSheetMode { send, receive, marketPay, profileZap, shopPos }

/// Opens the universal [BitcoinAmountSheet] inside a `MODAL-CLIP-01` clipped rounded modal.
Future<WalletOperationResult?> showBitcoinAmountSheet({
  required BuildContext context,
  required BitcoinAmountSheetMode mode,
  required AppRuntimeFacade facade,
  required HomeSnapshot snapshot,
  String? recipientTarget,
  String? recipientDisplayName,
  String? itemTitle,
  int? initialAmountSats,
  bool initialOnChainTab = false,
  bool payoutTargetChangedRecently = false,
  VoidCallback? onStateChanged,
  VoidCallback? onOpenBackupKit,
  void Function(CrossCommunitySwitchHint hint)? onRequestCommunitySwitch,
}) {
  return showRoundedCommunitySheet<WalletOperationResult>(
    context: context,
    builder: (BuildContext sheetContext) {
      return BitcoinAmountSheet(
        mode: mode,
        facade: facade,
        snapshot: snapshot,
        recipientTarget: recipientTarget,
        recipientDisplayName: recipientDisplayName,
        itemTitle: itemTitle,
        initialAmountSats: initialAmountSats,
        initialOnChainTab: initialOnChainTab,
        payoutTargetChangedRecently: payoutTargetChangedRecently,
        onStateChanged: onStateChanged,
        onOpenBackupKit: onOpenBackupKit,
        onRequestCommunitySwitch: onRequestCommunitySwitch,
      );
    },
  );
}

class BitcoinAmountSheet extends StatefulWidget {
  const BitcoinAmountSheet({
    super.key,
    required this.mode,
    required this.facade,
    required this.snapshot,
    this.recipientTarget,
    this.recipientDisplayName,
    this.itemTitle,
    this.initialAmountSats,
    this.initialOnChainTab = false,
    this.payoutTargetChangedRecently = false,
    this.onStateChanged,
    this.onOpenBackupKit,
    this.onRequestCommunitySwitch,
  });

  final BitcoinAmountSheetMode mode;
  final AppRuntimeFacade facade;
  final HomeSnapshot snapshot;
  final String? recipientTarget;
  final String? recipientDisplayName;
  final String? itemTitle;
  final int? initialAmountSats;
  final bool initialOnChainTab;
  final bool payoutTargetChangedRecently;
  final VoidCallback? onStateChanged;
  final VoidCallback? onOpenBackupKit;
  final void Function(CrossCommunitySwitchHint hint)? onRequestCommunitySwitch;

  @override
  State<BitcoinAmountSheet> createState() => _BitcoinAmountSheetState();
}

class _BitcoinAmountSheetState extends State<BitcoinAmountSheet> {
  static const String _defaultOnChainAddress =
      'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';

  late bool _isSatsPrimary;
  late bool _receiveOnChainTab;
  late String _rawInput;
  late final TextEditingController _recipientController;
  late final TextEditingController _memoController;
  final FocusNode _recipientFocus = FocusNode();
  final FocusNode _memoFocus = FocusNode();

  bool _showRecipientEditor = false;
  bool _showMemoEditor = false;
  bool _hideSwitchCard = false;
  bool _copiedPrimary = false;
  bool _copiedDisplayLink = false;
  bool _copiedLud16 = false;

  WalletOperationResult? _completedResult;
  int _completedSats = 0;
  int? _completedFiatMinor;
  String? _errorMessage;
  String? _errorTraceId;

  bool get _isSatsOnlyLocked =>
      widget.snapshot.fiatRateFreshness ==
          RateFreshnessBand.suppressedSatsOnly24h ||
      widget.snapshot.satsPerFiatMajorX100 <= 0;

  bool get _isSendLike =>
      widget.mode == BitcoinAmountSheetMode.send ||
      widget.mode == BitcoinAmountSheetMode.marketPay ||
      widget.mode == BitcoinAmountSheetMode.profileZap;

  @override
  void initState() {
    super.initState();
    _isSatsPrimary = _isSatsOnlyLocked;
    _receiveOnChainTab = widget.mode == BitcoinAmountSheetMode.receive &&
        widget.initialOnChainTab;
    _recipientController =
        TextEditingController(text: widget.recipientTarget?.trim() ?? '');
    _memoController =
        TextEditingController(text: widget.itemTitle?.trim() ?? '');
    _rawInput = _initialInputFromSats(widget.initialAmountSats);
  }

  @override
  void dispose() {
    _recipientController.dispose();
    _memoController.dispose();
    _recipientFocus.dispose();
    _memoFocus.dispose();
    super.dispose();
  }

  String _initialInputFromSats(int? sats) {
    if (sats == null || sats <= 0) {
      return '0';
    }
    if (_isSatsPrimary) {
      return '$sats';
    }
    return _formatFiatMinorAsInput(_satsToFiatMinor(sats));
  }

  /// Deterministic integer fixed-point conversion: sats -> fiat minor units (cents, ×100).
  int _satsToFiatMinor(int sats) {
    final int rate = widget.snapshot.satsPerFiatMajorX100;
    if (rate <= 0 || sats <= 0) return 0;
    return (sats * 10000 + rate ~/ 2) ~/ rate;
  }

  /// Deterministic integer fixed-point conversion: fiat minor units (×100) -> sats.
  int _fiatMinorToSats(int fiatMinor) {
    final int rate = widget.snapshot.satsPerFiatMajorX100;
    if (rate <= 0 || fiatMinor <= 0) return 0;
    return (fiatMinor * rate + 5000) ~/ 10000;
  }

  /// Parses raw local-currency string (e.g. `"350"` or `"12.5"`) into integer minor units (×100).
  int _parseFiatMinor(String raw) {
    final String clean = raw.trim();
    if (clean.isEmpty || clean == '0' || clean == '.') return 0;
    final List<String> parts = clean.split('.');
    final int major = int.tryParse(parts.first.isEmpty ? '0' : parts.first) ?? 0;
    int minor = 0;
    if (parts.length > 1) {
      final String frac = parts[1];
      if (frac.length == 1) {
        minor = (int.tryParse(frac) ?? 0) * 10;
      } else if (frac.length >= 2) {
        minor = int.tryParse(frac.substring(0, 2)) ?? 0;
      }
    }
    return major * 100 + minor;
  }

  String _formatFiatMinorAsInput(int fiatMinor) {
    if (fiatMinor <= 0) return '0';
    final int major = fiatMinor ~/ 100;
    final int minor = fiatMinor % 100;
    if (minor == 0) {
      return '$major';
    }
    if (minor % 10 == 0) {
      return '$major.${minor ~/ 10}';
    }
    return '$major.${minor.toString().padLeft(2, '0')}';
  }

  String _formatFiatMinorForDisplay(int fiatMinor) {
    final int major = fiatMinor ~/ 100;
    final int minor = fiatMinor % 100;
    final String groupedMajor = formatGroupedInt(major);
    if (minor == 0) {
      return groupedMajor;
    }
    return '$groupedMajor.${minor.toString().padLeft(2, '0')}';
  }

  String _formatRawInputForDisplay(String raw) {
    if (_isSatsPrimary) {
      final int val = int.tryParse(raw) ?? 0;
      return formatGroupedInt(val);
    }
    if (raw.contains('.')) {
      final List<String> parts = raw.split('.');
      final int major =
          int.tryParse(parts.first.isEmpty ? '0' : parts.first) ?? 0;
      return '${formatGroupedInt(major)}.${parts[1]}';
    }
    final int major = int.tryParse(raw) ?? 0;
    return formatGroupedInt(major);
  }

  int get _currentAmountSats {
    if (_isSatsPrimary) {
      return int.tryParse(_rawInput) ?? 0;
    }
    return _fiatMinorToSats(_parseFiatMinor(_rawInput));
  }

  int? get _currentFiatMinor {
    if (_isSatsOnlyLocked) return null;
    if (!_isSatsPrimary) {
      return _parseFiatMinor(_rawInput);
    }
    return _satsToFiatMinor(int.tryParse(_rawInput) ?? 0);
  }

  String get _primaryDisplayText {
    final String formatted = _formatRawInputForDisplay(_rawInput);
    return _isSatsPrimary
        ? '$formatted sats'
        : '$formatted ${widget.snapshot.fiatCurrency}';
  }

  String? get _secondaryDisplayText {
    if (_isSatsOnlyLocked) return null;
    if (_isSatsPrimary) {
      final int minor = _currentFiatMinor ?? 0;
      return '≈ ${_formatFiatMinorForDisplay(minor)} ${widget.snapshot.fiatCurrency}';
    }
    return '≈ ${formatGroupedInt(_currentAmountSats)} sats';
  }

  void _toggleCurrencyUnit() {
    if (_isSatsOnlyLocked) return;
    final int sats = _currentAmountSats;
    setState(() {
      _errorMessage = null;
      _errorTraceId = null;
      if (_isSatsPrimary) {
        _isSatsPrimary = false;
        _rawInput = _formatFiatMinorAsInput(_satsToFiatMinor(sats));
      } else {
        _isSatsPrimary = true;
        _rawInput = '$sats';
      }
    });
  }

  void _pressDigit(String digit) {
    setState(() {
      _errorMessage = null;
      _errorTraceId = null;
      if (_isSatsPrimary) {
        if (_rawInput == '0') {
          _rawInput = digit;
        } else if (_rawInput.length < 8) {
          _rawInput = '$_rawInput$digit';
        }
        return;
      }

      if (_rawInput.contains('.')) {
        final List<String> parts = _rawInput.split('.');
        if (parts[1].length < 2) {
          _rawInput = '$_rawInput$digit';
        }
      } else if (_rawInput == '0') {
        _rawInput = digit;
      } else if (_rawInput.length < 7) {
        _rawInput = '$_rawInput$digit';
      }
    });
  }

  void _pressDot() {
    if (_isSatsPrimary) return;
    setState(() {
      _errorMessage = null;
      _errorTraceId = null;
      if (!_rawInput.contains('.')) {
        _rawInput = '$_rawInput.';
      }
    });
  }

  void _pressBackspace() {
    setState(() {
      _errorMessage = null;
      _errorTraceId = null;
      if (_rawInput.length <= 1) {
        _rawInput = '0';
      } else {
        _rawInput = _rawInput.substring(0, _rawInput.length - 1);
      }
    });
  }

  void _clearAmount() {
    setState(() {
      _errorMessage = null;
      _errorTraceId = null;
      _rawInput = '0';
    });
  }

  KeyEventResult _handleHardwareKey(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent) return KeyEventResult.ignored;
    if (_recipientFocus.hasFocus || _memoFocus.hasFocus) {
      return KeyEventResult.ignored;
    }
    if (_completedResult != null || _receiveOnChainTab) {
      return KeyEventResult.ignored;
    }
    final LogicalKeyboardKey key = event.logicalKey;
    final String? label = event.character;
    if (label != null && label.length == 1) {
      final int code = label.codeUnitAt(0);
      if (code >= 0x30 && code <= 0x39) {
        _pressDigit(label);
        return KeyEventResult.handled;
      }
      if (label == '.') {
        _pressDot();
        return KeyEventResult.handled;
      }
    }
    if (key == LogicalKeyboardKey.backspace ||
        key == LogicalKeyboardKey.delete) {
      _pressBackspace();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.enter ||
        key == LogicalKeyboardKey.numpadEnter) {
      if (_canSubmit) {
        _submitAction();
        return KeyEventResult.handled;
      }
    }
    return KeyEventResult.ignored;
  }

  String get _effectiveRecipientTarget {
    if (widget.mode == BitcoinAmountSheetMode.send) {
      return _recipientController.text.trim();
    }
    return (widget.recipientTarget ?? widget.recipientDisplayName ?? '').trim();
  }

  String get _effectiveRecipientDisplay {
    final String? display = widget.recipientDisplayName?.trim();
    if (display != null && display.isNotEmpty) {
      final String? item = widget.itemTitle?.trim();
      if (item != null &&
          item.isNotEmpty &&
          widget.mode == BitcoinAmountSheetMode.marketPay) {
        return '$display · $item';
      }
      return display;
    }
    final String target = _effectiveRecipientTarget;
    return target.isEmpty ? 'Recipient' : target;
  }

  bool get _canSubmit {
    if (_currentAmountSats <= 0) return false;
    if (_isSendLike && _effectiveRecipientTarget.isEmpty) {
      return false;
    }
    return true;
  }

  String get _primaryCtaLabel {
    final int sats = _currentAmountSats;
    final String amountLabel = _primaryDisplayText;
    switch (widget.mode) {
      case BitcoinAmountSheetMode.send:
        return sats > 0 ? 'Send $amountLabel' : 'Send Bitcoin';
      case BitcoinAmountSheetMode.marketPay:
      case BitcoinAmountSheetMode.profileZap:
        return sats > 0 ? 'Pay $amountLabel' : 'Pay Bitcoin';
      case BitcoinAmountSheetMode.receive:
        return sats > 0 ? 'Create Request · $amountLabel' : 'Create Request';
      case BitcoinAmountSheetMode.shopPos:
        return sats > 0 ? 'Charge $amountLabel' : 'Charge Customer';
    }
  }

  void _submitAction() {
    final int sats = _currentAmountSats;
    if (sats <= 0) {
      setState(() {
        _errorMessage = 'Enter an amount above 0.';
        _errorTraceId = null;
      });
      return;
    }

    final String memo = _memoController.text.trim();
    final int? fiatMinor = _isSatsOnlyLocked
        ? null
        : (_currentFiatMinor ?? _satsToFiatMinor(sats));

    late final WalletOperationResult res;
    switch (widget.mode) {
      case BitcoinAmountSheetMode.send:
      case BitcoinAmountSheetMode.marketPay:
      case BitcoinAmountSheetMode.profileZap:
        final String target = _effectiveRecipientTarget;
        if (target.isEmpty) {
          setState(() {
            _errorMessage = 'Choose a contact or enter a Lightning Address.';
            _errorTraceId = null;
            _showRecipientEditor = true;
          });
          return;
        }
        res = widget.facade.executeSendPayment(target, sats, memo: memo);
        break;
      case BitcoinAmountSheetMode.receive:
        res = widget.facade.createReceiveInvoice(sats, memo: memo);
        break;
      case BitcoinAmountSheetMode.shopPos:
        res = widget.facade.createMerchantPosInvoice(
          shopPubkey: widget.facade.activeShopPubkey,
          actorRole: 'merchant_owner',
          amountSats: sats,
        );
        if (res.success && res.invoiceOrReceipt != null) {
          widget.facade.publishToPosDisplay(
            amountSats: sats,
            invoice: res.invoiceOrReceipt!,
            itemMemo: memo.isEmpty ? null : memo,
          );
        }
        break;
    }

    if (!res.success) {
      setState(() {
        _errorMessage = _friendlyErrorMessage(res);
        _errorTraceId = res.traceId;
      });
      return;
    }

    widget.onStateChanged?.call();
    setState(() {
      _completedResult = res;
      _completedSats = sats;
      _completedFiatMinor = fiatMinor;
      _errorMessage = null;
      _errorTraceId = null;
      _copiedPrimary = false;
      _copiedDisplayLink = false;
      _hideSwitchCard = false;
    });
  }

  String _friendlyErrorMessage(WalletOperationResult res) {
    switch (res.errorCode) {
      case 'KEYSTORE_UNAVAILABLE':
        return 'Your phone holds your Bitcoin wallet keys. Open the mobile app to complete this action.';
      case 'WALLET_BACKUP_REQUIRED':
        return 'Back up your 12 recovery words and complete the 3-word check first.';
      case 'WALLET_INSUFFICIENT_BALANCE':
        return 'Not enough Bitcoin balance for this payment.';
      case 'PIN_LOCKED_COOLDOWN':
        return 'Unlock your Spend PIN in Wallet or Settings to confirm sending.';
      case 'WALLET_DUPLICATE_PAYMENT_GUARD':
        return 'This exact payment was just sent. Wait a moment to avoid paying twice.';
      default:
        return res.message;
    }
  }

  void _copyPosDisplayLink() {
    final String url = widget.facade.buildPosDisplayShareUrl();
    Clipboard.setData(ClipboardData(text: url)).ignore();
    setState(() => _copiedDisplayLink = true);
  }

  void _openCustomerDisplayScreen() {
    Navigator.of(context)
        .push<void>(
          MaterialPageRoute<void>(
            builder: (BuildContext routeContext) => CustomerPosDisplayScreen(
              facade: widget.facade,
              isPreviewMode: true,
            ),
          ),
        )
        .ignore();
  }

  @override
  Widget build(BuildContext context) {
    return Focus(
      autofocus: true,
      onKeyEvent: _handleHardwareKey,
      child: RoundedSheetFrame(
        key: const Key('bitcoin_amount_sheet'),
        headerContent: _buildModeHeaderPill(),
        closeButtonKey: const Key('amount_sheet_close_btn'),
        onClose: () => Navigator.of(context).pop(_completedResult),
        child: _buildBody(context),
      ),
    );
  }

  Widget _buildModeHeaderPill() {
    final bool isShopPos = widget.mode == BitcoinAmountSheetMode.shopPos;
    final Color bg = isShopPos
        ? BitcoinBabiesTokens.surfaceSunGold
        : BitcoinBabiesTokens.surfacePaper;
    final IconData icon;
    final String label;
    switch (widget.mode) {
      case BitcoinAmountSheetMode.send:
        icon = Icons.arrow_upward;
        label = 'Send Bitcoin';
        break;
      case BitcoinAmountSheetMode.receive:
        icon = Icons.arrow_downward;
        label = 'Receive Bitcoin';
        break;
      case BitcoinAmountSheetMode.marketPay:
        icon = Icons.storefront_outlined;
        label = 'Pay $_effectiveRecipientDisplay';
        break;
      case BitcoinAmountSheetMode.profileZap:
        icon = Icons.bolt_outlined;
        label = 'Pay $_effectiveRecipientDisplay';
        break;
      case BitcoinAmountSheetMode.shopPos:
        icon = Icons.point_of_sale_outlined;
        label = 'Charge Customer · ${widget.snapshot.shopName}';
        break;
    }

    return Align(
      alignment: AlignmentDirectional.centerStart,
      child: Container(
        key: const Key('amount_sheet_mode_pill'),
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(999),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Icon(
              icon,
              size: 16,
              color: BitcoinBabiesTokens.surfaceEspresso,
            ),
            const SizedBox(width: 6),
            Flexible(
              child: Text(
                label,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontSize: 13.5,
                  fontWeight: FontWeight.w800,
                  color: BitcoinBabiesTokens.inkPrimary,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildBody(BuildContext context) {
    // Decision A2 Wallet Backup Lock Guardrail (friendly plain-language gate)
    if (!widget.snapshot.isWalletUnlocked) {
      return _buildWalletLockedCard(context);
    }

    // Inline post-submit confirmation views
    if (_completedResult != null) {
      if (_isSendLike) {
        return _buildInlinePaidReceiptView(context, _completedResult!);
      }
      if (widget.mode == BitcoinAmountSheetMode.shopPos) {
        return _buildShopPosQrResultView(_completedResult!);
      }
      return _buildReceiveQrResultView(_completedResult!);
    }

    final bool isReceive = widget.mode == BitcoinAmountSheetMode.receive;

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        if (isReceive) ...<Widget>[
          _buildReceiveModeToggle(),
          const SizedBox(height: 12),
        ],
        if (isReceive && _receiveOnChainTab)
          _buildOnChainAddressView()
        else
          _buildKeypadInputFlow(context),
      ],
    );
  }

  Widget _buildWalletLockedCard(BuildContext context) {
    return Container(
      key: const Key('amount_sheet_backup_locked_card'),
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: BitcoinBabiesTokens.surfaceSunGold,
        borderRadius: BorderRadius.circular(BitcoinBabiesTokens.cardRadius),
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Image.asset(
            'assets/stickers/sovereign_key_door.png',
            width: 56,
            height: 56,
            fit: BoxFit.contain,
            semanticLabel: 'Wallet backup required',
          ),
          const SizedBox(height: 12),
          const Text(
            'Back up your wallet first',
            textAlign: TextAlign.center,
            style: TextStyle(
              fontSize: 18,
              fontWeight: FontWeight.w800,
              color: BitcoinBabiesTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 8),
          const Text(
            'Write down your 12 recovery words and pass the quick 3-word check to send and receive Bitcoin.',
            textAlign: TextAlign.center,
            style: TextStyle(
              fontSize: 13.5,
              height: 1.4,
              color: BitcoinBabiesTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 16),
          SizedBox(
            width: double.infinity,
            child: FilledButton(
              key: const Key('amount_sheet_open_backup_btn'),
              onPressed: () {
                Navigator.of(context).pop();
                widget.onOpenBackupKit?.call();
              },
              style: FilledButton.styleFrom(
                minimumSize: const Size(double.infinity, 48),
              ),
              child: const Text('Start Backup Check'),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildReceiveModeToggle() {
    return Container(
      padding: const EdgeInsets.all(3),
      decoration: BoxDecoration(
        color: BitcoinBabiesTokens.surfacePaper,
        borderRadius: BorderRadius.circular(999),
      ),
      child: Row(
        children: <Widget>[
          _buildSegmentPill(
            key: const Key('receive_mode_lightning_btn'),
            label: 'Lightning / Instant',
            selected: !_receiveOnChainTab,
            onTap: () => setState(() => _receiveOnChainTab = false),
          ),
          _buildSegmentPill(
            key: const Key('receive_mode_onchain_btn'),
            label: 'Bitcoin Address (On-Chain)',
            selected: _receiveOnChainTab,
            onTap: () => setState(() => _receiveOnChainTab = true),
          ),
        ],
      ),
    );
  }

  Widget _buildSegmentPill({
    required Key key,
    required String label,
    required bool selected,
    required VoidCallback onTap,
  }) {
    return Expanded(
      child: Material(
        color: selected
            ? BitcoinBabiesTokens.surfaceEspresso
            : Colors.transparent,
        borderRadius: BorderRadius.circular(999),
        child: InkWell(
          key: key,
          onTap: onTap,
          borderRadius: BorderRadius.circular(999),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 9),
            child: Text(
              label,
              textAlign: TextAlign.center,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w800,
                color: selected
                    ? const Color(0xFFFFFFFF)
                    : BitcoinBabiesTokens.inkSecondary,
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildOnChainAddressView() {
    final String chunked =
        widget.facade.formatL1AddressChunks(_defaultOnChainAddress);
    return Column(
      key: const Key('receive_onchain_view'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        const Text(
          'Bitcoin Address (On-Chain)',
          textAlign: TextAlign.center,
          style: TextStyle(
            fontSize: 16,
            fontWeight: FontWeight.w800,
            color: BitcoinBabiesTokens.inkPrimary,
          ),
        ),
        const SizedBox(height: 12),
        Center(
          child: Container(
            padding: const EdgeInsets.all(18),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.qrQuietZoneBackground,
              borderRadius: BorderRadius.circular(20),
              boxShadow: BitcoinBabiesTokens.cardShadow,
            ),
            child: const Icon(
              Icons.qr_code_2,
              size: 144,
              color: BitcoinBabiesTokens.qrQuietZoneModules,
            ),
          ),
        ),
        const SizedBox(height: 14),
        Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: BitcoinBabiesTokens.surfacePaper,
            borderRadius: BorderRadius.circular(14),
          ),
          child: Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              chunked,
              key: const Key('chunked_l1_address_ltr'),
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontFamily: 'monospace',
                fontSize: 13,
                fontWeight: FontWeight.w700,
                height: 1.45,
                color: BitcoinBabiesTokens.inkPrimary,
              ),
            ),
          ),
        ),
        const SizedBox(height: 8),
        const Text(
          'Grouped in 4-character blocks so you can double-check easily.',
          textAlign: TextAlign.center,
          style: TextStyle(
            fontSize: 12,
            color: BitcoinBabiesTokens.inkSecondary,
          ),
        ),
        const SizedBox(height: 14),
        FilledButton.icon(
          key: const Key('copy_onchain_address_btn'),
          onPressed: () {
            Clipboard.setData(
              const ClipboardData(text: _defaultOnChainAddress),
            ).ignore();
            setState(() => _copiedPrimary = true);
          },
          style: FilledButton.styleFrom(
            minimumSize: const Size(double.infinity, 48),
          ),
          icon: Icon(
            _copiedPrimary ? Icons.check : Icons.copy_outlined,
            size: 18,
          ),
          label: Text(
            _copiedPrimary ? 'Bitcoin Address Copied' : 'Copy Bitcoin Address',
          ),
        ),
      ],
    );
  }

  Widget _buildKeypadInputFlow(BuildContext context) {
    final double screenH = MediaQuery.sizeOf(context).height;
    final double keyHeight = screenH < 680 ? 48.0 : 52.0;
    final String? ownLud16 = widget.mode == BitcoinAmountSheetMode.receive
        ? _safeOwnLud16()
        : null;

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        // Receive Lightning Address quick-copy pill
        if (ownLud16 != null && ownLud16.isNotEmpty) ...<Widget>[
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.surfacePaper,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Row(
              children: <Widget>[
                const Icon(
                  Icons.bolt_outlined,
                  size: 17,
                  color: BitcoinBabiesTokens.accentBitcoin,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      const Text(
                        'Your Lightning Address',
                        style: TextStyle(
                          fontSize: 10.5,
                          fontWeight: FontWeight.w700,
                          color: BitcoinBabiesTokens.inkMuted,
                        ),
                      ),
                      Directionality(
                        textDirection: TextDirection.ltr,
                        child: Text(
                          ownLud16,
                          key: const Key('receive_own_lud16_text'),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w800,
                            fontFamily: 'monospace',
                            color: BitcoinBabiesTokens.inkPrimary,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
                IconButton(
                  key: const Key('receive_copy_lud16_btn'),
                  tooltip: 'Copy Lightning Address',
                  constraints: const BoxConstraints(
                    minWidth: 40,
                    minHeight: 40,
                  ),
                  icon: Icon(
                    _copiedLud16 ? Icons.check : Icons.copy_outlined,
                    size: 18,
                    color: _copiedLud16
                        ? BitcoinBabiesTokens.statusPositive
                        : BitcoinBabiesTokens.inkPrimary,
                  ),
                  onPressed: () {
                    Clipboard.setData(ClipboardData(text: ownLud16)).ignore();
                    setState(() => _copiedLud16 = true);
                  },
                ),
              ],
            ),
          ),
          const SizedBox(height: 8),
        ],

        // 72-Hour Safety Notice for merchants whose payout address recently changed
        if (widget.payoutTargetChangedRecently) ...<Widget>[
          Container(
            key: const Key('amount_sheet_72h_notice'),
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.statusCautionTint,
              borderRadius: BorderRadius.circular(12),
            ),
            child: const Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Icon(
                  Icons.verified_user_outlined,
                  size: 16,
                  color: BitcoinBabiesTokens.statusCaution,
                ),
                SizedBox(width: 8),
                Expanded(
                  child: Text(
                    '72-Hour Safety Notice: This shop changed its payment address recently. Double-check with the shop owner before paying.',
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w600,
                      color: BitcoinBabiesTokens.statusCaution,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 8),
        ],

        // Giant centered LTR tabular primary amount + live conversion + 1-tap swap
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 4),
          child: Column(
            children: <Widget>[
              Directionality(
                textDirection: TextDirection.ltr,
                child: FittedBox(
                  fit: BoxFit.scaleDown,
                  child: Text(
                    _primaryDisplayText,
                    key: const Key('amount_sheet_primary_display'),
                    maxLines: 1,
                    style: const TextStyle(
                      fontSize: 36,
                      fontWeight: FontWeight.w800,
                      color: BitcoinBabiesTokens.inkPrimary,
                      letterSpacing: -0.6,
                      fontFeatures: BitcoinBabiesTokens.tabularFigures,
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 4),
              Row(
                mainAxisAlignment: MainAxisAlignment.center,
                children: <Widget>[
                  if (_secondaryDisplayText != null)
                    Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 5,
                      ),
                      decoration: BoxDecoration(
                        color: BitcoinBabiesTokens.surfacePaper,
                        borderRadius: BorderRadius.circular(999),
                      ),
                      child: Directionality(
                        textDirection: TextDirection.ltr,
                        child: Text(
                          _secondaryDisplayText!,
                          key: const Key('amount_sheet_secondary_display'),
                          style: const TextStyle(
                            fontSize: 13.5,
                            fontWeight: FontWeight.w700,
                            color: BitcoinBabiesTokens.inkSecondary,
                            fontFeatures: BitcoinBabiesTokens.tabularFigures,
                          ),
                        ),
                      ),
                    ),
                  const SizedBox(width: 8),
                  Material(
                    color: _isSatsOnlyLocked
                        ? BitcoinBabiesTokens.surfacePaper
                            .withValues(alpha: 0.55)
                        : BitcoinBabiesTokens.surfacePaper,
                    shape: const CircleBorder(),
                    child: InkWell(
                      key: const Key('amount_currency_swap_btn'),
                      onTap: _isSatsOnlyLocked ? null : _toggleCurrencyUnit,
                      customBorder: const CircleBorder(),
                      child: Tooltip(
                        message: _isSatsOnlyLocked
                            ? 'Sats-only safety mode active'
                            : 'Switch between ${widget.snapshot.fiatCurrency} and sats',
                        child: SizedBox(
                          width: 44,
                          height: 44,
                          child: Icon(
                            Icons.swap_vert,
                            size: 20,
                            color: _isSatsOnlyLocked
                                ? BitcoinBabiesTokens.inkMuted
                                : BitcoinBabiesTokens.surfaceEspresso,
                          ),
                        ),
                      ),
                    ),
                  ),
                ],
              ),
              if (widget.snapshot.fiatRateFreshness ==
                  RateFreshnessBand.staleAmberWarn) ...<Widget>[
                const SizedBox(height: 6),
                Container(
                  key: const Key('amount_sheet_stale_rate_pill'),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 10,
                    vertical: 4,
                  ),
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.statusCautionTint,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: const Text(
                    'Exchange rate is over 1 hour old',
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w700,
                      color: BitcoinBabiesTokens.statusCaution,
                    ),
                  ),
                ),
              ] else if (_isSatsOnlyLocked) ...<Widget>[
                const SizedBox(height: 6),
                Container(
                  key: const Key('amount_sheet_sats_only_pill'),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 10,
                    vertical: 4,
                  ),
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.statusCautionTint,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: const Text(
                    'Sats-only safety mode (rate > 24h old)',
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w700,
                      color: BitcoinBabiesTokens.statusCaution,
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),

        // Recipient selector (editable only in `send` mode) + optional note disclosure
        const SizedBox(height: 6),
        _buildRecipientAndNoteRow(),

        // Inline error banner (never clears entered amount!)
        if (_errorMessage != null) ...<Widget>[
          const SizedBox(height: 8),
          Container(
            key: const Key('amount_sheet_error_banner'),
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.statusDangerTint,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  _errorMessage!,
                  style: const TextStyle(
                    fontSize: 12.5,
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
                      'trace_id: $_errorTraceId',
                      key: const Key('amount_sheet_error_trace_id'),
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

        const SizedBox(height: 10),
        // Built-in spacious 3×4 numeric keypad (zero OS keyboard pop!)
        _buildNumericKeypad(keyHeight: keyHeight),

        const SizedBox(height: 12),
        // Primary 52px Stadium CTA (#F7931A Bitcoin Orange / #1E1512 Espresso ink)
        SizedBox(
          height: 52,
          child: FilledButton(
            key: const Key('amount_sheet_primary_cta'),
            onPressed: _canSubmit ? _submitAction : null,
            style: FilledButton.styleFrom(
              backgroundColor: BitcoinBabiesTokens.accentBitcoin,
              foregroundColor: BitcoinBabiesTokens.surfaceEspresso,
              disabledBackgroundColor: BitcoinBabiesTokens.surfaceCappuccino,
              disabledForegroundColor: BitcoinBabiesTokens.inkMuted,
              shape: const StadiumBorder(),
              textStyle: const TextStyle(
                fontSize: 15.5,
                fontWeight: FontWeight.w800,
                fontFeatures: BitcoinBabiesTokens.tabularFigures,
              ),
            ),
            child: Text(
              _primaryCtaLabel,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
            ),
          ),
        ),

        // Shop POS Countertop 2nd-Screen bar (always accessible from Shop POS!)
        if (widget.mode == BitcoinAmountSheetMode.shopPos) ...<Widget>[
          const SizedBox(height: 12),
          _buildCustomerDisplayStrip(),
        ],
      ],
    );
  }

  String? _safeOwnLud16() {
    try {
      return widget.facade.loadOwnProfile(isShop: false).lud16;
    } on StateError {
      return null;
    }
  }

  Widget _buildRecipientAndNoteRow() {
    final bool isEditableSend = widget.mode == BitcoinAmountSheetMode.send;
    final String recipientVal = _recipientController.text.trim();
    final List<WalletContactItem> contacts =
        isEditableSend ? widget.facade.loadWalletContacts() : const <WalletContactItem>[];

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Wrap(
          spacing: 8,
          runSpacing: 6,
          alignment: WrapAlignment.center,
          children: <Widget>[
            if (isEditableSend)
              ActionChip(
                key: const Key('amount_sheet_recipient_chip'),
                backgroundColor: BitcoinBabiesTokens.surfacePaper,
                side: BorderSide.none,
                avatar: const Icon(
                  Icons.person_outline,
                  size: 16,
                  color: BitcoinBabiesTokens.surfaceEspresso,
                ),
                label: Text(
                  recipientVal.isEmpty
                      ? 'To: Choose contact or address'
                      : 'To: $recipientVal',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: BitcoinBabiesTokens.inkPrimary,
                  ),
                ),
                onPressed: () => setState(
                  () => _showRecipientEditor = !_showRecipientEditor,
                ),
              ),
            ActionChip(
              key: const Key('amount_sheet_note_chip'),
              backgroundColor: BitcoinBabiesTokens.surfacePaper,
              side: BorderSide.none,
              avatar: const Icon(
                Icons.edit_note_outlined,
                size: 16,
                color: BitcoinBabiesTokens.inkSecondary,
              ),
              label: Text(
                _memoController.text.trim().isEmpty
                    ? '+ Add note'
                    : _memoController.text.trim(),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: BitcoinBabiesTokens.inkSecondary,
                ),
              ),
              onPressed: () =>
                  setState(() => _showMemoEditor = !_showMemoEditor),
            ),
          ],
        ),
        if (isEditableSend && _showRecipientEditor) ...<Widget>[
          const SizedBox(height: 8),
          TextField(
            key: const Key('amount_sheet_recipient_input'),
            controller: _recipientController,
            focusNode: _recipientFocus,
            autocorrect: false,
            onChanged: (_) => setState(() {}),
            decoration: InputDecoration(
              labelText: 'Lightning Address or Neighbor',
              hintText: 'e.g. mamagrace@kijiji.app',
              filled: true,
              fillColor: BitcoinBabiesTokens.surfacePaper,
              isDense: true,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(14),
                borderSide: BorderSide.none,
              ),
            ),
          ),
          if (contacts.isNotEmpty) ...<Widget>[
            const SizedBox(height: 6),
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: Row(
                children: contacts.take(6).map((WalletContactItem c) {
                  return Padding(
                    padding: const EdgeInsetsDirectional.only(end: 6),
                    child: ActionChip(
                      key: Key('amount_quick_contact_${c.id}'),
                      backgroundColor: BitcoinBabiesTokens.surfaceEditorialTint,
                      side: BorderSide.none,
                      label: Text(
                        c.displayName,
                        style: const TextStyle(
                          fontSize: 11.5,
                          fontWeight: FontWeight.w700,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                      onPressed: () {
                        setState(() {
                          _recipientController.text = c.lud16;
                          _showRecipientEditor = false;
                        });
                      },
                    ),
                  );
                }).toList(),
              ),
            ),
          ],
        ],
        if (_showMemoEditor) ...<Widget>[
          const SizedBox(height: 8),
          TextField(
            key: const Key('amount_sheet_note_input'),
            controller: _memoController,
            focusNode: _memoFocus,
            onChanged: (_) => setState(() {}),
            decoration: InputDecoration(
              labelText: 'Note (optional)',
              hintText: 'e.g. Fresh mangoes',
              filled: true,
              fillColor: BitcoinBabiesTokens.surfacePaper,
              isDense: true,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(14),
                borderSide: BorderSide.none,
              ),
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildNumericKeypad({required double keyHeight}) {
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        _buildKeypadRow(
          keyHeight: keyHeight,
          children: <Widget>[
            _buildDigitKey('1', keyHeight),
            _buildDigitKey('2', keyHeight),
            _buildDigitKey('3', keyHeight),
          ],
        ),
        const SizedBox(height: 8),
        _buildKeypadRow(
          keyHeight: keyHeight,
          children: <Widget>[
            _buildDigitKey('4', keyHeight),
            _buildDigitKey('5', keyHeight),
            _buildDigitKey('6', keyHeight),
          ],
        ),
        const SizedBox(height: 8),
        _buildKeypadRow(
          keyHeight: keyHeight,
          children: <Widget>[
            _buildDigitKey('7', keyHeight),
            _buildDigitKey('8', keyHeight),
            _buildDigitKey('9', keyHeight),
          ],
        ),
        const SizedBox(height: 8),
        _buildKeypadRow(
          keyHeight: keyHeight,
          children: <Widget>[
            // Decimal dot key stays in place at 0.32 opacity in sats mode
            Expanded(
              child: Opacity(
                opacity: _isSatsPrimary ? 0.32 : 1.0,
                child: Material(
                  color: BitcoinBabiesTokens.surfacePaper,
                  borderRadius: BorderRadius.circular(16),
                  child: InkWell(
                    key: const Key('keypad_dot'),
                    onTap: _isSatsPrimary ? null : _pressDot,
                    borderRadius: BorderRadius.circular(16),
                    child: SizedBox(
                      height: keyHeight,
                      child: const Center(
                        child: Text(
                          '.',
                          style: TextStyle(
                            fontSize: 22,
                            fontWeight: FontWeight.w800,
                            color: BitcoinBabiesTokens.inkPrimary,
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
            _buildDigitKey('0', keyHeight),
            Expanded(
              child: Material(
                color: BitcoinBabiesTokens.surfacePaper,
                borderRadius: BorderRadius.circular(16),
                child: InkWell(
                  key: const Key('keypad_backspace'),
                  onTap: _pressBackspace,
                  onLongPress: _clearAmount,
                  borderRadius: BorderRadius.circular(16),
                  child: Semantics(
                    button: true,
                    label: 'Delete digit, hold to clear',
                    child: SizedBox(
                      height: keyHeight,
                      child: const Center(
                        child: Icon(
                          Icons.backspace_outlined,
                          size: 20,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildKeypadRow({
    required double keyHeight,
    required List<Widget> children,
  }) {
    return Row(
      children: <Widget>[
        children[0],
        const SizedBox(width: 8),
        children[1],
        const SizedBox(width: 8),
        children[2],
      ],
    );
  }

  Widget _buildDigitKey(String digit, double keyHeight) {
    return Expanded(
      child: Material(
        color: BitcoinBabiesTokens.surfacePaper,
        borderRadius: BorderRadius.circular(16),
        child: InkWell(
          key: Key('keypad_digit_$digit'),
          onTap: () => _pressDigit(digit),
          borderRadius: BorderRadius.circular(16),
          child: SizedBox(
            height: keyHeight,
            child: Center(
              child: Text(
                digit,
                style: const TextStyle(
                  fontSize: 21,
                  fontWeight: FontWeight.w800,
                  color: BitcoinBabiesTokens.inkPrimary,
                  fontFeatures: BitcoinBabiesTokens.tabularFigures,
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildInlinePaidReceiptView(
    BuildContext context,
    WalletOperationResult res,
  ) {
    final CrossCommunitySwitchHint? hint =
        _hideSwitchCard ? null : res.crossCommunitySwitchHint;
    final String activeShort = widget.snapshot.communityShortName
        .split(',')
        .first
        .trim();

    return Column(
      key: const Key('amount_sheet_paid_view'),
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        const SizedBox(height: 8),
        Center(
          child: Container(
            width: 64,
            height: 64,
            decoration: const BoxDecoration(
              color: BitcoinBabiesTokens.statusPaidCelebration,
              shape: BoxShape.circle,
            ),
            child: const Icon(
              Icons.check,
              size: 36,
              color: Color(0xFFFFFFFF),
            ),
          ),
        ),
        const SizedBox(height: 12),
        const Text(
          'Paid!',
          textAlign: TextAlign.center,
          style: TextStyle(
            fontSize: 24,
            fontWeight: FontWeight.w800,
            color: BitcoinBabiesTokens.statusPaidCelebration,
          ),
        ),
        const SizedBox(height: 8),
        if (_completedFiatMinor != null && _completedFiatMinor! > 0) ...<Widget>[
          Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              '${_formatFiatMinorForDisplay(_completedFiatMinor!)} ${widget.snapshot.fiatCurrency}',
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontSize: 20,
                fontWeight: FontWeight.w800,
                color: BitcoinBabiesTokens.inkPrimary,
                fontFeatures: BitcoinBabiesTokens.tabularFigures,
              ),
            ),
          ),
          const SizedBox(height: 2),
          Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              '${formatGroupedInt(_completedSats)} sats',
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontSize: 13.5,
                fontWeight: FontWeight.w700,
                color: BitcoinBabiesTokens.inkSecondary,
                fontFeatures: BitcoinBabiesTokens.tabularFigures,
              ),
            ),
          ),
        ] else
          Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              '${formatGroupedInt(_completedSats)} sats',
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontSize: 20,
                fontWeight: FontWeight.w800,
                color: BitcoinBabiesTokens.inkPrimary,
                fontFeatures: BitcoinBabiesTokens.tabularFigures,
              ),
            ),
          ),
        const SizedBox(height: 8),
        Text(
          'Paid to $_effectiveRecipientDisplay',
          textAlign: TextAlign.center,
          style: const TextStyle(
            fontSize: 13.5,
            fontWeight: FontWeight.w600,
            color: BitcoinBabiesTokens.inkSecondary,
          ),
        ),
        if (hint != null) ...<Widget>[
          const SizedBox(height: 16),
          Container(
            key: const Key('organic_community_switch_card'),
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.surfacePaper,
              borderRadius: BorderRadius.circular(18),
              border: Border.all(color: BitcoinBabiesTokens.hairlineWarm),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    Image.asset(
                      'assets/stickers/welcome_village.png',
                      width: 42,
                      height: 42,
                      fit: BoxFit.contain,
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        'Switch to ${hint.communityName}?',
                        style: const TextStyle(
                          fontSize: 15,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  'You paid a merchant in ${hint.communityName}. Switch to this community?',
                  style: const TextStyle(
                    fontSize: 13,
                    color: BitcoinBabiesTokens.inkPrimary,
                  ),
                ),
                const SizedBox(height: 4),
                const Text(
                  'Your chats, posts, and wallet history always stay safely on your phone.',
                  style: TextStyle(
                    fontSize: 12,
                    color: BitcoinBabiesTokens.inkSecondary,
                  ),
                ),
                const SizedBox(height: 12),
                Row(
                  children: <Widget>[
                    Expanded(
                      child: OutlinedButton(
                        key: const Key('organic_switch_keep_btn'),
                        onPressed: () => setState(() => _hideSwitchCard = true),
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(44, 44),
                        ),
                        child: Text(
                          activeShort.isEmpty
                              ? 'Keep Current'
                              : 'Keep $activeShort',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: FilledButton(
                        key: const Key('organic_switch_open_btn'),
                        onPressed: () {
                          Navigator.of(context).pop(res);
                          widget.onRequestCommunitySwitch?.call(hint);
                        },
                        style: FilledButton.styleFrom(
                          minimumSize: const Size(44, 44),
                        ),
                        child: const Text(
                          'Switch with Invite Code',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 18),
        FilledButton(
          key: const Key('amount_sheet_done_btn'),
          onPressed: () => Navigator.of(context).pop(res),
          style: FilledButton.styleFrom(
            minimumSize: const Size(double.infinity, 48),
          ),
          child: const Text('Done'),
        ),
      ],
    );
  }

  Widget _buildReceiveQrResultView(WalletOperationResult res) {
    final String invoice = res.invoiceOrReceipt ?? '';
    return Column(
      key: const Key('amount_sheet_receive_qr_card'),
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Center(
          child: Container(
            padding: const EdgeInsets.all(18),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.qrQuietZoneBackground,
              borderRadius: BorderRadius.circular(20),
              boxShadow: BitcoinBabiesTokens.cardShadow,
            ),
            child: const Icon(
              Icons.qr_code_2,
              size: 148,
              color: BitcoinBabiesTokens.qrQuietZoneModules,
            ),
          ),
        ),
        const SizedBox(height: 12),
        if (_completedFiatMinor != null && _completedFiatMinor! > 0)
          Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              '${_formatFiatMinorForDisplay(_completedFiatMinor!)} ${widget.snapshot.fiatCurrency} · ${formatGroupedInt(_completedSats)} sats',
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w800,
                color: BitcoinBabiesTokens.inkPrimary,
                fontFeatures: BitcoinBabiesTokens.tabularFigures,
              ),
            ),
          )
        else
          Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              '${formatGroupedInt(_completedSats)} sats',
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w800,
                color: BitcoinBabiesTokens.inkPrimary,
                fontFeatures: BitcoinBabiesTokens.tabularFigures,
              ),
            ),
          ),
        const SizedBox(height: 8),
        Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: BitcoinBabiesTokens.surfacePaper,
            borderRadius: BorderRadius.circular(14),
          ),
          child: Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              invoice,
              key: const Key('receive_invoice_text'),
              textAlign: TextAlign.center,
              maxLines: 3,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                fontFamily: 'monospace',
                fontSize: 11.5,
                color: BitcoinBabiesTokens.inkSecondary,
              ),
            ),
          ),
        ),
        const SizedBox(height: 14),
        Row(
          children: <Widget>[
            Expanded(
              child: OutlinedButton(
                onPressed: () => setState(() => _completedResult = null),
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(44, 46),
                ),
                child: const Text('New Amount'),
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: FilledButton.icon(
                key: const Key('receive_copy_invoice_btn'),
                onPressed: () {
                  Clipboard.setData(ClipboardData(text: invoice)).ignore();
                  setState(() => _copiedPrimary = true);
                },
                style: FilledButton.styleFrom(
                  minimumSize: const Size(44, 46),
                ),
                icon: Icon(
                  _copiedPrimary ? Icons.check : Icons.copy_outlined,
                  size: 16,
                ),
                label: Text(_copiedPrimary ? 'Copied' : 'Copy Request'),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildShopPosQrResultView(WalletOperationResult res) {
    final String invoice = res.invoiceOrReceipt ?? '';
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Container(
          key: const Key('pos_invoice_qr_card'),
          padding: const EdgeInsets.all(18),
          decoration: BoxDecoration(
            color: BitcoinBabiesTokens.qrQuietZoneBackground,
            borderRadius: BorderRadius.circular(20),
            boxShadow: BitcoinBabiesTokens.cardShadow,
          ),
          child: Column(
            children: <Widget>[
              const Icon(
                Icons.qr_code_2,
                size: 148,
                color: BitcoinBabiesTokens.qrQuietZoneModules,
              ),
              const SizedBox(height: 10),
              if (_completedFiatMinor != null && _completedFiatMinor! > 0)
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    '${_formatFiatMinorForDisplay(_completedFiatMinor!)} ${widget.snapshot.fiatCurrency}',
                    style: const TextStyle(
                      fontSize: 20,
                      fontWeight: FontWeight.w800,
                      color: BitcoinBabiesTokens.qrQuietZoneModules,
                      fontFeatures: BitcoinBabiesTokens.tabularFigures,
                    ),
                  ),
                ),
              Directionality(
                textDirection: TextDirection.ltr,
                child: Text(
                  '${formatGroupedInt(_completedSats)} sats',
                  style: const TextStyle(
                    fontSize: 13.5,
                    fontWeight: FontWeight.w700,
                    color: BitcoinBabiesTokens.inkSecondary,
                    fontFeatures: BitcoinBabiesTokens.tabularFigures,
                  ),
                ),
              ),
              const SizedBox(height: 6),
              Directionality(
                textDirection: TextDirection.ltr,
                child: Text(
                  invoice,
                  key: const Key('pos_invoice_text'),
                  textAlign: TextAlign.center,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 11,
                    color: BitcoinBabiesTokens.inkSecondary,
                  ),
                ),
              ),
              const SizedBox(height: 10),
              OutlinedButton.icon(
                key: const Key('pos_copy_invoice_btn'),
                onPressed: () {
                  Clipboard.setData(ClipboardData(text: invoice)).ignore();
                  setState(() => _copiedPrimary = true);
                },
                icon: Icon(
                  _copiedPrimary ? Icons.check : Icons.copy_outlined,
                  size: 16,
                ),
                label: Text(_copiedPrimary ? 'Invoice Copied' : 'Copy Invoice'),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        _buildCustomerDisplayStrip(),
        const SizedBox(height: 10),
        OutlinedButton(
          onPressed: () => setState(() => _completedResult = null),
          style: OutlinedButton.styleFrom(
            minimumSize: const Size(double.infinity, 44),
          ),
          child: const Text('New Charge'),
        ),
      ],
    );
  }

  Widget _buildCustomerDisplayStrip() {
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: BitcoinBabiesTokens.surfacePaper,
        borderRadius: BorderRadius.circular(16),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Row(
            children: <Widget>[
              Icon(
                Icons.tv_outlined,
                size: 18,
                color: BitcoinBabiesTokens.surfaceEspresso,
              ),
              SizedBox(width: 8),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      'Customer Display',
                      style: TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w800,
                        color: BitcoinBabiesTokens.inkPrimary,
                      ),
                    ),
                    Text(
                      'Read-only link · No balance or wallet keys',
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
          Row(
            children: <Widget>[
              Expanded(
                child: OutlinedButton.icon(
                  key: const Key('pos_copy_display_link_btn'),
                  onPressed: _copyPosDisplayLink,
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 42),
                    padding: const EdgeInsets.symmetric(horizontal: 10),
                  ),
                  icon: Icon(
                    _copiedDisplayLink ? Icons.check : Icons.link_outlined,
                    size: 16,
                  ),
                  label: Text(
                    _copiedDisplayLink ? 'Link Copied' : 'Copy Display Link',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: FilledButton.icon(
                  key: const Key('pos_open_customer_display_btn'),
                  onPressed: _openCustomerDisplayScreen,
                  style: FilledButton.styleFrom(
                    minimumSize: const Size(44, 42),
                    padding: const EdgeInsets.symmetric(horizontal: 10),
                  ),
                  icon: const Icon(Icons.open_in_full_outlined, size: 16),
                  label: const Text(
                    'Open Customer Screen',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
