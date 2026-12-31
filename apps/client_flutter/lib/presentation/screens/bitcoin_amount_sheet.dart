/// Universal Shared Bitcoin Amount, Payment, Receive & Shop POS Sheet
/// (`FINETUNE_ROUND_1_UX_SPEC.md` §6 + `FINETUNE_ROUND_2_UX_SPEC.md` §6).
///
/// One shared, zero-jumping payment sheet covering all 5 payment modes:
/// - [BitcoinAmountSheetMode.send] (editable or invoice-locked `Pay Now`)
/// - [BitcoinAmountSheetMode.receive] (Static Lightning QR default -> `Set Amount` -> Invoice QR + DM Request; `On-Chain` 1 tap away)
/// - [BitcoinAmountSheetMode.marketPay] (inline green `✓ Paid!` — stays on Market!)
/// - [BitcoinAmountSheetMode.profileZap] (inline green `✓ Paid!` — stays on current tab!)
/// - [BitcoinAmountSheetMode.shopPos] (publishes to 2nd-screen Customer POS Display!)
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi` or `lib/core/security/` imports.

import 'dart:convert' show jsonDecode, utf8;
import 'dart:typed_data';

import 'package:flutter/services.dart'
    show
        Clipboard,
        ClipboardData,
        KeyDownEvent,
        LogicalKeyboardKey;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/empty_state_sticker.dart' show BorderlessCard;
import '../widgets/kijiji_pin_numpad.dart';
import '../widgets/qr_code_view.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/spark_network_badge.dart';
import '../widgets/stift_icon.dart';
import '../widgets/wallet_counterparty_resolver.dart';
import 'customer_pos_display_screen.dart';
import 'wallet_contacts_sheet.dart';
import 'wallet_receipt_sheet.dart';

enum BitcoinAmountSheetMode { send, receive, marketPay, profileZap, shopPos }

/// Opens the universal [BitcoinAmountSheet] inside a `MODAL-CLIP-01` clipped rounded modal.
Future<WalletOperationResult?> showBitcoinAmountSheet({
  required BuildContext context,
  required BitcoinAmountSheetMode mode,
  required AppRuntimeFacade facade,
  required HomeSnapshot snapshot,
  ProfileSlot walletSlot = ProfileSlot.personal,
  String? posActorRole,
  String? posShopPubkey,
  String? posStaffPubkey,
  String? recipientTarget,
  String? recipientDisplayName,
  String? recipientPubkey,
  String? zapScope,
  String? zapOriginScope,
  String? zapTargetEventId,
  String? zapTargetAddress,
  String? zapChannelScope,
  int? relayPayoutTargetUpdatedAtUnix,
  String? itemTitle,
  int? initialAmountSats,
  bool initialOnChainTab = false,
  bool startInReceiveAmountKeypad = false,
  String? directDmRequestPeerPubkey,
  String? directDmRequestPeerName,
  bool payoutTargetChangedRecently = false,
  bool lockAmountToInvoice = false,
  ScreenSecurityController? screenSecurity,
  VoidCallback? onStateChanged,
  VoidCallback? onOpenBackupKit,
  VoidCallback? onOpenProfiles,
  ValueChanged<String>? onOpenDmThread,
  void Function(CrossCommunitySwitchHint hint)? onRequestCommunitySwitch,
  AppLanguage? language,
}) {
  return showRoundedCommunitySheet<WalletOperationResult>(
    context: context,
    builder: (BuildContext sheetContext) {
      return BitcoinAmountSheet(
        mode: mode,
        facade: facade,
        snapshot: snapshot,
        walletSlot: walletSlot,
        posActorRole: posActorRole,
        posShopPubkey: posShopPubkey,
        posStaffPubkey: posStaffPubkey,
        recipientTarget: recipientTarget,
        recipientDisplayName: recipientDisplayName,
        recipientPubkey: recipientPubkey,
        zapScope: zapScope,
        zapOriginScope: zapOriginScope,
        zapTargetEventId: zapTargetEventId,
        zapTargetAddress: zapTargetAddress,
        zapChannelScope: zapChannelScope,
        relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
        itemTitle: itemTitle,
        initialAmountSats: initialAmountSats,
        initialOnChainTab: initialOnChainTab,
        startInReceiveAmountKeypad: startInReceiveAmountKeypad,
        directDmRequestPeerPubkey: directDmRequestPeerPubkey,
        directDmRequestPeerName: directDmRequestPeerName,
        payoutTargetChangedRecently: payoutTargetChangedRecently,
        lockAmountToInvoice: lockAmountToInvoice,
        screenSecurity: screenSecurity,
        onStateChanged: onStateChanged,
        onOpenBackupKit: onOpenBackupKit,
        onOpenProfiles: onOpenProfiles,
        onOpenDmThread: onOpenDmThread,
        onRequestCommunitySwitch: onRequestCommunitySwitch,
        language: language,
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
    this.walletSlot = ProfileSlot.personal,
    this.posActorRole,
    this.posShopPubkey,
    this.posStaffPubkey,
    this.recipientTarget,
    this.recipientDisplayName,
    this.recipientPubkey,
    this.zapScope,
    this.zapOriginScope,
    this.zapTargetEventId,
    this.zapTargetAddress,
    this.zapChannelScope,
    this.relayPayoutTargetUpdatedAtUnix,
    this.itemTitle,
    this.initialAmountSats,
    this.initialOnChainTab = false,
    this.startInReceiveAmountKeypad = false,
    this.directDmRequestPeerPubkey,
    this.directDmRequestPeerName,
    this.payoutTargetChangedRecently = false,
    this.lockAmountToInvoice = false,
    this.screenSecurity,
    this.onStateChanged,
    this.onOpenBackupKit,
    this.onOpenProfiles,
    this.onOpenDmThread,
    this.onRequestCommunitySwitch,
    this.language,
  });

  final BitcoinAmountSheetMode mode;
  final AppRuntimeFacade facade;
  final HomeSnapshot snapshot;
  final ProfileSlot walletSlot;
  final String? posActorRole;
  final String? posShopPubkey;
  final String? posStaffPubkey;
  final String? recipientTarget;
  final String? recipientDisplayName;
  final String? recipientPubkey;
  final String? zapScope;
  final String? zapOriginScope;
  final String? zapTargetEventId;
  final String? zapTargetAddress;
  final String? zapChannelScope;
  final int? relayPayoutTargetUpdatedAtUnix;
  final String? itemTitle;
  final int? initialAmountSats;
  final bool initialOnChainTab;
  final bool startInReceiveAmountKeypad;
  final String? directDmRequestPeerPubkey;
  final String? directDmRequestPeerName;
  final bool payoutTargetChangedRecently;
  final bool lockAmountToInvoice;
  final ScreenSecurityController? screenSecurity;
  final VoidCallback? onStateChanged;
  final VoidCallback? onOpenBackupKit;
  final VoidCallback? onOpenProfiles;
  final ValueChanged<String>? onOpenDmThread;
  final void Function(CrossCommunitySwitchHint hint)? onRequestCommunitySwitch;
  final AppLanguage? language;

  @override
  State<BitcoinAmountSheet> createState() => _BitcoinAmountSheetState();
}

class _DmPickerPeer {
  const _DmPickerPeer({
    required this.pubkey,
    required this.displayName,
    required this.subtitle,
  });

  final String pubkey;
  final String displayName;
  final String subtitle;
}

enum _ReceiveRailTab { lightning, spark, onChain }

class _BitcoinAmountSheetState extends State<BitcoinAmountSheet> {
  late bool _isSatsPrimary;
  late _ReceiveRailTab _receiveTab;
  bool _receiveOtherWaysOpen = false;
  bool _receiveAmountKeypadActive = false;
  bool _sendStep1PickingRecipient = false;
  String? _clipboardSuggestionTarget;
  ResolvedWalletCounterparty? _clipboardSuggestionResolved;
  int? _clipboardSuggestionSats;
  UserProfileModel? _resolvedRecipientProfile;
  String? _resolvedRecipientName;
  int _lnurlPreviewEpoch = 0;
  late String _rawInput;
  late final TextEditingController _recipientController;
  late final TextEditingController _memoController;
  final FocusNode _sheetFocus = FocusNode();
  final FocusNode _recipientFocus = FocusNode();
  final TextEditingController _spendPinController = TextEditingController();
  final FocusNode _spendPinFocus = FocusNode();

  bool _hasSheetSensitiveLock = false;
  ScreenSecurityController? _sheetSecurityController;
  bool _awaitingPin = false;
  bool _hasPinSensitiveLock = false;
  ScreenSecurityController? _pinSecurityController;

  bool _showRecipientEditor = false;
  bool _hideSwitchCard = false;
  bool _copiedPrimary = false;
  bool _copiedSparkAddress = false;
  bool _copiedDisplayLink = false;
  bool _copiedLud16 = false;

  WalletOperationResult? _completedResult;
  int _completedSats = 0;
  int? _completedFiatMinor;
  bool _hasCompletedSensitiveLock = false;
  ScreenSecurityController? _completedSecurityController;
  String? _errorMessage;
  String? _errorTraceId;

  // Target-bound volatile single-use 72h payout change confirmation (`SEC-P4S6-SPEC-04`).
  // Strictly NEVER a bare boolean; cleared immediately on recipient edit and post-submit!
  String? _pendingConfirmTargetSha256;
  String? _confirmedTargetSha256;
  String? _selectedContactPubkey;
  int? _selectedContactPayoutUpdatedAtUnix;

  String? _sentDmPeerPubkey;
  String? _sentDmPeerName;
  String? _dmRequestError;
  String? _dmRequestErrorTraceId;

  // Slice M2.3 Unified Smart Send classifier & Shop Wallet confirmation state
  SmartSendClassificationResult? _smartSendClassification;
  int? _autoLockedBolt11Sats;
  bool _confirmedShopWallet = false;
  String? _resolvedOnChainAddress;
  String? _onChainAddressError;
  String? _resolvedSparkAddress;
  String? _sparkAddressError;

  // Fase C Pre-Broadcast Fee Quote & >20% L1 Cooperative-Exit Warning (`DC-FC3-03`, `DC-FC3-04`)
  PaymentQuoteModel? _activeQuote;
  String? _quotedTarget;
  int? _quotedAmountSats;
  ProfileSlot? _quotedSlot;
  bool _isLoadingQuote = false;
  String? _quoteErrorMessage;
  String? _quoteErrorTraceId;
  int _quoteRequestEpoch = 0;
  bool _confirmedDustExitWarning = false;

  // Sprint J (`R-05`, `R-13`): Non-blocking send state & hardware biometric PIN state
  bool _isSendingPayment = false;
  bool _biometricPinEnrolled = false;
  bool _biometricPinInvalidated = false;

  AppLanguage get _lang => resolveAppLanguage(context, widget.language);

  bool get _isOutagePaused =>
      _isSendLike && widget.snapshot.isLiveSparkOutage;

  void _invalidateQuoteAndDustConfirmation({bool refetch = true}) {
    _confirmedDustExitWarning = false;
    _activeQuote = null;
    _quotedTarget = null;
    _quotedAmountSats = null;
    _quotedSlot = null;
    _quoteErrorMessage = null;
    _quoteErrorTraceId = null;
    _isLoadingQuote = false;
    _quoteRequestEpoch++;
    if (refetch) {
      _schedulePaymentQuoteIfEligible();
    }
  }

  void _schedulePaymentQuoteIfEligible() {
    if (!_isSendLike ||
        !widget.snapshot.isWalletUnlocked ||
        _isOutagePaused ||
        _completedResult != null) {
      return;
    }
    final String target = _effectiveRecipientTarget;
    final int sats = _currentAmountSats;
    if (target.isEmpty || sats <= 0 || sats > maxBolt11AmountSats) {
      return;
    }
    if (widget.mode == BitcoinAmountSheetMode.send &&
        _smartSendClassification != null &&
        !_smartSendClassification!.isValid) {
      return;
    }
    _fetchPaymentQuoteFor(
      slot: widget.walletSlot,
      target: target,
      amountSats: sats,
    ).ignore();
  }

  Future<PaymentQuoteResult?> _fetchPaymentQuoteFor({
    required ProfileSlot slot,
    required String target,
    required int amountSats,
  }) async {
    final int epoch = ++_quoteRequestEpoch;
    if (mounted) {
      setState(() {
        _isLoadingQuote = true;
        _quoteErrorMessage = null;
        _quoteErrorTraceId = null;
      });
    } else {
      _isLoadingQuote = true;
    }
    try {
      final PaymentQuoteResult res = await widget.facade.preparePaymentQuote(
        slot: slot,
        target: target,
        amountSats: amountSats,
      );
      if (!mounted || epoch != _quoteRequestEpoch) {
        return null;
      }
      setState(() {
        _isLoadingQuote = false;
        if (res.success && res.quote != null) {
          _activeQuote = res.quote;
          _quotedTarget = target;
          _quotedAmountSats = amountSats;
          _quotedSlot = slot;
          _quoteErrorMessage = null;
          _quoteErrorTraceId = null;
        } else {
          _activeQuote = null;
          _quotedTarget = null;
          _quotedAmountSats = null;
          _quotedSlot = null;
          _quoteErrorMessage = friendlyWalletErrorMessage(
            _lang,
            res.errorCode,
            res.message,
            widget.mode == BitcoinAmountSheetMode.profileZap,
          );
          _quoteErrorTraceId = res.traceId;
        }
      });
      return res;
    } on Object {
      if (!mounted || epoch != _quoteRequestEpoch) {
        return null;
      }
      setState(() {
        _isLoadingQuote = false;
        _activeQuote = null;
        _quoteErrorMessage = friendlyWalletErrorMessage(
          _lang,
          'WALLET_SSP_UNREACHABLE',
          null,
          widget.mode == BitcoinAmountSheetMode.profileZap,
        );
        _quoteErrorTraceId = null;
      });
      return null;
    }
  }

  bool get _isShopSlotActive =>
      widget.walletSlot == ProfileSlot.shop && widget.snapshot.hasShopVault;

  bool get _isAmountLocked =>
      widget.lockAmountToInvoice ||
      (_autoLockedBolt11Sats != null && _autoLockedBolt11Sats! > 0);

  bool get _isSatsOnlyLocked =>
      widget.snapshot.fiatDisplaySuppressedByUser ||
      widget.snapshot.fiatRateFreshness ==
          RateFreshnessBand.suppressedSatsOnly24h ||
      widget.snapshot.satsPerFiatMajorX100 <= 0;

  bool get _isSendLike =>
      widget.mode == BitcoinAmountSheetMode.send ||
      widget.mode == BitcoinAmountSheetMode.marketPay ||
      widget.mode == BitcoinAmountSheetMode.profileZap;

  void _reclassifySmartSendTarget(String raw) {
    final String trimmed = raw.trim();
    if (trimmed.isEmpty) {
      _smartSendClassification = null;
      _autoLockedBolt11Sats = null;
      return;
    }
    try {
      final SmartSendClassificationResult res =
          widget.facade.classifyPaymentTarget(trimmed);
      _smartSendClassification = res;
      if (res.isValid &&
          res.targetKind == SmartSendTargetKind.bolt11 &&
          res.embeddedAmountSats != null &&
          res.embeddedAmountSats! > 0) {
        _autoLockedBolt11Sats = res.embeddedAmountSats;
        _rawInput = _initialInputFromSats(res.embeddedAmountSats);
      } else {
        _autoLockedBolt11Sats = null;
      }
    } on Object {
      _smartSendClassification = null;
      _autoLockedBolt11Sats = null;
    }
  }

  void _ensureOnChainReceiveAddressLoaded() {
    if (_resolvedOnChainAddress != null || _onChainAddressError != null) {
      return;
    }
    try {
      final ReceiveAddressResult res = widget.facade.createReceiveAddress(
        slot: widget.walletSlot,
        rail: 'bitcoin_l1',
      );
      final String? trimmed = res.address?.trim();
      if (res.success && trimmed != null && trimmed.isNotEmpty) {
        _resolvedOnChainAddress = trimmed;
      } else {
        _onChainAddressError = res.message.trim().isNotEmpty
            ? res.message.trim()
            : 'Bitcoin receive address unavailable until live wallet connects.';
      }
    } on Object {
      _onChainAddressError =
          'Bitcoin receive address unavailable until live wallet connects.';
    }
  }

  void _ensureSparkReceiveAddressLoaded() {
    if (_resolvedSparkAddress != null || _sparkAddressError != null) {
      return;
    }
    try {
      final ReceiveAddressResult res = widget.facade.createReceiveAddress(
        slot: widget.walletSlot,
        rail: 'spark',
      );
      final String? trimmed = res.address?.trim();
      if (res.success && trimmed != null && trimmed.isNotEmpty) {
        _resolvedSparkAddress = trimmed;
      } else {
        _sparkAddressError = res.errorCode != null
            ? friendlyWalletErrorMessage(_lang, res.errorCode, res.message)
            : (res.message.trim().isNotEmpty
                ? res.message.trim()
                : AppStrings.t(_lang, 'receive_spark_unavailable'));
      }
    } on Object {
      _sparkAddressError = AppStrings.t(_lang, 'receive_spark_unavailable');
    }
  }

  @override
  void initState() {
    super.initState();
    _sheetSecurityController =
        widget.screenSecurity ??
        ScreenSecurityScope.readOf(context) ??
        ScreenSecurityController.shared;
    _hasSheetSensitiveLock = true;
    _sheetSecurityController!.acquireSensitiveLock().ignore();
    _isSatsPrimary = _isSatsOnlyLocked;
    _receiveOtherWaysOpen =
        widget.mode == BitcoinAmountSheetMode.receive && widget.initialOnChainTab;
    _receiveTab = _receiveOtherWaysOpen
        ? _ReceiveRailTab.onChain
        : _ReceiveRailTab.lightning;
    _receiveAmountKeypadActive = widget.mode == BitcoinAmountSheetMode.receive &&
        widget.startInReceiveAmountKeypad;
    final String initialTarget = widget.recipientTarget?.trim() ?? '';
    _recipientController = TextEditingController(text: initialTarget);
    _memoController =
        TextEditingController(text: widget.itemTitle?.trim() ?? '');
    _rawInput = _initialInputFromSats(widget.initialAmountSats);
    _resolvedRecipientName = widget.recipientDisplayName?.trim().isNotEmpty == true
        ? widget.recipientDisplayName!.trim()
        : null;
    if ((widget.recipientPubkey ?? '').trim().isNotEmpty) {
      _resolvedRecipientProfile =
          widget.facade.loadPublicProfile(widget.recipientPubkey!.trim());
    }
    // Sprint O Pillar 5: Show Step 1 ("Who are you paying?") ONLY for editable Send
    // when no initial recipient was provided (Avatar tap, Profile/DM pay, or QR scan skip straight to Step 2!).
    _sendStep1PickingRecipient = widget.mode == BitcoinAmountSheetMode.send &&
        !widget.lockAmountToInvoice &&
        initialTarget.isEmpty;
    _showRecipientEditor = _sendStep1PickingRecipient;
    if (widget.mode == BitcoinAmountSheetMode.send &&
        initialTarget.isNotEmpty) {
      _reclassifySmartSendTarget(initialTarget);
      _hydrateResolvedRecipientFromTarget(initialTarget);
      _maybeResolveLnurlPreview(initialTarget).ignore();
    } else if (_sendStep1PickingRecipient) {
      _probeClipboardPaymentSuggestion().ignore();
    }
    _biometricPinInvalidated =
        BiometricAuthBridge.shared.hasInvalidationNotice(widget.walletSlot);
    if (!widget.facade.isWebSurface) {
      _probeBiometricPinEnrollment().ignore();
    }
    if (_receiveOtherWaysOpen && _receiveTab == _ReceiveRailTab.onChain) {
      _ensureOnChainReceiveAddressLoaded();
    } else if (_receiveOtherWaysOpen && _receiveTab == _ReceiveRailTab.spark) {
      _ensureSparkReceiveAddressLoaded();
    }
    _schedulePaymentQuoteIfEligible();
  }

  void _hydrateResolvedRecipientFromTarget(String rawTarget) {
    final String trimmed = rawTarget.trim();
    if (trimmed.isEmpty) {
      _resolvedRecipientProfile = null;
      _resolvedRecipientName = null;
      return;
    }
    List<UserProfileModel> profiles = const <UserProfileModel>[];
    List<WalletContactItem> contacts = const <WalletContactItem>[];
    try {
      profiles = widget.facade.loadKnownProfiles();
      contacts = widget.facade.loadWalletContacts();
    } on Object {
      // Fall back cleanly if facade cannot list peers.
    }
    final ResolvedWalletCounterparty resolved = resolveWalletTargetRecipient(
      trimmed,
      knownProfiles: profiles,
      walletContacts: contacts,
    );
    if (resolved.matchedProfile != null) {
      _resolvedRecipientProfile = resolved.matchedProfile;
      _resolvedRecipientName = resolved.matchedProfile!.displayName.trim();
      _selectedContactPubkey ??= resolved.matchedProfile!.pubkey;
      _selectedContactPayoutUpdatedAtUnix ??=
          resolved.matchedProfile!.payoutTargetUpdatedAtUnix;
    } else if (resolved.matchedContact != null) {
      _resolvedRecipientProfile = null;
      _resolvedRecipientName = resolved.matchedContact!.displayName.trim();
      _selectedContactPubkey ??= resolved.matchedContact!.pubkey;
    } else if (widget.recipientDisplayName != null &&
        widget.recipientDisplayName!.trim().isNotEmpty &&
        trimmed == (widget.recipientTarget ?? '').trim()) {
      _resolvedRecipientName = widget.recipientDisplayName!.trim();
    } else {
      _resolvedRecipientProfile = null;
      _resolvedRecipientName = null;
    }
  }

  Future<void> _maybeResolveLnurlPreview(String rawTarget) async {
    // `CR-SO-B1`: Always advance epoch BEFORE early returns so any prior in-flight
    // LNURL preview is invalidated immediately when switching to a non-LNURL target.
    final int epoch = ++_lnurlPreviewEpoch;
    final String trimmed = rawTarget.trim();
    if (trimmed.isEmpty) return;
    final String lower = trimmed.toLowerCase();
    final bool isLnurlCandidate = lower.startsWith('lnurl1') ||
        lower.startsWith('lightning:lnurl1') ||
        lower.startsWith('https://') ||
        trimmed.contains('@');
    if (!isLnurlCandidate) return;

    try {
      final LnurlPayPreviewResult preview =
          await widget.facade.resolveLnurlPayPreview(trimmed);
      if (!mounted ||
          epoch != _lnurlPreviewEpoch ||
          _recipientController.text.trim() != trimmed) {
        return;
      }
      if (!preview.success) return;

      bool changed = false;
      // `SEC-SO-01`: Only bind recipient profile/pubkey when the user's target ITSELF
      // canonically resolves to the same `local@domain` (`lud16` or
      // `https://<domain>/.well-known/lnurlp/<local>`). NEVER trust a custom-path
      // LNURL server's self-asserted `metadata["text/identifier"]` to spoof a neighbor!
      final String? canonical = preview.canonicalLud16?.trim();
      final String? targetDerivedLud16 =
          extractLud16FromLnurlTarget(trimmed)?.trim().toLowerCase();
      if (canonical != null &&
          canonical.isNotEmpty &&
          targetDerivedLud16 != null &&
          targetDerivedLud16 == canonical.toLowerCase() &&
          _resolvedRecipientProfile == null) {
        final String? beforeName = _resolvedRecipientName;
        _hydrateResolvedRecipientFromTarget(canonical);
        if (_resolvedRecipientProfile != null ||
            _resolvedRecipientName != beforeName) {
          changed = true;
        }
      }
      if (preview.fixedAmountSats != null &&
          preview.fixedAmountSats! > 0 &&
          _autoLockedBolt11Sats == null &&
          _currentAmountSats == 0) {
        _rawInput = _initialInputFromSats(preview.fixedAmountSats);
        changed = true;
        _invalidateQuoteAndDustConfirmation();
      }
      if (changed && mounted) {
        setState(() {});
      }
    } on Object {
      // Non-fatal: manual amount entry always remains available.
    }
  }

  Future<void> _probeClipboardPaymentSuggestion() async {
    try {
      final ClipboardData? data = await Clipboard.getData(Clipboard.kTextPlain);
      final String candidate = (data?.text ?? '').trim();
      if (!mounted || candidate.isEmpty || candidate.length > 2048) return;
      // `LOW-SO-02`: Never send clipboard private keys/seeds across the FFI JSON boundary.
      if (QrScannerBridge.looksLikeSecretKeyOrSeed(candidate)) return;
      final SmartSendClassificationResult cls =
          widget.facade.classifyPaymentTarget(candidate);
      if (!cls.isValid) return;
      List<UserProfileModel> profiles = const <UserProfileModel>[];
      List<WalletContactItem> contacts = const <WalletContactItem>[];
      try {
        profiles = widget.facade.loadKnownProfiles();
        contacts = widget.facade.loadWalletContacts();
      } on Object {
        // Ignore if unavailable.
      }
      final ResolvedWalletCounterparty resolved = resolveWalletTargetRecipient(
        candidate,
        knownProfiles: profiles,
        walletContacts: contacts,
      );
      if (!mounted) return;
      setState(() {
        _clipboardSuggestionTarget = candidate;
        _clipboardSuggestionResolved = resolved;
        _clipboardSuggestionSats = cls.embeddedAmountSats;
      });
    } on Object {
      // Clipboard unavailable in headless hosts.
    }
  }

  void _selectSendTargetAndAdvanceToAmount({
    required String target,
    String? displayName,
    UserProfileModel? profile,
    String? contactPubkey,
    int? payoutUpdatedAtUnix,
  }) {
    final String clean = target.trim();
    if (clean.isEmpty) return;
    setState(() {
      ++_lnurlPreviewEpoch;
      _clearPendingPayoutConfirmation();
      _recipientController.text = clean;
      _selectedContactPubkey = profile?.pubkey ?? contactPubkey;
      _selectedContactPayoutUpdatedAtUnix =
          profile?.payoutTargetUpdatedAtUnix ?? payoutUpdatedAtUnix;
      _resolvedRecipientProfile = profile;
      _resolvedRecipientName =
          (displayName != null && displayName.trim().isNotEmpty)
              ? displayName.trim()
              : profile?.displayName.trim();
      _errorMessage = null;
      _errorTraceId = null;
      _reclassifySmartSendTarget(clean);
      if (_resolvedRecipientProfile == null && _resolvedRecipientName == null) {
        _hydrateResolvedRecipientFromTarget(clean);
      }
      _sendStep1PickingRecipient = false;
      _showRecipientEditor = false;
      _invalidateQuoteAndDustConfirmation();
    });
    _maybeResolveLnurlPreview(clean).ignore();
  }

  Future<void> _probeBiometricPinEnrollment() async {
    final bool avail = await BiometricAuthBridge.shared
        .isBiometricAvailable(isWebSurface: widget.facade.isWebSurface);
    if (!avail || !mounted) return;
    final bool enrolled = await BiometricAuthBridge.shared
        .hasEnrolledBiometricPin(
      slot: widget.walletSlot,
      isWebSurface: widget.facade.isWebSurface,
    );
    if (!mounted) return;
    setState(() {
      _biometricPinEnrolled = enrolled;
      _biometricPinInvalidated =
          BiometricAuthBridge.shared.hasInvalidationNotice(widget.walletSlot);
    });
  }

  Future<void> _pasteRecipientFromClipboard() async {
    try {
      final ClipboardData? data = await Clipboard.getData(Clipboard.kTextPlain);
      final String pasted = (data?.text ?? '').trim();
      if (!mounted || pasted.isEmpty) return;
      if (QrScannerBridge.looksLikeSecretKeyOrSeed(pasted)) {
        setState(() {
          ++_lnurlPreviewEpoch;
          _errorMessage = friendlyWalletErrorMessage(
            _lang,
            'QR_KEY_IN_WRONG_MODE',
          );
          _errorTraceId = null;
        });
        return;
      }
      final SmartSendClassificationResult cls =
          widget.facade.classifyPaymentTarget(pasted);
      if (cls.isValid) {
        _selectSendTargetAndAdvanceToAmount(target: pasted);
        return;
      }
      setState(() {
        ++_lnurlPreviewEpoch;
        _clearPendingPayoutConfirmation();
        _recipientController.text = pasted;
        _selectedContactPubkey = null;
        _selectedContactPayoutUpdatedAtUnix = null;
        _resolvedRecipientProfile = null;
        _resolvedRecipientName = null;
        _errorMessage = null;
        _errorTraceId = null;
        _reclassifySmartSendTarget(pasted);
        _invalidateQuoteAndDustConfirmation();
      });
    } on Object {
      // Clipboard unavailable in headless hosts.
    }
  }

  Future<void> _scanPaymentQr() async {
    final QrScanResult scan =
        await QrScannerBridge.shared.scanQr(QrScanMode.payment);
    if (!mounted) return;
    if (scan.isCancelled) return;
    if (!scan.isSuccess || scan.payload == null || scan.payload!.isEmpty) {
      setState(() {
        _errorMessage = friendlyWalletErrorMessage(
          _lang,
          scan.errorCode ?? 'QR_PAYLOAD_REJECTED',
        );
        _errorTraceId = null;
      });
      _recipientFocus.requestFocus();
      return;
    }
    final String scanned = scan.payload!.trim();
    _selectSendTargetAndAdvanceToAmount(target: scanned);
  }

  Future<void> _openNeighborsPicker() async {
    await showWalletContactsSheet(
      context: context,
      facade: widget.facade,
      onPayContact: (WalletContactItem contact) {
        if (!mounted) return;
        final UserProfileModel? contactProfile = contact.pubkey != null
            ? widget.facade.loadPublicProfile(contact.pubkey!)
            : null;
        _selectSendTargetAndAdvanceToAmount(
          target: contact.lud16,
          displayName: contact.displayName,
          profile: contactProfile,
          contactPubkey: contact.pubkey,
          payoutUpdatedAtUnix: contactProfile?.payoutTargetUpdatedAtUnix,
        );
      },
      onOpenProfile: (_) {},
      onContactsChanged: () {
        if (mounted) setState(() {});
      },
    );
  }

  @override
  void didUpdateWidget(covariant BitcoinAmountSheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.screenSecurity, widget.screenSecurity)) {
      final ScreenSecurityController next =
          widget.screenSecurity ??
          ScreenSecurityScope.readOf(context) ??
          ScreenSecurityController.shared;
      if (_hasSheetSensitiveLock && !identical(_sheetSecurityController, next)) {
        final ScreenSecurityController? previous = _sheetSecurityController;
        _sheetSecurityController = next;
        next.acquireSensitiveLock().ignore();
        previous?.releaseSensitiveLock().ignore();
      }
      if (_hasPinSensitiveLock && !identical(_pinSecurityController, next)) {
        final ScreenSecurityController? previous = _pinSecurityController;
        _pinSecurityController = next;
        next.acquireSensitiveLock().ignore();
        previous?.releaseSensitiveLock().ignore();
      }
      if (_hasCompletedSensitiveLock &&
          !identical(_completedSecurityController, next)) {
        final ScreenSecurityController? previous = _completedSecurityController;
        _completedSecurityController = next;
        next.acquireSensitiveLock().ignore();
        previous?.releaseSensitiveLock().ignore();
      }
    }
    if (oldWidget.recipientTarget != widget.recipientTarget ||
        oldWidget.recipientPubkey != widget.recipientPubkey ||
        oldWidget.mode != widget.mode ||
        oldWidget.walletSlot != widget.walletSlot ||
        oldWidget.relayPayoutTargetUpdatedAtUnix !=
            widget.relayPayoutTargetUpdatedAtUnix) {
      ++_lnurlPreviewEpoch;
      _clearPendingPayoutConfirmation();
      _selectedContactPubkey = null;
      _selectedContactPayoutUpdatedAtUnix = null;
      if (oldWidget.recipientTarget != widget.recipientTarget &&
          widget.mode == BitcoinAmountSheetMode.send) {
        _recipientController.text = widget.recipientTarget?.trim() ?? '';
        _reclassifySmartSendTarget(_recipientController.text);
      }
      if (oldWidget.walletSlot != widget.walletSlot) {
        _resolvedOnChainAddress = null;
        _onChainAddressError = null;
        _resolvedSparkAddress = null;
        _sparkAddressError = null;
        _copiedPrimary = false;
        _copiedSparkAddress = false;
      }
      _invalidateQuoteAndDustConfirmation();
    }
  }

  void _clearPendingPayoutConfirmation() {
    _pendingConfirmTargetSha256 = null;
    _confirmedTargetSha256 = null;
  }

  void _acquirePinSensitiveLock() {
    if (_hasPinSensitiveLock) return;
    _pinSecurityController =
        widget.screenSecurity ??
        ScreenSecurityScope.readOf(context) ??
        ScreenSecurityController.shared;
    _hasPinSensitiveLock = true;
    _pinSecurityController!.acquireSensitiveLock().ignore();
  }

  void _releasePinSensitiveLock() {
    if (!_hasPinSensitiveLock) return;
    _hasPinSensitiveLock = false;
    _pinSecurityController?.releaseSensitiveLock().ignore();
    _pinSecurityController = null;
  }

  void _acquireCompletedSensitiveLock() {
    if (_hasCompletedSensitiveLock) return;
    _completedSecurityController =
        widget.screenSecurity ??
        ScreenSecurityScope.readOf(context) ??
        ScreenSecurityController.shared;
    _hasCompletedSensitiveLock = true;
    _completedSecurityController!.acquireSensitiveLock().ignore();
  }

  void _releaseCompletedSensitiveLock() {
    if (!_hasCompletedSensitiveLock) return;
    _hasCompletedSensitiveLock = false;
    _completedSecurityController?.releaseSensitiveLock().ignore();
    _completedSecurityController = null;
  }

  @override
  void dispose() {
    _releasePinSensitiveLock();
    _releaseCompletedSensitiveLock();
    if (_hasSheetSensitiveLock) {
      _hasSheetSensitiveLock = false;
      _sheetSecurityController?.releaseSensitiveLock().ignore();
      _sheetSecurityController = null;
    }
    _clearPendingPayoutConfirmation();
    _spendPinController.clear();
    _spendPinController.dispose();
    _spendPinFocus.dispose();
    _recipientController.dispose();
    _memoController.dispose();
    _sheetFocus.dispose();
    _recipientFocus.dispose();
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
    if (_autoLockedBolt11Sats != null && _autoLockedBolt11Sats! > 0) {
      return _autoLockedBolt11Sats!;
    }
    if (widget.lockAmountToInvoice) {
      return widget.initialAmountSats ?? 0;
    }
    if (_isSatsPrimary) {
      return int.tryParse(_rawInput) ?? 0;
    }
    return _fiatMinorToSats(_parseFiatMinor(_rawInput));
  }

  int? get _currentFiatMinor {
    if (_isSatsOnlyLocked) return null;
    if (_isAmountLocked) {
      return _satsToFiatMinor(_currentAmountSats);
    }
    if (!_isSatsPrimary) {
      return _parseFiatMinor(_rawInput);
    }
    return _satsToFiatMinor(int.tryParse(_rawInput) ?? 0);
  }

  String get _primaryDisplayText {
    if (_isAmountLocked) {
      if (_isSatsPrimary || _isSatsOnlyLocked) {
        return '${formatGroupedInt(_currentAmountSats)} sats';
      }
      final int minor = _currentFiatMinor ?? 0;
      return '${_formatFiatMinorForDisplay(minor)} ${widget.snapshot.fiatCurrency}';
    }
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
      _invalidateQuoteAndDustConfirmation();
    });
  }

  void _pressDigit(String digit) {
    if (_isAmountLocked) return;
    setState(() {
      _errorMessage = null;
      _errorTraceId = null;
      if (_isSatsPrimary) {
        if (_rawInput == '0') {
          _rawInput = digit;
        } else if (_rawInput.length < 9) {
          _rawInput = '$_rawInput$digit';
        }
        _invalidateQuoteAndDustConfirmation();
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
      _invalidateQuoteAndDustConfirmation();
    });
  }

  void _pressDot() {
    if (_isAmountLocked || _isSatsPrimary) return;
    setState(() {
      _errorMessage = null;
      _errorTraceId = null;
      if (!_rawInput.contains('.')) {
        _rawInput = '$_rawInput.';
      }
      _invalidateQuoteAndDustConfirmation();
    });
  }

  void _pressBackspace() {
    if (_isAmountLocked) return;
    setState(() {
      _errorMessage = null;
      _errorTraceId = null;
      if (_rawInput.length <= 1) {
        _rawInput = '0';
      } else {
        _rawInput = _rawInput.substring(0, _rawInput.length - 1);
      }
      _invalidateQuoteAndDustConfirmation();
    });
  }

  void _clearAmount() {
    if (_isAmountLocked) return;
    setState(() {
      _errorMessage = null;
      _errorTraceId = null;
      _rawInput = '0';
      _invalidateQuoteAndDustConfirmation(refetch: false);
    });
  }

  KeyEventResult _handleHardwareKey(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent) return KeyEventResult.ignored;
    if (_recipientFocus.hasFocus || _spendPinFocus.hasFocus || _awaitingPin) {
      return KeyEventResult.ignored;
    }
    if (_completedResult != null || _receiveTab != _ReceiveRailTab.lightning) {
      return KeyEventResult.ignored;
    }
    if (widget.mode == BitcoinAmountSheetMode.receive &&
        !_receiveAmountKeypadActive) {
      return KeyEventResult.ignored;
    }
    final LogicalKeyboardKey key = event.logicalKey;
    if (!widget.lockAmountToInvoice && !_isAmountLocked) {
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
    }
    if (key == LogicalKeyboardKey.enter ||
        key == LogicalKeyboardKey.numpadEnter) {
      if (_canSubmit) {
        _submitAction().ignore();
        return KeyEventResult.handled;
      }
    }
    return KeyEventResult.ignored;
  }

  String get _effectiveRecipientTarget {
    if (widget.lockAmountToInvoice) {
      return (widget.recipientTarget ?? '').trim();
    }
    if (widget.mode == BitcoinAmountSheetMode.send) {
      return _recipientController.text.trim();
    }
    return (widget.recipientTarget ?? widget.recipientDisplayName ?? '').trim();
  }

  String get _effectiveRecipientDisplay {
    final String? resolvedName = _resolvedRecipientName?.trim();
    if (resolvedName != null && resolvedName.isNotEmpty) {
      final String? item = widget.itemTitle?.trim();
      if (item != null &&
          item.isNotEmpty &&
          widget.mode == BitcoinAmountSheetMode.marketPay) {
        return '$resolvedName · $item';
      }
      return resolvedName;
    }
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
    return target.isEmpty ? 'Recipient' : formatCompactWalletAddress(target);
  }

  bool get _canSubmit {
    if (_isSendingPayment || _isOutagePaused || _isLoadingQuote) return false;
    if (_currentAmountSats <= 0) return false;
    if (_isSendLike && _effectiveRecipientTarget.isEmpty) {
      return false;
    }
    if (widget.mode == BitcoinAmountSheetMode.send &&
        _smartSendClassification != null &&
        !_smartSendClassification!.isValid) {
      return false;
    }
    if (_isShopSlotActive && _isSendLike && !_confirmedShopWallet) {
      return false;
    }
    return true;
  }

  String get _primaryCtaLabel {
    final int sats = _currentAmountSats;
    final String amountLabel = _primaryDisplayText;
    if (widget.lockAmountToInvoice) {
      return sats > 0 ? 'Pay $amountLabel' : 'Pay Bitcoin';
    }
    switch (widget.mode) {
      case BitcoinAmountSheetMode.send:
        return sats > 0 ? 'Send $amountLabel' : 'Send Bitcoin';
      case BitcoinAmountSheetMode.marketPay:
      case BitcoinAmountSheetMode.profileZap:
        return sats > 0 ? 'Pay $amountLabel' : 'Pay Bitcoin';
      case BitcoinAmountSheetMode.receive:
        if (widget.directDmRequestPeerPubkey != null) {
          return sats > 0 ? 'Send Request · $amountLabel' : 'Send Request';
        }
        return sats > 0 ? 'Create Request · $amountLabel' : 'Create Request';
      case BitcoinAmountSheetMode.shopPos:
        return sats > 0 ? 'Charge $amountLabel' : 'Charge Customer';
    }
  }

  Future<void> _submitAction() async {
    if (_isSendingPayment) return;
    // Capture and immediately consume any single-use target-bound confirmation digest
    // so it can NEVER linger across retries or recipient edits (`SEC-P4S6-SPEC-04`).
    final String? confirmedHash = _confirmedTargetSha256;
    _confirmedTargetSha256 = null;
    _pendingConfirmTargetSha256 = null;

    if (_isOutagePaused) {
      setState(() {
        _errorMessage = friendlyWalletErrorMessage(
          _lang,
          'WALLET_SSP_UNREACHABLE',
          null,
          widget.mode == BitcoinAmountSheetMode.profileZap,
        );
        _errorTraceId = null;
      });
      return;
    }

    final int sats = _currentAmountSats;
    if (sats <= 0) {
      setState(() {
        _errorMessage = 'Enter an amount above 0.';
        _errorTraceId = null;
      });
      return;
    }
    if (sats > maxBolt11AmountSats) {
      setState(() {
        _errorMessage =
            'Maximum single amount is ${formatGroupedInt(maxBolt11AmountSats)} sats (1 BTC).';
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

        // Ensure fresh pre-broadcast fee quote (`DC-FC3-03`, `SEC-FC-06`).
        PaymentQuoteModel? quote = _activeQuote;
        if (quote == null ||
            _quotedTarget != target ||
            _quotedAmountSats != sats ||
            _quotedSlot != widget.walletSlot) {
          final PaymentQuoteResult? quoteRes = await _fetchPaymentQuoteFor(
            slot: widget.walletSlot,
            target: target,
            amountSats: sats,
          );
          if (!mounted) return;
          if (quoteRes != null && quoteRes.success && quoteRes.quote != null) {
            quote = quoteRes.quote;
          } else {
            // For on-chain L1, fail closed on quote failure so max_fee_sats is NEVER omitted (`SEC-FC-06`).
            final SmartSendClassificationResult cls =
                widget.facade.classifyPaymentTarget(target);
            if (cls.isValid &&
                cls.targetKind == SmartSendTargetKind.bitcoinL1) {
              return;
            }
            if (quoteRes != null &&
                (quoteRes.errorCode == 'WALLET_SSP_UNREACHABLE' ||
                    quoteRes.errorCode == 'WALLET_BACKUP_REQUIRED' ||
                    quoteRes.errorCode == 'WALLET_ONCHAIN_DUST_BELOW_MIN')) {
              return;
            }
          }
        }

        // >20% L1 Cooperative-Exit Fee Warning Modal (`DC-FC3-04`, `SEC-EXP-05`).
        if (quote != null &&
            quote.isOnChainL1 &&
            quote.dustExitWarning &&
            !_confirmedDustExitWarning) {
          final bool? accepted = await showDialog<bool>(
            context: context,
            barrierDismissible: true,
            builder: (BuildContext dialogContext) => _HighOnChainFeeWarningDialog(
              quote: quote!,
              language: _lang,
              fiatCurrency: widget.snapshot.fiatCurrency,
              feeFiatLabel: _isSatsOnlyLocked
                  ? null
                  : _formatFiatMinorForDisplay(
                      _satsToFiatMinor(quote.estimatedFeeSats),
                    ),
              totalFiatLabel: _isSatsOnlyLocked
                  ? null
                  : _formatFiatMinorForDisplay(
                      _satsToFiatMinor(quote.totalSats),
                    ),
              isSatsOnlyLocked: _isSatsOnlyLocked,
            ),
          );
          if (!mounted) return;
          if (accepted != true) {
            _sheetFocus.requestFocus();
            return;
          }
          setState(() => _confirmedDustExitWarning = true);
        }

        String? effectiveMerchantPubkey =
            widget.recipientPubkey?.trim().isNotEmpty == true
                ? widget.recipientPubkey!.trim()
                : _selectedContactPubkey;
        int? effectiveRelayUpdatedAt =
            widget.relayPayoutTargetUpdatedAtUnix ??
                _selectedContactPayoutUpdatedAtUnix;
        if (effectiveMerchantPubkey == null) {
          final UserProfileModel? matched =
              widget.facade.findProfileByLud16OrName(target);
          if (matched != null &&
              matched.lud16 != null &&
              matched.lud16!.toLowerCase() == target.toLowerCase()) {
            effectiveMerchantPubkey = matched.pubkey;
            effectiveRelayUpdatedAt ??= matched.payoutTargetUpdatedAtUnix;
          }
        }

        setState(() {
          _isSendingPayment = true;
          _errorMessage = null;
          _errorTraceId = null;
        });
        try {
          if (widget.mode == BitcoinAmountSheetMode.profileZap &&
              effectiveMerchantPubkey != null &&
              effectiveMerchantPubkey.isNotEmpty) {
            final String effectiveScope = widget.zapScope ?? 'LOCAL_COMMUNITY';
            res = await widget.facade.sendNip57ZapAsync(
              recipientPubkey: effectiveMerchantPubkey,
              recipientLud16: target,
              amountSats: sats,
              scope: effectiveScope,
              originScope: widget.zapOriginScope ?? effectiveScope,
              targetEventId: widget.zapTargetEventId,
              targetAddress: widget.zapTargetAddress,
              channelScope: widget.zapChannelScope,
              comment: memo,
              isShopSlot: _isShopSlotActive,
              relayPayoutTargetUpdatedAtUnix: effectiveRelayUpdatedAt,
              confirmedTargetSha256: confirmedHash,
              maxFeeSats: quote?.recommendedMaxFeeSats,
            );
          } else {
            res = await widget.facade.executeSendPaymentAsync(
              target,
              sats,
              memo: memo,
              merchantPubkey: effectiveMerchantPubkey,
              relayPayoutTargetUpdatedAtUnix: effectiveRelayUpdatedAt,
              confirmedTargetSha256: confirmedHash,
              slot: widget.walletSlot,
              confirmedShopWallet:
                  _isShopSlotActive ? _confirmedShopWallet : false,
              maxFeeSats: quote?.recommendedMaxFeeSats,
              confirmedDustExitWarning: _confirmedDustExitWarning,
            );
          }
        } finally {
          if (mounted) {
            setState(() => _isSendingPayment = false);
          } else {
            _isSendingPayment = false;
          }
        }
        if (!mounted) return;
        break;
      case BitcoinAmountSheetMode.receive:
        res = widget.facade.createReceiveInvoice(
          sats,
          memo: memo,
          slot: widget.walletSlot,
        );
        break;
      case BitcoinAmountSheetMode.shopPos:
        // `CR-SO-B2` (`Decision A1`): Delegated staff MUST NEVER invoice as
        // `merchant_owner` and MUST NEVER fall back to their own Personal pubkey.
        final String? explicitPosRole = widget.posActorRole?.trim().toLowerCase();
        bool isCallerDelegatedStaff = explicitPosRole != null &&
            explicitPosRole.isNotEmpty &&
            explicitPosRole != 'merchant_owner';
        if (!isCallerDelegatedStaff && !widget.snapshot.hasShopVault) {
          try {
            final List<String> roles = widget.facade.loadActiveMemberRoles();
            isCallerDelegatedStaff = roles.any((String r) {
              final String norm = r.trim().toLowerCase();
              return norm == 'cashier_pos' ||
                  norm == 'shop_manager' ||
                  norm == 'merchant_staff';
            });
          } on Object {
            isCallerDelegatedStaff = false;
          }
        }
        if (isCallerDelegatedStaff) {
          String ownPk = '';
          try {
            ownPk = widget.facade.loadOwnProfile(isShop: false).pubkey.trim();
          } on Object {
            ownPk = '';
          }
          final String ownPkLower = ownPk.toLowerCase();
          final String delegatedRole = (explicitPosRole == 'shop_manager' ||
                  explicitPosRole == 'cashier_pos')
              ? explicitPosRole!
              : 'cashier_pos';
          String? boundShopPk = widget.posShopPubkey?.trim();
          if (boundShopPk == null || boundShopPk.isEmpty) {
            try {
              for (final MerchantStaffMember m
                  in widget.facade.loadMerchantStaff()) {
                if (m.isRevoked) continue;
                if (ownPkLower.isNotEmpty &&
                    m.staffPubkey.trim().toLowerCase() == ownPkLower &&
                    m.shopPubkey.trim().isNotEmpty &&
                    m.shopPubkey.trim().toLowerCase() != ownPkLower) {
                  boundShopPk = m.shopPubkey.trim();
                  break;
                }
              }
            } on Object {
              boundShopPk = null;
            }
          }
          final String? staffPk =
              (widget.posStaffPubkey?.trim().isNotEmpty == true)
                  ? widget.posStaffPubkey!.trim()
                  : (ownPk.isNotEmpty ? ownPk : null);
          if (boundShopPk == null ||
              boundShopPk.isEmpty ||
              (ownPkLower.isNotEmpty &&
                  boundShopPk.toLowerCase() == ownPkLower)) {
            res = WalletOperationResult(
              success: false,
              errorCode: 'MERCHANT_DELEGATION_REVOKED',
              message: AppStrings.t(_lang, 'pos_delegation_unbound_error'),
              traceId: 'pos-delegation-unbound',
            );
          } else {
            res = widget.facade.createMerchantPosInvoice(
              shopPubkey: boundShopPk,
              actorRole: delegatedRole,
              staffPubkey: staffPk,
              amountSats: sats,
            );
          }
        } else {
          final String ownerShopPk =
              (widget.posShopPubkey?.trim().isNotEmpty == true)
                  ? widget.posShopPubkey!.trim()
                  : widget.facade.activeShopPubkey;
          res = widget.facade.createMerchantPosInvoice(
            shopPubkey: ownerShopPk,
            actorRole: 'merchant_owner',
            amountSats: sats,
          );
        }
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
      if (res.errorCode == 'PIN_LOCKED_COOLDOWN') {
        _acquirePinSensitiveLock();
        _spendPinController.clear();
        setState(() {
          _awaitingPin = true;
          _pendingConfirmTargetSha256 = null;
          _errorMessage = null;
          _errorTraceId = res.traceId;
        });
        return;
      }
      if (res.requiresPayoutTargetChangeConfirmation) {
        setState(() {
          _pendingConfirmTargetSha256 = res.pendingConfirmTargetSha256;
          _errorMessage = null;
          _errorTraceId = res.traceId;
        });
        return;
      }
      final bool isFeeCapOrDustReject =
          res.errorCode == 'WALLET_FEE_EXCEEDS_CAP' ||
          res.errorCode == 'WALLET_DUST_EXIT_WARNING';
      setState(() {
        _pendingConfirmTargetSha256 = null;
        _errorMessage = _friendlyErrorMessage(res);
        _errorTraceId = res.traceId;
        if (isFeeCapOrDustReject) {
          // Immediately invalidate stale quote & reset dust warning (`CR-FC-B6`)
          // so the next submit uses a fresh quote and updated `maxFeeSats`.
          _invalidateQuoteAndDustConfirmation(refetch: false);
        }
      });
      if (isFeeCapOrDustReject) {
        _schedulePaymentQuoteIfEligible();
      }
      return;
    }

    if (widget.mode == BitcoinAmountSheetMode.receive &&
        widget.directDmRequestPeerPubkey != null &&
        res.invoiceOrReceipt != null) {
      final String? fiatAmountDisplay =
          (!_isSatsOnlyLocked && fiatMinor != null && fiatMinor > 0)
              ? '${_formatFiatMinorForDisplay(fiatMinor)} ${widget.snapshot.fiatCurrency}'
              : null;
      final String dmPayload = formatDmPaymentRequest(
        amountSats: sats,
        bolt11Invoice: res.invoiceOrReceipt!,
        fiatAmountDisplay: fiatAmountDisplay,
        note: memo,
      );
      final DmOperationResult dmRes = widget.facade.sendPrivateDm(
        recipientPubkey: widget.directDmRequestPeerPubkey!,
        content: dmPayload,
        protocol: 'nip17',
      );
      if (!dmRes.success) {
        setState(() {
          _errorMessage = dmRes.message;
          _errorTraceId = dmRes.traceId;
        });
        return;
      }
      widget.onStateChanged?.call();
      if (mounted && Navigator.of(context).canPop()) {
        Navigator.of(context).pop<WalletOperationResult>(res);
      }
      return;
    }

    // Retain/acquire FLAG_SECURE BEFORE releasing PIN lock so there is zero
    // unguarded gap while rendering inline Paid Receipt or Receive Invoice QR (`SEC-M23-02`).
    _acquireCompletedSensitiveLock();
    _releasePinSensitiveLock();
    widget.onStateChanged?.call();
    setState(() {
      _awaitingPin = false;
      _completedResult = res;
      _completedSats = sats;
      _completedFiatMinor = fiatMinor;
      _errorMessage = null;
      _errorTraceId = null;
      _pendingConfirmTargetSha256 = null;
      _confirmedTargetSha256 = null;
      _confirmedDustExitWarning = false;
      _copiedPrimary = false;
      _copiedDisplayLink = false;
      _hideSwitchCard = false;
      _sentDmPeerPubkey = null;
      _sentDmPeerName = null;
      _dmRequestError = null;
      _dmRequestErrorTraceId = null;
    });
  }

  void _cancelSpendPin() {
    _spendPinController.clear();
    _releasePinSensitiveLock();
    setState(() {
      _awaitingPin = false;
      _errorMessage = null;
      _errorTraceId = null;
    });
  }

  Future<void> _submitSpendPin() async {
    final String enteredPin = _spendPinController.text.trim();
    if (!isValidSpendPinFormat(enteredPin)) {
      setState(() {
        _errorMessage = 'Enter your Spend PIN (4 to 12 digits).';
        _errorTraceId = null;
      });
      return;
    }
    final Uint8List pinBytes = Uint8List.fromList(utf8.encode(enteredPin));
    late final WalletOperationResult unlockRes;
    try {
      unlockRes = widget.facade.unlockSpendPinBytes(
        pinBytes,
        slot: _isShopSlotActive ? ProfileSlot.shop : ProfileSlot.personal,
      );
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(pinBytes);
      _spendPinController.clear();
    }
    if (!unlockRes.success) {
      setState(() {
        _errorMessage = _friendlyErrorMessage(unlockRes);
        _errorTraceId = unlockRes.traceId;
      });
      return;
    }
    setState(() {
      _awaitingPin = false;
      _errorMessage = null;
      _errorTraceId = null;
    });
    await _submitAction();
    if (mounted && !_awaitingPin) {
      _releasePinSensitiveLock();
    }
  }

  Future<void> _unlockSpendPinWithBiometrics() async {
    final ProfileSlot slot =
        _isShopSlotActive ? ProfileSlot.shop : ProfileSlot.personal;
    final BiometricActionResult bio = await BiometricAuthBridge.shared
        .unlockSlotWithBiometrics(
      facade: widget.facade,
      slot: slot,
    );
    if (!mounted) return;
    if (bio.success) {
      _spendPinController.clear();
      setState(() {
        _awaitingPin = false;
        _errorMessage = null;
        _errorTraceId = null;
      });
      await _submitAction();
      if (mounted && !_awaitingPin) {
        _releasePinSensitiveLock();
      }
      return;
    }
    setState(() {
      if (bio.invalidated) {
        _biometricPinEnrolled = false;
        _biometricPinInvalidated = true;
      } else if (!bio.cancelled) {
        _errorMessage = friendlyWalletErrorMessage(_lang, bio.errorCode);
      }
    });
  }

  void _appendInlinePinDigit(int digit) {
    final String current = _spendPinController.text;
    if (current.length >= 12) return;
    setState(() {
      _spendPinController.text = '$current$digit';
      _errorMessage = null;
      _errorTraceId = null;
    });
  }

  void _backspaceInlinePinDigit() {
    final String current = _spendPinController.text;
    if (current.isEmpty) return;
    setState(() {
      _spendPinController.text = current.substring(0, current.length - 1);
      _errorMessage = null;
      _errorTraceId = null;
    });
  }

  Widget _buildSpendPinUnlockCard() {
    final int pinLen = _spendPinController.text.length;
    final bool canConfirmPin = pinLen >= 4 && pinLen <= 12;

    return Container(
      key: const Key('amount_sheet_spend_pin_card'),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: KijijiTokens.surfacePaper,
        borderRadius: BorderRadius.circular(18),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              const KijijiStiftIcon(
                StiftIconId.padlock,
                size: 16,
                color: KijijiTokens.surfaceEspresso,
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  AppStrings.t(
                    _lang,
                    _isShopSlotActive
                        ? 'pin_numpad_shop_title'
                        : 'pin_numpad_title',
                  ),
                  style: const TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 4),
          Text(
            _isShopSlotActive
                ? 'Confirm your Shop Spend PIN to pay from ${widget.snapshot.shopName}.'
                : 'Confirm your Spend PIN to unlock this payment.',
            style: const TextStyle(
              fontSize: 12,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          if (_biometricPinInvalidated) ...<Widget>[
            const SizedBox(height: 8),
            Semantics(
              liveRegion: true,
              child: Container(
                key: const Key('amount_sheet_biometric_invalidated_banner'),
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: KijijiTokens.statusCautionTint,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Text(
                  AppStrings.t(_lang, 'biometric_invalidated_banner'),
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
              ),
            ),
          ],
          KijijiPinDotsRow(
            pinLength: pinLen,
            surface: KijijiNumpadSurface.onLightSheet,
            dotsRowKey: const Key('amount_sheet_pin_dots_row'),
          ),
          const SizedBox(height: 4),
          KijijiUnifiedPinNumpad(
            language: _lang,
            pinLength: pinLen,
            surface: KijijiNumpadSurface.onLightSheet,
            disabled: _isSendingPayment,
            showBiometricKey: _biometricPinEnrolled,
            onBiometricPressed: () => _unlockSpendPinWithBiometrics().ignore(),
            onDigitPressed: _appendInlinePinDigit,
            onBackspacePressed: _backspaceInlinePinDigit,
          ),
          const SizedBox(height: 10),
          Row(
            children: <Widget>[
              Expanded(
                child: OutlinedButton(
                  key: const Key('amount_sheet_spend_pin_cancel_btn'),
                  onPressed: _cancelSpendPin,
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 48),
                    padding: const EdgeInsets.symmetric(horizontal: 10),
                  ),
                  child: const Text(
                    'Cancel',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: FilledButton(
                  key: const Key('amount_sheet_spend_pin_submit_btn'),
                  onPressed: (_isSendingPayment || !canConfirmPin)
                      ? null
                      : () => _submitSpendPin().ignore(),
                  style: FilledButton.styleFrom(
                    backgroundColor: canConfirmPin
                        ? KijijiTokens.accentBitcoin
                        : KijijiTokens.surfaceCappuccino,
                    foregroundColor: canConfirmPin
                        ? KijijiTokens.surfaceEspresso
                        : KijijiTokens.inkMuted,
                    minimumSize: const Size(44, 48),
                    padding: const EdgeInsets.symmetric(horizontal: 10),
                  ),
                  child: const Text(
                    'Unlock & Pay',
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

  String _friendlyErrorMessage(WalletOperationResult res) =>
      friendlyWalletErrorMessage(
        _lang,
        res.errorCode,
        res.message,
        widget.mode == BitcoinAmountSheetMode.profileZap,
      );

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

  Future<void> _openNoteDialog(BuildContext context) async {
    final String? result = await showDialog<String>(
      context: context,
      builder: (BuildContext dialogContext) => _PaymentNoteDialog(
        initialNote: _memoController.text,
      ),
    );
    if (!mounted) return;
    if (result != null) {
      _memoController.text = result;
    }
    setState(() {});
    _sheetFocus.requestFocus();
  }

  List<_DmPickerPeer> _buildDmPickerPeers() {
    final Set<String> excludedPubkeys = <String>{};
    try {
      final String ownPersonal =
          widget.facade.loadOwnProfile(isShop: false).pubkey.trim();
      if (ownPersonal.isNotEmpty) {
        excludedPubkeys.add(ownPersonal);
      }
    } on StateError {
      // Unauthenticated web fallback
    }
    try {
      final String ownShop =
          widget.facade.loadOwnProfile(isShop: true).pubkey.trim();
      if (ownShop.isNotEmpty) {
        excludedPubkeys.add(ownShop);
      }
    } on StateError {
      // No shop profile
    }

    final Map<String, UserProfileModel> knownByPubkey =
        <String, UserProfileModel>{
      for (final UserProfileModel p in widget.facade.loadKnownProfiles())
        p.pubkey: p,
    };
    final bool restrictToMerchantsOrStewards =
        widget.facade.isActiveMemberTourist;
    bool isAllowedDmPeer(String pk, UserProfileModel? known) {
      if (!restrictToMerchantsOrStewards) {
        return true;
      }
      final UserProfileModel? resolved =
          known ?? widget.facade.loadPublicProfile(pk);
      return resolved != null &&
          widget.facade.isAuthoritativeMerchantOrSteward(resolved);
    }

    final Map<String, _DmPickerPeer> ordered = <String, _DmPickerPeer>{};

    // 1. Recent DM peers first (most recent messages appear at the end)
    final Iterable<PrivateDmMessage> dms =
        widget.facade.loadPrivateDms().reversed;
    for (final PrivateDmMessage dm in dms) {
      final String pk = dm.peerPubkey.trim();
      if (pk.isEmpty || excludedPubkeys.contains(pk) || ordered.containsKey(pk)) {
        continue;
      }
      final UserProfileModel? known = knownByPubkey[pk];
      if (!isAllowedDmPeer(pk, known)) {
        continue;
      }
      final String? knownLoc = known?.neighborhoodLabel;
      ordered[pk] = _DmPickerPeer(
        pubkey: pk,
        displayName: known?.displayName ?? dm.peerName,
        subtitle: (knownLoc != null && knownLoc.isNotEmpty)
            ? knownLoc
            : 'Recent chat',
      );
    }

    // 2. Saved wallet contacts with non-empty pubkey
    for (final WalletContactItem c in widget.facade.loadWalletContacts()) {
      final String pk = (c.pubkey ?? '').trim();
      if (pk.isEmpty || excludedPubkeys.contains(pk) || ordered.containsKey(pk)) {
        continue;
      }
      final UserProfileModel? known = knownByPubkey[pk];
      if (!isAllowedDmPeer(pk, known)) {
        continue;
      }
      final String? knownLoc = known?.neighborhoodLabel;
      ordered[pk] = _DmPickerPeer(
        pubkey: pk,
        displayName: c.displayName,
        subtitle:
            (knownLoc != null && knownLoc.isNotEmpty) ? knownLoc : c.lud16,
      );
    }

    // 3. Remaining known profiles
    for (final UserProfileModel p in widget.facade.loadKnownProfiles()) {
      final String pk = p.pubkey.trim();
      if (pk.isEmpty || excludedPubkeys.contains(pk) || ordered.containsKey(pk)) {
        continue;
      }
      if (!isAllowedDmPeer(pk, p)) {
        continue;
      }
      final String? loc = p.neighborhoodLabel;
      ordered[pk] = _DmPickerPeer(
        pubkey: pk,
        displayName: p.displayName,
        subtitle: (loc != null && loc.isNotEmpty) ? loc : p.roleBadge,
      );
    }

    return ordered.values.toList();
  }

  Future<void> _openDmRecipientPicker(
    BuildContext context,
    String invoice,
  ) async {
    final List<_DmPickerPeer> peers = _buildDmPickerPeers();
    final String amountSummary =
        (_completedFiatMinor != null && _completedFiatMinor! > 0)
            ? '${_formatFiatMinorForDisplay(_completedFiatMinor!)} ${widget.snapshot.fiatCurrency} · ${formatGroupedInt(_completedSats)} sats'
            : '${formatGroupedInt(_completedSats)} sats';

    final _DmPickerPeer? selectedPeer = await showDialog<_DmPickerPeer>(
      context: context,
      builder: (BuildContext dialogContext) {
        return AlertDialog(
          key: const Key('dm_payment_request_picker'),
          backgroundColor: KijijiTokens.surfaceCardWhite,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(22),
          ),
          titlePadding: const EdgeInsets.fromLTRB(20, 18, 20, 8),
          contentPadding: const EdgeInsets.fromLTRB(16, 4, 16, 12),
          title: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              const Text(
                'Send Payment Request',
                style: TextStyle(
                  fontSize: 16.5,
                  fontWeight: FontWeight.w800,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
              const SizedBox(height: 6),
              Container(
                padding:
                    const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.circular(999),
                ),
                child: Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    amountSummary,
                    style: const TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                      fontFeatures: KijijiTokens.tabularFigures,
                    ),
                  ),
                ),
              ),
            ],
          ),
          content: SizedBox(
            width: 300,
            child: peers.isEmpty
                ? const Padding(
                    padding: EdgeInsets.symmetric(vertical: 12),
                    child: Text(
                      "No messaging contacts yet. Visit a neighbor's profile in Townsquare or Market to start a chat.",
                      key: Key('dm_request_picker_empty'),
                      style: TextStyle(
                        fontSize: 13,
                        height: 1.4,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  )
                : ConstrainedBox(
                    constraints: const BoxConstraints(maxHeight: 280),
                    child: ListView.separated(
                      shrinkWrap: true,
                      itemCount: peers.length,
                      separatorBuilder: (_, __) => const SizedBox(height: 6),
                      itemBuilder: (BuildContext itemCtx, int index) {
                        final _DmPickerPeer peer = peers[index];
                        final String initial = peer.displayName.trim().isEmpty
                            ? 'N'
                            : peer.displayName.trim()[0].toUpperCase();
                        return Material(
                          color: KijijiTokens.surfacePaper,
                          borderRadius: BorderRadius.circular(14),
                          child: InkWell(
                            key: Key('dm_request_peer_${peer.pubkey}'),
                            borderRadius: BorderRadius.circular(14),
                            onTap: () =>
                                Navigator.of(dialogContext).pop(peer),
                            child: ConstrainedBox(
                              constraints: const BoxConstraints(minHeight: 52),
                              child: Padding(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 12,
                                  vertical: 8,
                                ),
                                child: Row(
                                  children: <Widget>[
                                    CircleAvatar(
                                      radius: 18,
                                      backgroundColor:
                                          KijijiTokens.surfaceSunGold,
                                      child: Text(
                                        initial,
                                        style: const TextStyle(
                                          fontSize: 13,
                                          fontWeight: FontWeight.w800,
                                          color: KijijiTokens
                                              .surfaceEspresso,
                                        ),
                                      ),
                                    ),
                                    const SizedBox(width: 10),
                                    Expanded(
                                      child: Column(
                                        crossAxisAlignment:
                                            CrossAxisAlignment.start,
                                        mainAxisSize: MainAxisSize.min,
                                        children: <Widget>[
                                          Text(
                                            peer.displayName,
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: const TextStyle(
                                              fontSize: 13.5,
                                              fontWeight: FontWeight.w800,
                                              color: KijijiTokens
                                                  .inkPrimary,
                                            ),
                                          ),
                                          Text(
                                            peer.subtitle,
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: const TextStyle(
                                              fontSize: 11.5,
                                              color: KijijiTokens
                                                  .inkSecondary,
                                            ),
                                          ),
                                        ],
                                      ),
                                    ),
                                    const SizedBox(width: 8),
                                    const KijijiStiftIcon(
                                      StiftIconId.send,
                                      size: 18,
                                      color:
                                          KijijiTokens.surfaceEspresso,
                                    ),
                                  ],
                                ),
                              ),
                            ),
                          ),
                        );
                      },
                    ),
                  ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(),
              style: TextButton.styleFrom(minimumSize: const Size(44, 44)),
              child: const Text('Close'),
            ),
          ],
        );
      },
    );

    if (!mounted || selectedPeer == null) {
      return;
    }

    final String? fiatAmountDisplay =
        (!_isSatsOnlyLocked && _completedFiatMinor != null && _completedFiatMinor! > 0)
            ? '${_formatFiatMinorForDisplay(_completedFiatMinor!)} ${widget.snapshot.fiatCurrency}'
            : null;
    final String dmPayload = formatDmPaymentRequest(
      amountSats: _completedSats,
      bolt11Invoice: invoice,
      fiatAmountDisplay: fiatAmountDisplay,
      note: _memoController.text.trim(),
    );

    final DmOperationResult sendRes = widget.facade.sendPrivateDm(
      recipientPubkey: selectedPeer.pubkey,
      content: dmPayload,
      protocol: 'nip17',
    );

    if (!mounted) return;

    if (!sendRes.success) {
      setState(() {
        _dmRequestError = sendRes.message;
        _dmRequestErrorTraceId = sendRes.traceId;
      });
      return;
    }

    widget.onStateChanged?.call();
    setState(() {
      _sentDmPeerPubkey = selectedPeer.pubkey;
      _sentDmPeerName = selectedPeer.displayName;
      _dmRequestError = null;
      _dmRequestErrorTraceId = null;
    });
  }

  @override
  Widget build(BuildContext context) {
    final bool isReceive = widget.mode == BitcoinAmountSheetMode.receive;
    final bool isDirectDmRequest =
        isReceive && widget.directDmRequestPeerPubkey != null;
    final bool isSendStep1 =
        widget.mode == BitcoinAmountSheetMode.send && _sendStep1PickingRecipient;
    final bool showPrimaryFooter = widget.snapshot.isWalletUnlocked &&
        _completedResult == null &&
        !_awaitingPin &&
        !isSendStep1 &&
        (!isReceive ||
            isDirectDmRequest ||
            (!_receiveOtherWaysOpen && _receiveAmountKeypadActive));

    return Focus(
      focusNode: _sheetFocus,
      autofocus: true,
      onKeyEvent: _handleHardwareKey,
      child: RoundedSheetFrame(
        key: const Key('bitcoin_amount_sheet'),
        headerContent: _buildModeHeaderPill(),
        closeButtonKey: const Key('amount_sheet_close_btn'),
        onClose: () => Navigator.of(context).pop(_completedResult),
        footer: showPrimaryFooter ? _buildPrimaryCtaFooter() : null,
        child: _buildBody(context),
      ),
    );
  }

  Widget _buildPrimaryCtaFooter() {
    final bool reducedMotion = MediaQuery.disableAnimationsOf(context);
    return SizedBox(
      height: 52,
      child: FilledButton(
        key: const Key('amount_sheet_primary_cta'),
        onPressed: _canSubmit ? () => _submitAction().ignore() : null,
        style: FilledButton.styleFrom(
          backgroundColor: KijijiTokens.accentBitcoin,
          foregroundColor: KijijiTokens.surfaceEspresso,
          disabledBackgroundColor: KijijiTokens.surfaceCappuccino,
          disabledForegroundColor: KijijiTokens.inkMuted,
          shape: const StadiumBorder(),
          textStyle: const TextStyle(
            fontSize: 15.5,
            fontWeight: FontWeight.w800,
            fontFeatures: KijijiTokens.tabularFigures,
          ),
        ),
        child: _isSendingPayment
            ? Semantics(
                liveRegion: true,
                child: Row(
                  key: const Key('amount_sheet_sending_indicator'),
                  mainAxisAlignment: MainAxisAlignment.center,
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    if (!reducedMotion) ...<Widget>[
                      const SizedBox(
                        width: 16,
                        height: 16,
                        child: CircularProgressIndicator(
                          strokeWidth: 2,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                      ),
                      const SizedBox(width: 8),
                    ],
                    Flexible(
                      child: Text(
                        AppStrings.t(_lang, 'sending_payment'),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                  ],
                ),
              )
            : Text(
                _primaryCtaLabel,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
      ),
    );
  }

  Widget _buildModeHeaderPill() {
    final bool isShopPos = widget.mode == BitcoinAmountSheetMode.shopPos;
    final Color bg = isShopPos
        ? KijijiTokens.surfaceSunGold
        : KijijiTokens.surfacePaper;
    final StiftIconId icon;
    final String label;
    if (widget.lockAmountToInvoice) {
      icon = StiftIconId.bolt;
      label = 'Pay $_effectiveRecipientDisplay';
    } else {
      switch (widget.mode) {
        case BitcoinAmountSheetMode.send:
          icon = StiftIconId.arrowUp;
          label = 'Send Bitcoin';
          break;
        case BitcoinAmountSheetMode.receive:
          icon = widget.directDmRequestPeerPubkey != null
              ? StiftIconId.bolt
              : StiftIconId.arrowDown;
          label = widget.directDmRequestPeerName != null &&
                  widget.directDmRequestPeerName!.trim().isNotEmpty
              ? 'Request from ${widget.directDmRequestPeerName!.trim()}'
              : 'Receive Bitcoin';
          break;
        case BitcoinAmountSheetMode.marketPay:
          icon = StiftIconId.marketStall;
          label = 'Pay $_effectiveRecipientDisplay';
          break;
        case BitcoinAmountSheetMode.profileZap:
          icon = StiftIconId.bolt;
          label = 'Pay $_effectiveRecipientDisplay';
          break;
        case BitcoinAmountSheetMode.shopPos:
          icon = StiftIconId.pos;
          label = 'Charge Customer · ${widget.snapshot.shopName}';
          break;
      }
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
            KijijiStiftIcon(
              icon,
              size: 16,
              color: KijijiTokens.surfaceEspresso,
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
                  color: KijijiTokens.inkPrimary,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildBody(BuildContext context) {
    // Wallet Backup Lock Guardrail (friendly plain-language gate)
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
      return _buildReceiveQrResultView(context, _completedResult!);
    }

    final bool isReceive = widget.mode == BitcoinAmountSheetMode.receive;
    final bool isDirectDmRequest =
        isReceive && widget.directDmRequestPeerPubkey != null;

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        // Non-Color-Dependent Wallet Network Badge strictly for non-mainnet modes (`Sprint M` M3 / `A-P0-7`)
        if (SparkNetworkBadge.shouldDisplay(
          widget.snapshot.walletBackendMode,
        )) ...<Widget>[
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: SparkNetworkBadge(
              key: const Key('amount_sheet_network_badge'),
              walletBackendMode: widget.snapshot.walletBackendMode,
              language: _lang,
            ),
          ),
          const SizedBox(height: 6),
        ],
        if (isReceive && !isDirectDmRequest && _receiveOtherWaysOpen)
          _buildReceiveOtherWaysView()
        else if (isReceive && !isDirectDmRequest && !_receiveAmountKeypadActive)
          _buildStaticLightningAddressView(context)
        else if (isReceive)
          Column(
            key: const Key('receive_amount_keypad_view'),
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              if (!isDirectDmRequest) ...<Widget>[
                Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: TextButton.icon(
                    key: const Key('receive_back_to_static_btn'),
                    onPressed: () {
                      setState(() {
                        _receiveAmountKeypadActive = false;
                        _errorMessage = null;
                        _errorTraceId = null;
                      });
                    },
                    style: TextButton.styleFrom(
                      minimumSize: const Size(44, 44),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 8,
                      ),
                      foregroundColor: KijijiTokens.inkPrimary,
                    ),
                    icon: const KijijiStiftIcon(StiftIconId.arrowLeft, size: 17),
                    label: Text(
                      AppStrings.t(_lang, 'receive_back_to_instant'),
                      style: const TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 4),
              ],
              _buildKeypadInputFlow(context),
            ],
          )
        else if (widget.mode == BitcoinAmountSheetMode.send &&
            _sendStep1PickingRecipient) ...<Widget>[
          if (_isOutagePaused) ...<Widget>[
            Semantics(
              liveRegion: true,
              child: Container(
                key: const Key('amount_sheet_outage_notice'),
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: KijijiTokens.statusCautionTint,
                  borderRadius: BorderRadius.circular(14),
                ),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    const KijijiStiftIcon(
                      StiftIconId.cloudOff,
                      size: 18,
                      color: KijijiTokens.statusCaution,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        AppStrings.t(_lang, 'wallet_outage_body'),
                        style: const TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w700,
                          height: 1.35,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 10),
          ],
          _buildSendStep1RecipientPicker(context),
        ]
        else if (widget.mode == BitcoinAmountSheetMode.send)
          KeyedSubtree(
            key: const Key('send_step2_amount_flow'),
            child: _buildKeypadInputFlow(context),
          )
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
        color: KijijiTokens.surfaceSunGold,
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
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
              color: KijijiTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 8),
          const Text(
            'Write down your 12 recovery words and pass the quick 3-word check to send and receive Bitcoin.',
            textAlign: TextAlign.center,
            style: TextStyle(
              fontSize: 13.5,
              height: 1.4,
              color: KijijiTokens.inkSecondary,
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

  Widget _buildReceiveOtherWaysView() {
    final bool isOnChain = _receiveTab != _ReceiveRailTab.spark;
    if (isOnChain) {
      _ensureOnChainReceiveAddressLoaded();
    } else {
      _ensureSparkReceiveAddressLoaded();
    }

    return Column(
      key: const Key('receive_other_ways_view'),
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: TextButton.icon(
            key: const Key('receive_back_to_instant_btn'),
            onPressed: () {
              setState(() {
                _receiveOtherWaysOpen = false;
                _receiveTab = _ReceiveRailTab.lightning;
              });
            },
            style: TextButton.styleFrom(
              minimumSize: const Size(44, 44),
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 8),
              foregroundColor: KijijiTokens.inkPrimary,
            ),
            icon: const KijijiStiftIcon(StiftIconId.arrowLeft, size: 17),
            label: Text(
              AppStrings.t(_lang, 'receive_back_to_instant'),
              style: const TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w800,
              ),
            ),
          ),
        ),
        const SizedBox(height: 6),
        Container(
          padding: const EdgeInsets.all(3),
          decoration: BoxDecoration(
            color: KijijiTokens.surfacePaper,
            borderRadius: BorderRadius.circular(999),
          ),
          child: Row(
            children: <Widget>[
              _buildSegmentPill(
                key: const Key('receive_mode_onchain_btn'),
                label: AppStrings.t(_lang, 'receive_other_onchain_label'),
                selected: isOnChain,
                onTap: () {
                  setState(() {
                    _receiveTab = _ReceiveRailTab.onChain;
                    _ensureOnChainReceiveAddressLoaded();
                  });
                },
              ),
              _buildSegmentPill(
                key: const Key('receive_mode_spark_btn'),
                label: AppStrings.t(_lang, 'receive_other_spark_label'),
                selected: !isOnChain,
                onTap: () {
                  setState(() {
                    _receiveTab = _ReceiveRailTab.spark;
                    _ensureSparkReceiveAddressLoaded();
                  });
                },
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        if (isOnChain) _buildOnChainAddressView() else _buildSparkAddressView(),
      ],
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
            ? KijijiTokens.surfaceEspresso
            : Colors.transparent,
        borderRadius: BorderRadius.circular(999),
        child: InkWell(
          key: key,
          onTap: onTap,
          borderRadius: BorderRadius.circular(999),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 44),
            child: Center(
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 8),
                child: Text(
                  label,
                  textAlign: TextAlign.center,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w800,
                    color: selected
                        ? const Color(0xFFFFFFFF)
                        : KijijiTokens.inkSecondary,
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  UserProfileModel? _safeOwnPersonalProfile() {
    try {
      return widget.facade.loadOwnProfile(isShop: _isShopSlotActive);
    } on StateError {
      return null;
    }
  }

  Widget _buildStaticLightningAddressView(BuildContext context) {
    final UserProfileModel? ownProfile = _safeOwnPersonalProfile();
    final bool isExternalOverride =
        ownProfile?.lud16State == Lud16States.activeByoOverride;
    final String externalLud16 = (ownProfile?.lud16 ?? '').trim().toLowerCase();
    // Sprint O Q5: Wallet Receive ALWAYS targets the built-in Kijiji Wallet
    // (`permanentLud16` when an external BYO override is active for public profile/zaps!).
    final String builtInLud16 =
        resolveBuiltInKijijiWalletAddress(ownProfile) ?? '';
    final bool hasBuiltInLud16 = builtInLud16.isNotEmpty;
    final double screenH = MediaQuery.sizeOf(context).height;
    final double qrSize = screenH < 660 ? 148.0 : 168.0;

    return Column(
      key: const Key('receive_static_ln_view'),
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Center(
          child: Container(
            key: const Key('receive_instant_pill'),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 5),
            decoration: BoxDecoration(
              color: KijijiTokens.statusPositiveTint,
              borderRadius: BorderRadius.circular(999),
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.bolt,
                  size: 14,
                  color: KijijiTokens.statusPositiveInk,
                ),
                const SizedBox(width: 5),
                Text(
                  AppStrings.t(_lang, 'receive_instant_label'),
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.statusPositiveInk,
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 10),
        // Sprint O Q5 clarity note when user has an active external override on public profile/zaps
        if (isExternalOverride && externalLud16.isNotEmpty) ...<Widget>[
          Container(
            key: const Key('receive_external_destination_banner'),
            margin: const EdgeInsets.only(bottom: 10),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
            decoration: BoxDecoration(
              color: KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Padding(
                  padding: EdgeInsets.only(top: 1),
                  child: KijijiStiftIcon(
                    StiftIconId.info,
                    size: 15,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    AppStrings.t(_lang, 'wallet_external_lud16_note_v2')
                        .replaceAll('{external}', externalLud16),
                    style: const TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w600,
                      height: 1.35,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
        Center(
          child: Container(
            key: const Key('receive_static_qr_card'),
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: KijijiTokens.qrQuietZoneBackground,
              borderRadius: BorderRadius.circular(20),
              boxShadow: KijijiTokens.cardShadow,
            ),
            child: hasBuiltInLud16
                ? QrCodeView(
                    data: 'lightning:$builtInLud16',
                    size: qrSize,
                    semanticLabel: 'Kijiji Wallet Lightning Address QR code',
                  )
                : SizedBox(
                    width: qrSize + 24,
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        const KijijiStiftIcon(
                          StiftIconId.bolt,
                          size: 32,
                          color: KijijiTokens.accentBitcoinInk,
                        ),
                        const SizedBox(height: 8),
                        Text(
                          AppStrings.t(_lang, 'receive_setup_address_hint')
                              .replaceAll(
                            '{domain}',
                            widget.snapshot.platformLnurlDomain,
                          ),
                          textAlign: TextAlign.center,
                          style: const TextStyle(
                            fontSize: 12,
                            height: 1.4,
                            color: KijijiTokens.inkSecondary,
                          ),
                        ),
                        if (widget.onOpenProfiles != null) ...<Widget>[
                          const SizedBox(height: 10),
                          TextButton(
                            key: const Key('receive_setup_address_btn'),
                            onPressed: () {
                              Navigator.of(context).pop();
                              widget.onOpenProfiles?.call();
                            },
                            style: TextButton.styleFrom(
                              minimumSize: const Size(44, 44),
                            ),
                            child: Text(
                              AppStrings.t(
                                _lang,
                                'receive_setup_kijiji_address_cta',
                              ).replaceAll(
                                '{domain}',
                                widget.snapshot.platformLnurlDomain,
                              ),
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
          ),
        ),
        if (hasBuiltInLud16) ...<Widget>[
          const SizedBox(height: 10),
          const Text(
            'Scan to pay any amount',
            textAlign: TextAlign.center,
            style: TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w700,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 10),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 11),
            decoration: BoxDecoration(
              color: KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.bolt,
                  size: 18,
                  color: KijijiTokens.accentBitcoinInk,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      builtInLud16,
                      key: const Key('receive_own_lud16_text'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w800,
                        fontFamily: 'monospace',
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 14),
        Row(
          children: <Widget>[
            Expanded(
              child: OutlinedButton.icon(
                key: const Key('receive_copy_lud16_btn'),
                onPressed: hasBuiltInLud16
                    ? () {
                        Clipboard.setData(ClipboardData(text: builtInLud16))
                            .ignore();
                        setState(() => _copiedLud16 = true);
                      }
                    : null,
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(44, 48),
                  padding: const EdgeInsets.symmetric(horizontal: 10),
                  shape: const StadiumBorder(),
                ),
                icon: KijijiStiftIcon(
                  _copiedLud16 ? StiftIconId.check : StiftIconId.copy,
                  size: 17,
                ),
                label: Text(
                  AppStrings.t(
                    _lang,
                    _copiedLud16 ? 'quick_pay_copied' : 'quick_pay_copy_address',
                  ),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: FilledButton.icon(
                key: const Key('receive_set_amount_btn'),
                onPressed: () {
                  setState(() {
                    _receiveAmountKeypadActive = true;
                    _errorMessage = null;
                    _errorTraceId = null;
                  });
                },
                style: FilledButton.styleFrom(
                  backgroundColor: KijijiTokens.surfaceEspresso,
                  foregroundColor: const Color(0xFFFFFFFF),
                  minimumSize: const Size(44, 48),
                  padding: const EdgeInsets.symmetric(horizontal: 10),
                  shape: const StadiumBorder(),
                  textStyle: const TextStyle(
                    fontSize: 13.5,
                    fontWeight: FontWeight.w800,
                  ),
                ),
                icon: const KijijiStiftIcon(
                  StiftIconId.dialpad,
                  size: 17,
                  color: Color(0xFFFFFFFF),
                ),
                label: Text(
                  AppStrings.t(_lang, 'quick_pay_set_amount'),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 8),
        Center(
          child: TextButton(
            key: const Key('receive_other_ways_btn'),
            onPressed: () {
              setState(() {
                _receiveOtherWaysOpen = true;
                _receiveTab = _ReceiveRailTab.onChain;
                _ensureOnChainReceiveAddressLoaded();
              });
            },
            style: TextButton.styleFrom(
              minimumSize: const Size(44, 44),
              foregroundColor: KijijiTokens.inkSecondary,
            ),
            child: Text(
              AppStrings.t(_lang, 'receive_other_ways_btn'),
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildSparkAddressView() {
    _ensureSparkReceiveAddressLoaded();
    final String? activeAddr =
        (_resolvedSparkAddress != null &&
                _resolvedSparkAddress!.trim().isNotEmpty)
            ? _resolvedSparkAddress!.trim()
            : null;
    if (activeAddr == null) {
      final String errorText =
          (_sparkAddressError != null && _sparkAddressError!.trim().isNotEmpty)
              ? _sparkAddressError!.trim()
              : AppStrings.t(_lang, 'receive_spark_unavailable');
      return Column(
        key: const Key('receive_spark_view'),
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Text(
            AppStrings.t(_lang, 'receive_spark_title'),
            textAlign: TextAlign.center,
            style: const TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 12),
          Container(
            key: const Key('receive_spark_error_card'),
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: KijijiTokens.statusCautionTint,
              borderRadius: BorderRadius.circular(18),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                const Row(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: <Widget>[
                    KijijiStiftIcon(
                      StiftIconId.warning,
                      size: 20,
                      color: KijijiTokens.statusCaution,
                    ),
                    SizedBox(width: 8),
                    Flexible(
                      child: Text(
                        'Address Unavailable',
                        style: TextStyle(
                          fontSize: 14,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  errorText,
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    fontSize: 13,
                    height: 1.4,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
              ],
            ),
          ),
        ],
      );
    }
    final String chunked = widget.facade.formatL1AddressChunks(activeAddr);
    return Column(
      key: const Key('receive_spark_view'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Text(
          AppStrings.t(_lang, 'receive_spark_title'),
          textAlign: TextAlign.center,
          style: const TextStyle(
            fontSize: 16,
            fontWeight: FontWeight.w800,
            color: KijijiTokens.inkPrimary,
          ),
        ),
        const SizedBox(height: 12),
        Center(
          child: Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: KijijiTokens.qrQuietZoneBackground,
              borderRadius: BorderRadius.circular(20),
              boxShadow: KijijiTokens.cardShadow,
            ),
            child: QrCodeView(
              data: activeAddr,
              size: 148,
              semanticLabel: 'Spark receive address QR code',
            ),
          ),
        ),
        const SizedBox(height: 14),
        Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: KijijiTokens.surfacePaper,
            borderRadius: BorderRadius.circular(14),
          ),
          child: Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              chunked,
              key: const Key('chunked_spark_address_ltr'),
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontFamily: 'monospace',
                fontSize: 13,
                fontWeight: FontWeight.w700,
                height: 1.45,
                color: KijijiTokens.inkPrimary,
              ),
            ),
          ),
        ),
        const SizedBox(height: 8),
        Text(
          AppStrings.t(_lang, 'receive_spark_fee_note'),
          key: const Key('receive_spark_fee_note'),
          textAlign: TextAlign.center,
          style: const TextStyle(
            fontSize: 12,
            color: KijijiTokens.inkSecondary,
          ),
        ),
        const SizedBox(height: 14),
        FilledButton.icon(
          key: const Key('copy_spark_address_btn'),
          onPressed: () {
            Clipboard.setData(ClipboardData(text: activeAddr)).ignore();
            setState(() => _copiedSparkAddress = true);
          },
          style: FilledButton.styleFrom(
            minimumSize: const Size(double.infinity, 48),
          ),
          icon: KijijiStiftIcon(
            _copiedSparkAddress ? StiftIconId.check : StiftIconId.copy,
            size: 18,
          ),
          label: Text(
            AppStrings.t(
              _lang,
              _copiedSparkAddress
                  ? 'spark_address_copied'
                  : 'copy_spark_address',
            ),
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
        ),
      ],
    );
  }

  Widget _buildOnChainAddressView() {
    _ensureOnChainReceiveAddressLoaded();
    final String? activeAddr =
        (_resolvedOnChainAddress != null &&
                _resolvedOnChainAddress!.trim().isNotEmpty)
            ? _resolvedOnChainAddress!.trim()
            : null;
    if (activeAddr == null) {
      final String errorText =
          (_onChainAddressError != null &&
                  _onChainAddressError!.trim().isNotEmpty)
              ? _onChainAddressError!.trim()
              : 'Bitcoin receive address unavailable until live wallet connects.';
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
              color: KijijiTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 12),
          Container(
            key: const Key('receive_onchain_error_card'),
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: KijijiTokens.statusCautionTint,
              borderRadius: BorderRadius.circular(18),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                const Row(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: <Widget>[
                    KijijiStiftIcon(
                      StiftIconId.warning,
                      size: 20,
                      color: KijijiTokens.statusCaution,
                    ),
                    SizedBox(width: 8),
                    Flexible(
                      child: Text(
                        'Address Unavailable',
                        style: TextStyle(
                          fontSize: 14,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  errorText,
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    fontSize: 13,
                    height: 1.4,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
              ],
            ),
          ),
        ],
      );
    }
    final String chunked =
        widget.facade.formatL1AddressChunks(activeAddr);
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
            color: KijijiTokens.inkPrimary,
          ),
        ),
        const SizedBox(height: 12),
        Center(
          child: Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: KijijiTokens.qrQuietZoneBackground,
              borderRadius: BorderRadius.circular(20),
              boxShadow: KijijiTokens.cardShadow,
            ),
            child: QrCodeView(
              data: 'BITCOIN:${activeAddr.toUpperCase()}',
              size: 148,
              semanticLabel: 'Bitcoin On-Chain address QR code',
            ),
          ),
        ),
        const SizedBox(height: 14),
        Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: KijijiTokens.surfacePaper,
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
                color: KijijiTokens.inkPrimary,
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
            color: KijijiTokens.inkSecondary,
          ),
        ),
        const SizedBox(height: 14),
        FilledButton.icon(
          key: const Key('copy_onchain_address_btn'),
          onPressed: () {
            Clipboard.setData(
              ClipboardData(text: activeAddr),
            ).ignore();
            setState(() => _copiedPrimary = true);
          },
          style: FilledButton.styleFrom(
            minimumSize: const Size(double.infinity, 48),
          ),
          icon: KijijiStiftIcon(
            _copiedPrimary ? StiftIconId.check : StiftIconId.copy,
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
    final bool compactSendLayout =
        (_isShopSlotActive && _isSendLike) || _showRecipientEditor;
    final double keyHeight = (screenH < 680 || compactSendLayout) ? 44.0 : 48.0;

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        // Honest Amber SSP Outage Guidance (`DC-FC3-02`)
        if (_isOutagePaused) ...<Widget>[
          Semantics(
            liveRegion: true,
            child: Container(
              key: const Key('amount_sheet_outage_notice'),
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: KijijiTokens.statusCautionTint,
                borderRadius: BorderRadius.circular(14),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  const KijijiStiftIcon(
                    StiftIconId.cloudOff,
                    size: 18,
                    color: KijijiTokens.statusCaution,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          AppStrings.t(_lang, 'wallet_outage_title'),
                          style: const TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.statusCaution,
                          ),
                        ),
                        const SizedBox(height: 3),
                        Text(
                          AppStrings.t(_lang, 'wallet_outage_body'),
                          style: const TextStyle(
                            fontSize: 12,
                            height: 1.35,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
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
              color: KijijiTokens.statusCautionTint,
              borderRadius: BorderRadius.circular(12),
            ),
            child: const Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                KijijiStiftIcon(
                  StiftIconId.userShield,
                  size: 16,
                  color: KijijiTokens.statusCaution,
                ),
                SizedBox(width: 8),
                Expanded(
                  child: Text(
                    '72-Hour Safety Notice: This shop changed its payment address recently. Double-check with the shop owner before paying.',
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w600,
                      color: KijijiTokens.statusCaution,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 8),
        ],

        // Unmistakable Shop Wallet Outbound Confirmation Banner & Checkbox (`ARCH-M2S3-001` §4.1)
        if (_isShopSlotActive && _isSendLike) ...<Widget>[
          Container(
            key: const Key('send_shop_wallet_confirm_banner'),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceSunGold,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    const KijijiStiftIcon(
                      StiftIconId.marketStall,
                      size: 18,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        'Paying from Shop Wallet (${widget.snapshot.shopName})',
                        style: const TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                InkWell(
                  key: const Key('send_shop_wallet_confirm_checkbox'),
                  onTap: () => setState(
                    () => _confirmedShopWallet = !_confirmedShopWallet,
                  ),
                  borderRadius: BorderRadius.circular(8),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(vertical: 4),
                    child: Row(
                      children: <Widget>[
                        KijijiStiftIcon(
                          _confirmedShopWallet
                              ? StiftIconId.checkCircle
                              : StiftIconId.radioOff,
                          size: 18,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                        const SizedBox(width: 8),
                        const Expanded(
                          child: Text(
                            'I confirm spending from Shop Wallet (requires Shop PIN)',
                            style: TextStyle(
                              fontSize: 11.5,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.surfaceEspresso,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 8),
        ],

        // Locked invoice confirmation header when paying an incoming DM request or embedded BOLT11
        if (_isAmountLocked) ...<Widget>[
          Container(
            key: const Key('amount_sheet_locked_invoice_banner'),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            decoration: BoxDecoration(
              color: KijijiTokens.statusPositiveTint,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Row(
              children: <Widget>[
                const KijijiStiftIcon(
                  StiftIconId.verified,
                  size: 16,
                  color: KijijiTokens.statusPositive,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    'Amount locked from invoice · ${formatGroupedInt(_currentAmountSats)} sats',
                    style: const TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.statusPositive,
                      fontFeatures: KijijiTokens.tabularFigures,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 8),
        ],

        // Giant centered LTR tabular primary amount + live conversion + 1-tap swap
        if (!_awaitingPin) ...<Widget>[
        Padding(
          padding: EdgeInsets.symmetric(vertical: compactSendLayout ? 1 : 4),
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
                    style: TextStyle(
                      fontSize: compactSendLayout ? 28 : 36,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                      letterSpacing: -0.6,
                      fontFeatures: KijijiTokens.tabularFigures,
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
                        color: KijijiTokens.surfacePaper,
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
                            color: KijijiTokens.inkSecondary,
                            fontFeatures: KijijiTokens.tabularFigures,
                          ),
                        ),
                      ),
                    ),
                  const SizedBox(width: 8),
                  Material(
                    color: _isSatsOnlyLocked
                        ? KijijiTokens.surfacePaper
                            .withValues(alpha: 0.55)
                        : KijijiTokens.surfacePaper,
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
                          child: KijijiStiftIcon(
                            StiftIconId.swap,
                            size: 20,
                            color: _isSatsOnlyLocked
                                ? KijijiTokens.inkMuted
                                : KijijiTokens.surfaceEspresso,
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
                    color: KijijiTokens.statusCautionTint,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: const Text(
                    'Exchange rate is over 1 hour old',
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.statusCaution,
                    ),
                  ),
                ),
              ] else if (_isSatsOnlyLocked &&
                  !widget.snapshot.fiatDisplaySuppressedByUser) ...<Widget>[
                const SizedBox(height: 6),
                Container(
                  key: const Key('amount_sheet_sats_only_pill'),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 10,
                    vertical: 4,
                  ),
                  decoration: BoxDecoration(
                    color: KijijiTokens.statusCautionTint,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: const Text(
                    'Sats-only safety mode (rate > 24h old)',
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.statusCaution,
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),

        // Recipient selector (editable only in unlocked `send` mode) + compact `+ Note` dialog chip
        const SizedBox(height: 6),
        _buildRecipientAndNoteRow(context),
        ],

        // Target-bound single-use 72-hour payout change confirmation card (`SEC-P4S6-SPEC-04`)
        if (_pendingConfirmTargetSha256 != null) ...<Widget>[
          const SizedBox(height: 8),
          Container(
            key: const Key('amount_sheet_payout_change_confirm_card'),
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: KijijiTokens.statusCautionTint,
              borderRadius: BorderRadius.circular(14),
              border: Border.all(
                color: KijijiTokens.statusCaution.withValues(alpha: 0.4),
              ),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                const Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    KijijiStiftIcon(
                      StiftIconId.shieldAlert,
                      size: 18,
                      color: KijijiTokens.statusCaution,
                    ),
                    SizedBox(width: 8),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            'Payment address changed recently',
                            style: TextStyle(
                              fontSize: 13,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.statusCaution,
                            ),
                          ),
                          SizedBox(height: 4),
                          Text(
                            'This shop\'s payment address changed within the last 72 hours. Verify directly with the recipient before sending Bitcoin.',
                            style: TextStyle(
                              fontSize: 12,
                              height: 1.35,
                              color: KijijiTokens.inkPrimary,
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
                      child: OutlinedButton(
                        key: const Key('amount_sheet_cancel_payout_change_btn'),
                        onPressed: () {
                          setState(() {
                            _clearPendingPayoutConfirmation();
                          });
                        },
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(44, 44),
                          padding: const EdgeInsets.symmetric(horizontal: 10),
                        ),
                        child: const Text(
                          'Cancel',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: FilledButton(
                        key: const Key('amount_sheet_confirm_payout_change_btn'),
                        onPressed: () {
                          final String? pendingHash =
                              _pendingConfirmTargetSha256;
                          if (pendingHash == null) return;
                          _confirmedTargetSha256 = pendingHash;
                          _pendingConfirmTargetSha256 = null;
                          _submitAction().ignore();
                        },
                        style: FilledButton.styleFrom(
                          backgroundColor: KijijiTokens.statusCaution,
                          foregroundColor: const Color(0xFFFFFFFF),
                          minimumSize: const Size(44, 44),
                          padding: const EdgeInsets.symmetric(horizontal: 10),
                        ),
                        child: const Text(
                          'Confirm & Pay',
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

        // Inline Spend PIN Unlock Card (protected by per-screen FLAG_SECURE!)
        if (_awaitingPin) ...<Widget>[
          const SizedBox(height: 10),
          _buildSpendPinUnlockCard(),
        ],

        // Inline error banner (never clears entered amount!)
        if (_errorMessage != null) ...<Widget>[
          const SizedBox(height: 8),
          Semantics(
            liveRegion: true,
            child: Container(
              key: const Key('amount_sheet_error_banner'),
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
                      fontSize: 12.5,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.statusDanger,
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
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ],

        if (!_isAmountLocked && !_awaitingPin) ...<Widget>[
          const SizedBox(height: 8),
          // Built-in spacious 3×4 numeric keypad (zero OS keyboard pop!)
          _buildNumericKeypad(keyHeight: keyHeight),
        ],

        // Pre-Broadcast Fee Summary Card (`DC-FC3-03`) — positioned cleanly below keypad & above pinned CTA
        if (_isSendLike &&
            !_isOutagePaused &&
            !_awaitingPin &&
            (_isLoadingQuote ||
                _activeQuote != null ||
                _quoteErrorMessage != null)) ...<Widget>[
          const SizedBox(height: 8),
          _buildFeeSummarySection(),
        ],

        // Shop POS Countertop 2nd-Screen bar (always accessible from Shop POS!)
        if (widget.mode == BitcoinAmountSheetMode.shopPos) ...<Widget>[
          const SizedBox(height: 10),
          _buildCustomerDisplayStrip(),
        ],
      ],
    );
  }

  Widget _buildFeeSummarySection() {
    final bool reduceMotion = MediaQuery.disableAnimationsOf(context);
    if (_isLoadingQuote) {
      return BorderlessCard(
        key: const Key('amount_sheet_fee_summary_loading'),
        color: KijijiTokens.surfacePaper,
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        child: Row(
          children: <Widget>[
            if (reduceMotion)
              const KijijiStiftIcon(
                StiftIconId.clock,
                size: 16,
                color: KijijiTokens.inkSecondary,
              )
            else
              const SizedBox(
                width: 15,
                height: 15,
                child: CircularProgressIndicator(
                  strokeWidth: 2,
                  color: KijijiTokens.surfaceEspresso,
                ),
              ),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                AppStrings.t(_lang, 'estimating_network_fee'),
                style: const TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
            ),
          ],
        ),
      );
    }

    if (_quoteErrorMessage != null) {
      return Semantics(
        liveRegion: true,
        child: Container(
          key: const Key('amount_sheet_quote_error_banner'),
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: KijijiTokens.statusDangerTint,
            borderRadius: BorderRadius.circular(12),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                _quoteErrorMessage!,
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.statusDanger,
                ),
              ),
              if (_quoteErrorTraceId != null &&
                  _quoteErrorTraceId!.isNotEmpty) ...<Widget>[
                const SizedBox(height: 3),
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    'trace_id: $_quoteErrorTraceId',
                    key: const Key('amount_sheet_quote_error_trace_id'),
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
      );
    }

    final PaymentQuoteModel? quote = _activeQuote;
    if (quote == null) return const SizedBox.shrink();

    final bool isOnChain = quote.isOnChainL1;
    final StiftIconId railIcon =
        isOnChain ? StiftIconId.bitcoin : StiftIconId.bolt;
    final Color railBg = isOnChain
        ? KijijiTokens.surfaceSunGold
        : KijijiTokens.statusPositiveTint;
    final Color railFg = isOnChain
        ? KijijiTokens.surfaceEspresso
        : KijijiTokens.statusPositiveInk;
    // Sprint O Pillar 5: Zero-jargon human fee label on Send confirmation card
    final String railLabel = isOnChain
        ? AppStrings.t(_lang, 'fee_onchain_with_fee').replaceAll(
            '{sats}',
            formatGroupedInt(quote.estimatedFeeSats),
          )
        : (quote.estimatedFeeSats <= 0
            ? AppStrings.t(_lang, 'fee_instant_free')
            : AppStrings.t(_lang, 'fee_instant_with_fee').replaceAll(
                '{sats}',
                formatGroupedInt(quote.estimatedFeeSats),
              ));

    String formatWithOptionalFiat(int sats) {
      final String satsText = '${formatGroupedInt(sats)} sats';
      if (_isSatsOnlyLocked) return satsText;
      final int fiatMinor = _satsToFiatMinor(sats);
      if (fiatMinor <= 0) return satsText;
      return '$satsText (≈ ${_formatFiatMinorForDisplay(fiatMinor)} ${widget.snapshot.fiatCurrency})';
    }

    return BorderlessCard(
      key: const Key('amount_sheet_fee_summary_card'),
      color: KijijiTokens.surfacePaper,
      padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 9),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: <Widget>[
              Flexible(
                child: Container(
                  key: const Key('fee_summary_rail_badge'),
                  padding:
                      const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                  decoration: BoxDecoration(
                    color: railBg,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      KijijiStiftIcon(railIcon, size: 13, color: railFg),
                      const SizedBox(width: 4),
                      Flexible(
                        child: Text(
                          railLabel,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 11.5,
                            fontWeight: FontWeight.w800,
                            color: railFg,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              if (quote.dustExitWarning) ...<Widget>[
                const SizedBox(width: 8),
                Container(
                  key: const Key('fee_summary_high_fee_pill'),
                  padding:
                      const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                  decoration: BoxDecoration(
                    color: KijijiTokens.statusCautionTint,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.warning,
                        size: 12,
                        color: KijijiTokens.statusCaution,
                      ),
                      const SizedBox(width: 4),
                      Directionality(
                        textDirection: TextDirection.ltr,
                        child: Text(
                          '${quote.feeRatioPercent.toStringAsFixed(1)}%',
                          style: const TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.statusCaution,
                            fontFeatures: KijijiTokens.tabularFigures,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ],
          ),
          const SizedBox(height: 6),
          _buildFeeSummaryRow(
            label: AppStrings.t(_lang, 'fee_summary_amount'),
            value: formatWithOptionalFiat(quote.amountSats),
            valueKey: const Key('fee_summary_amount_value'),
          ),
          const SizedBox(height: 3),
          _buildFeeSummaryRow(
            label: AppStrings.t(
              _lang,
              quote.feeIsUpperBoundEstimate
                  ? 'fee_summary_network_fee_max'
                  : 'fee_summary_network_fee',
            ),
            value: formatWithOptionalFiat(quote.estimatedFeeSats),
            valueKey: const Key('fee_summary_fee_value'),
          ),
          if (quote.feeIsUpperBoundEstimate) ...<Widget>[
            const SizedBox(height: 2),
            Text(
              AppStrings.t(_lang, 'fee_summary_upper_bound_note'),
              key: const Key('fee_summary_upper_bound_note'),
              style: const TextStyle(
                fontSize: 11,
                color: KijijiTokens.inkMuted,
              ),
            ),
          ],
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 5),
            child: Divider(height: 1),
          ),
          _buildFeeSummaryRow(
            label: AppStrings.t(_lang, 'fee_summary_total'),
            value: formatWithOptionalFiat(quote.totalSats),
            valueKey: const Key('fee_summary_total_value'),
            bold: true,
          ),
          const SizedBox(height: 4),
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              const Padding(
                padding: EdgeInsets.only(top: 1),
                child: KijijiStiftIcon(
                  StiftIconId.shield,
                  size: 13,
                  color: KijijiTokens.statusPositiveInk,
                ),
              ),
              const SizedBox(width: 5),
              Expanded(
                child: Text(
                  AppStrings.t(_lang, 'fee_summary_cap_protection').replaceAll(
                    '{cap}',
                    formatGroupedInt(quote.recommendedMaxFeeSats),
                  ),
                  key: const Key('fee_summary_cap_caption'),
                  style: const TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.inkSecondary,
                    fontFeatures: KijijiTokens.tabularFigures,
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildFeeSummaryRow({
    required String label,
    required String value,
    required Key valueKey,
    bool bold = false,
  }) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.baseline,
      textBaseline: TextBaseline.alphabetic,
      children: <Widget>[
        Expanded(
          child: Text(
            label,
            style: TextStyle(
              fontSize: bold ? 12.5 : 12,
              fontWeight: bold ? FontWeight.w800 : FontWeight.w600,
              color: bold ? KijijiTokens.inkPrimary : KijijiTokens.inkSecondary,
            ),
          ),
        ),
        const SizedBox(width: 8),
        Flexible(
          child: Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              value,
              key: valueKey,
              textAlign: TextAlign.end,
              style: TextStyle(
                fontSize: bold ? 12.5 : 12,
                fontWeight: bold ? FontWeight.w800 : FontWeight.w700,
                color: KijijiTokens.inkPrimary,
                fontFeatures: KijijiTokens.tabularFigures,
              ),
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildMiniAvatar(
    String displayName,
    UserProfileModel? profile, {
    double size = 38,
  }) {
    final String initial = displayName.trim().isNotEmpty
        ? displayName.trim().substring(0, 1).toUpperCase()
        : '?';
    final Widget fallback = Center(
      child: Text(
        initial,
        style: TextStyle(
          fontSize: size * 0.42,
          fontWeight: FontWeight.w800,
          color: KijijiTokens.surfaceEspresso,
        ),
      ),
    );
    Widget core = fallback;
    if (profile != null) {
      if (profile.pictureBytes != null) {
        core = Image.memory(
          profile.pictureBytes!,
          width: size,
          height: size,
          fit: BoxFit.cover,
          gaplessPlayback: true,
        );
      } else if (profile.pictureAssetPath != null &&
          profile.pictureAssetPath!.trim().isNotEmpty) {
        core = Image.asset(
          profile.pictureAssetPath!,
          width: size,
          height: size,
          fit: BoxFit.cover,
          errorBuilder: (_, __, ___) => fallback,
        );
      } else if ((profile.pictureUrl ?? '').trim().isNotEmpty) {
        final bool allowPublic = profile.syncProfileToPublicNostr ||
            widget.facade.showInternationalImages;
        core = KijijiBlossomImage(
          facade: widget.facade,
          imageUrl: profile.pictureUrl!.trim(),
          allowPublicHttps: allowPublic,
          allowedBlossomOriginUrl: widget.facade.activeBlossomOriginUrl,
          privateCommunityHosts: widget.facade.privateCommunityHosts,
          width: size,
          height: size,
          fit: BoxFit.cover,
          fallbackBuilder: (_) => fallback,
        );
      }
    }
    return ClipOval(
      child: Container(
        width: size,
        height: size,
        color: KijijiTokens.surfaceSunGold,
        child: core,
      ),
    );
  }

  /// Sprint O Pillar 5 — Step 1 ("Who are you paying?"):
  /// Search/paste input + Paste/Scan QR + automatic Clipboard Suggestion Card +
  /// unified zero-friction Community Members & Contacts directory + Add external contact.
  Widget _buildSendStep1RecipientPicker(BuildContext context) {
    final String query = _recipientController.text.trim();
    final String lowerQuery = query.toLowerCase();
    final SmartSendClassificationResult? cls = _smartSendClassification;
    final bool canContinueTypedTarget =
        query.isNotEmpty && cls != null && cls.isValid;

    final UserProfileModel? ownProfile = _safeOwnPersonalProfile();
    final String? ownPk = ownProfile?.pubkey.trim().toLowerCase();
    final List<UserProfileModel> knownProfiles =
        widget.facade.loadKnownProfiles();
    final List<WalletContactItem> savedContacts =
        widget.facade.loadWalletContacts();

    // Build unified deduplicated directory (community members + saved external contacts)
    final List<({
      String keyId,
      String displayName,
      String subtitle,
      String target,
      String? roleBadge,
      UserProfileModel? profile,
      WalletContactItem? contact,
    })> directory = <({
      String keyId,
      String displayName,
      String subtitle,
      String target,
      String? roleBadge,
      UserProfileModel? profile,
      WalletContactItem? contact,
    })>[];
    final Set<String> seenTargets = <String>{};
    final Set<String> seenPubkeys = <String>{};

    for (final UserProfileModel p in knownProfiles) {
      final String pk = p.pubkey.trim().toLowerCase();
      if (ownPk != null && pk == ownPk) continue;
      final String addr = (p.lud16 ?? p.permanentLud16 ?? '').trim();
      if (addr.isEmpty) continue;
      final String lowerAddr = addr.toLowerCase();
      if (seenTargets.contains(lowerAddr) ||
          (pk.isNotEmpty && seenPubkeys.contains(pk))) {
        continue;
      }
      final String name = p.displayName.trim().isNotEmpty
          ? p.displayName.trim()
          : formatCompactWalletAddress(addr);
      if (lowerQuery.isNotEmpty &&
          !name.toLowerCase().contains(lowerQuery) &&
          !lowerAddr.contains(lowerQuery) &&
          !(p.handle ?? '').toLowerCase().contains(lowerQuery)) {
        continue;
      }
      seenTargets.add(lowerAddr);
      if (pk.isNotEmpty) seenPubkeys.add(pk);
      directory.add((
        keyId: pk.isNotEmpty ? pk : lowerAddr,
        displayName: name,
        subtitle: formatCompactWalletAddress(addr),
        target: addr,
        roleBadge: p.isVerifiedMerchant ? 'Merchant' : null,
        profile: p,
        contact: null,
      ));
    }

    for (final WalletContactItem c in savedContacts) {
      final String addr = c.lud16.trim();
      if (addr.isEmpty) continue;
      final String lowerAddr = addr.toLowerCase();
      final String? pk = c.pubkey?.trim().toLowerCase();
      if (seenTargets.contains(lowerAddr) ||
          (pk != null && pk.isNotEmpty && seenPubkeys.contains(pk))) {
        continue;
      }
      if (lowerQuery.isNotEmpty &&
          !c.displayName.toLowerCase().contains(lowerQuery) &&
          !lowerAddr.contains(lowerQuery)) {
        continue;
      }
      seenTargets.add(lowerAddr);
      if (pk != null && pk.isNotEmpty) seenPubkeys.add(pk);
      directory.add((
        keyId: c.id,
        displayName: c.displayName.trim(),
        subtitle: formatCompactWalletAddress(addr),
        target: addr,
        roleBadge: c.roleBadge.trim().isNotEmpty ? c.roleBadge.trim() : null,
        profile: null,
        contact: c,
      ));
    }

    final ResolvedWalletCounterparty? typedResolved = canContinueTypedTarget
        ? resolveWalletTargetRecipient(
            query,
            knownProfiles: knownProfiles,
            walletContacts: savedContacts,
          )
        : null;

    return Column(
      key: const Key('send_step1_recipient_picker'),
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Text(
          AppStrings.t(_lang, 'send_step1_title'),
          style: const TextStyle(
            fontSize: 18,
            fontWeight: FontWeight.w800,
            color: KijijiTokens.inkPrimary,
          ),
        ),
        const SizedBox(height: 10),
        Column(
          key: const Key('send_top_recipient_bar'),
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Row(
              children: <Widget>[
                Expanded(
                  child: Directionality(
                    textDirection: TextDirection.ltr,
                    child: TextField(
                      key: const Key('amount_sheet_recipient_input'),
                      controller: _recipientController,
                      focusNode: _recipientFocus,
                      autocorrect: false,
                      onChanged: (String val) => setState(() {
                        ++_lnurlPreviewEpoch;
                        _clearPendingPayoutConfirmation();
                        _selectedContactPubkey = null;
                        _selectedContactPayoutUpdatedAtUnix = null;
                        _reclassifySmartSendTarget(val);
                      }),
                      onSubmitted: (String val) {
                        final String clean = val.trim();
                        if (clean.isNotEmpty &&
                            _smartSendClassification?.isValid == true) {
                          _selectSendTargetAndAdvanceToAmount(target: clean);
                        }
                      },
                      decoration: InputDecoration(
                        hintText: AppStrings.t(_lang, 'send_step1_search_hint'),
                        filled: true,
                        fillColor: KijijiTokens.surfacePaper,
                        isDense: true,
                        contentPadding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 12,
                        ),
                        border: OutlineInputBorder(
                          borderRadius: BorderRadius.circular(14),
                          borderSide: BorderSide.none,
                        ),
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 6),
                OutlinedButton(
                  key: const Key('send_paste_btn'),
                  onPressed: () => _pasteRecipientFromClipboard().ignore(),
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    padding: const EdgeInsets.symmetric(horizontal: 10),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(12),
                    ),
                  ),
                  child: Text(
                    AppStrings.t(_lang, 'send_paste'),
                    style: const TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w800,
                    ),
                  ),
                ),
                const SizedBox(width: 6),
                Semantics(
                  button: true,
                  label: AppStrings.t(_lang, 'qr_scan_button'),
                  child: OutlinedButton(
                    key: const Key('send_scan_qr_btn'),
                    onPressed: () => _scanPaymentQr().ignore(),
                    style: OutlinedButton.styleFrom(
                      minimumSize: const Size(44, 44),
                      padding: EdgeInsets.zero,
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(12),
                      ),
                    ),
                    child: const KijijiStiftIcon(
                      StiftIconId.qrScan,
                      size: 18,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                  ),
                ),
              ],
            ),
          ],
        ),
        if (_errorMessage != null) ...<Widget>[
          const SizedBox(height: 8),
          Semantics(
            liveRegion: true,
            child: Container(
              key: const Key('amount_sheet_error_banner'),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: KijijiTokens.statusDangerTint,
                borderRadius: BorderRadius.circular(12),
              ),
              child: Text(
                _errorMessage!,
                style: const TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.statusDanger,
                ),
              ),
            ),
          ),
        ],
        if (canContinueTypedTarget) ...<Widget>[
          const SizedBox(height: 10),
          FilledButton(
            key: const Key('send_step1_continue_btn'),
            onPressed: () => _selectSendTargetAndAdvanceToAmount(
              target: query,
              displayName: typedResolved?.hasRealCounterparty == true
                  ? typedResolved!.displayName
                  : null,
              profile: typedResolved?.matchedProfile,
              contactPubkey: typedResolved?.matchedContact?.pubkey,
            ),
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.surfaceEspresso,
              foregroundColor: const Color(0xFFFFFFFF),
              minimumSize: const Size(double.infinity, 48),
              shape: const StadiumBorder(),
            ),
            child: Text(
              typedResolved?.matchedProfile != null
                  ? '${AppStrings.t(_lang, 'send_step1_continue_btn')} · ${typedResolved!.displayName}'
                  : AppStrings.t(_lang, 'send_step1_continue_btn'),
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(fontWeight: FontWeight.w800),
            ),
          ),
        ] else if (query.isEmpty && _clipboardSuggestionTarget != null) ...<Widget>[
          const SizedBox(height: 10),
          BorderlessCard(
            color: KijijiTokens.statusPositiveTint,
            padding: EdgeInsets.zero,
            child: InkWell(
              key: const Key('send_clipboard_suggestion_card'),
              borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
              onTap: () => _selectSendTargetAndAdvanceToAmount(
                target: _clipboardSuggestionTarget!,
                displayName: _clipboardSuggestionResolved?.hasRealCounterparty ==
                        true
                    ? _clipboardSuggestionResolved!.displayName
                    : null,
                profile: _clipboardSuggestionResolved?.matchedProfile,
                contactPubkey:
                    _clipboardSuggestionResolved?.matchedContact?.pubkey,
              ),
              child: Padding(
                padding:
                    const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
                child: Row(
                  children: <Widget>[
                    _clipboardSuggestionResolved?.matchedProfile != null
                        ? _buildMiniAvatar(
                            _clipboardSuggestionResolved!.displayName,
                            _clipboardSuggestionResolved!.matchedProfile,
                            size: 36,
                          )
                        : Container(
                            width: 36,
                            height: 36,
                            decoration: BoxDecoration(
                              color: KijijiTokens.surfaceCardWhite,
                              borderRadius: BorderRadius.circular(12),
                            ),
                            child: const Center(
                              child: KijijiStiftIcon(
                                StiftIconId.bolt,
                                size: 18,
                                color: KijijiTokens.statusPositiveInk,
                              ),
                            ),
                          ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            AppStrings.t(_lang, 'send_step1_clipboard_title'),
                            style: const TextStyle(
                              fontSize: 11.5,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.statusPositiveInk,
                            ),
                          ),
                          Directionality(
                            textDirection: TextDirection.ltr,
                            child: Text(
                              _clipboardSuggestionSats != null &&
                                      _clipboardSuggestionSats! > 0
                                  ? '${formatGroupedInt(_clipboardSuggestionSats!)} sats · ${formatCompactWalletAddress(_clipboardSuggestionTarget!)}'
                                  : (_clipboardSuggestionResolved?.displayName ??
                                      formatCompactWalletAddress(
                                        _clipboardSuggestionTarget!,
                                      )),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                                fontFeatures: KijijiTokens.tabularFigures,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                    Transform.flip(
                      flipX: Directionality.of(context) == TextDirection.rtl,
                      child: const KijijiStiftIcon(
                        StiftIconId.chevronRight,
                        size: 18,
                        color: KijijiTokens.statusPositiveInk,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
        const SizedBox(height: 12),
        if (directory.isEmpty)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 12),
            child: Text(
              AppStrings.t(_lang, 'send_step1_no_matches'),
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontSize: 12.5,
                color: KijijiTokens.inkSecondary,
                height: 1.35,
              ),
            ),
          )
        else
          Column(
            key: const Key('send_step1_directory_list'),
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: List<Widget>.generate(
              directory.length > 8 ? 8 : directory.length,
              (int idx) {
                final entry = directory[idx];
                return Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: BorderlessCard(
                    color: KijijiTokens.surfacePaper,
                    padding: EdgeInsets.zero,
                    child: InkWell(
                      key: Key('send_directory_item_$idx'),
                      borderRadius:
                          BorderRadius.circular(KijijiTokens.cardRadius),
                      onTap: () => _selectSendTargetAndAdvanceToAmount(
                        target: entry.target,
                        displayName: entry.displayName,
                        profile: entry.profile,
                        contactPubkey:
                            entry.profile?.pubkey ?? entry.contact?.pubkey,
                        payoutUpdatedAtUnix:
                            entry.profile?.payoutTargetUpdatedAtUnix,
                      ),
                      child: Padding(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 9,
                        ),
                        child: Row(
                          children: <Widget>[
                            _buildMiniAvatar(
                              entry.displayName,
                              entry.profile,
                              size: 38,
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: <Widget>[
                                  Text(
                                    entry.displayName,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontSize: 13.5,
                                      fontWeight: FontWeight.w800,
                                      color: KijijiTokens.inkPrimary,
                                    ),
                                  ),
                                  Directionality(
                                    textDirection: TextDirection.ltr,
                                    child: Text(
                                      entry.subtitle,
                                      maxLines: 1,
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
                            if (entry.roleBadge != null) ...<Widget>[
                              const SizedBox(width: 6),
                              Container(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 8,
                                  vertical: 3,
                                ),
                                decoration: BoxDecoration(
                                  color: KijijiTokens.surfaceSunGold,
                                  borderRadius: BorderRadius.circular(999),
                                ),
                                child: Text(
                                  entry.roleBadge!,
                                  style: const TextStyle(
                                    fontSize: 10.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.surfaceEspresso,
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
              },
            ),
          ),
        const SizedBox(height: 6),
        Center(
          child: TextButton.icon(
            key: const Key('send_add_external_contact_btn'),
            onPressed: () => _openNeighborsPicker().ignore(),
            style: TextButton.styleFrom(
              minimumSize: const Size(44, 44),
              foregroundColor: KijijiTokens.inkSecondary,
            ),
            icon: const KijijiStiftIcon(StiftIconId.plus, size: 16),
            label: Text(
              AppStrings.t(_lang, 'send_step1_add_external'),
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildRecipientAndNoteRow(BuildContext context) {
    final bool isEditableSend =
        widget.mode == BitcoinAmountSheetMode.send &&
        !widget.lockAmountToInvoice;
    final String recipientVal = _recipientController.text.trim();
    final String memoVal = _memoController.text.trim();

    if (widget.lockAmountToInvoice) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  'To: $_effectiveRecipientDisplay',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                if (memoVal.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 3),
                  Text(
                    'Note: $memoVal',
                    maxLines: 2,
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
        ],
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        // Sprint O Pillar 5 — Step 2 compact recipient chip (Avatar + Name + Address + Change)
        if (isEditableSend && recipientVal.isNotEmpty) ...<Widget>[
          Container(
            key: const Key('send_step2_recipient_chip'),
            padding: const EdgeInsetsDirectional.fromSTEB(10, 8, 6, 8),
            decoration: BoxDecoration(
              color: KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Row(
              children: <Widget>[
                _buildMiniAvatar(
                  _effectiveRecipientDisplay,
                  _resolvedRecipientProfile,
                  size: 36,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        _effectiveRecipientDisplay,
                        key: const Key('send_step2_recipient_name'),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      if (_resolvedRecipientName != null &&
                          _resolvedRecipientName!.trim().isNotEmpty)
                        Directionality(
                          textDirection: TextDirection.ltr,
                          child: Text(
                            formatCompactWalletAddress(
                              extractLud16FromLnurlTarget(recipientVal) ??
                                  recipientVal,
                            ),
                            key: const Key('send_step2_recipient_address'),
                            maxLines: 1,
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
                TextButton(
                  key: const Key('send_change_recipient_btn'),
                  onPressed: () {
                    setState(() {
                      ++_lnurlPreviewEpoch;
                      _clearPendingPayoutConfirmation();
                      _recipientController.clear();
                      _resolvedRecipientProfile = null;
                      _resolvedRecipientName = null;
                      _selectedContactPubkey = null;
                      _selectedContactPayoutUpdatedAtUnix = null;
                      _smartSendClassification = null;
                      _sendStep1PickingRecipient = true;
                      _showRecipientEditor = true;
                      _invalidateQuoteAndDustConfirmation(refetch: false);
                    });
                    _probeClipboardPaymentSuggestion().ignore();
                  },
                  style: TextButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    padding: const EdgeInsets.symmetric(horizontal: 10),
                    foregroundColor: KijijiTokens.surfaceEspresso,
                  ),
                  child: Text(
                    AppStrings.t(_lang, 'send_step2_change_recipient'),
                    style: const TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w800,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 6),
        ],
        Wrap(
          spacing: 8,
          runSpacing: 4,
          alignment: WrapAlignment.center,
          children: <Widget>[
            ConstrainedBox(
              constraints: const BoxConstraints(
                maxWidth: 210,
                minHeight: 44,
              ),
              child: ActionChip(
                key: const Key('amount_sheet_note_chip'),
                backgroundColor: KijijiTokens.surfacePaper,
                side: BorderSide.none,
                materialTapTargetSize: MaterialTapTargetSize.padded,
                avatar: const KijijiStiftIcon(
                  StiftIconId.compose,
                  size: 16,
                  color: KijijiTokens.inkSecondary,
                ),
                label: Text(
                  memoVal.isEmpty ? '+ Note' : 'Note: $memoVal',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                onPressed: () => _openNoteDialog(context),
              ),
            ),
          ],
        ),
        if (isEditableSend &&
            _smartSendClassification != null &&
            !_smartSendClassification!.isValid) ...<Widget>[
          const SizedBox(height: 6),
          Container(
            key: const Key('smart_send_invalid_target_banner'),
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
            decoration: BoxDecoration(
              color: KijijiTokens.statusDangerTint,
              borderRadius: BorderRadius.circular(10),
            ),
            child: Text(
              _smartSendClassification!.errorMessage ??
                  'Invalid payment target.',
              style: const TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.statusDanger,
              ),
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildNumericKeypad({required double keyHeight}) {
    return Directionality(
      textDirection: TextDirection.ltr,
      child: Column(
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
          const SizedBox(height: 6),
          _buildKeypadRow(
            keyHeight: keyHeight,
            children: <Widget>[
              _buildDigitKey('4', keyHeight),
              _buildDigitKey('5', keyHeight),
              _buildDigitKey('6', keyHeight),
            ],
          ),
          const SizedBox(height: 6),
          _buildKeypadRow(
            keyHeight: keyHeight,
            children: <Widget>[
              _buildDigitKey('7', keyHeight),
              _buildDigitKey('8', keyHeight),
              _buildDigitKey('9', keyHeight),
            ],
          ),
          const SizedBox(height: 6),
          _buildKeypadRow(
            keyHeight: keyHeight,
            children: <Widget>[
              // Decimal dot key stays in place at 0.32 opacity in sats mode
              Expanded(
                child: Opacity(
                  opacity: _isSatsPrimary ? 0.32 : 1.0,
                  child: Material(
                    color: KijijiTokens.surfacePaper,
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
                              color: KijijiTokens.inkPrimary,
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
                  color: KijijiTokens.surfacePaper,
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
                          child: KijijiStiftIcon(
                            StiftIconId.backspace,
                            size: 20,
                            color: KijijiTokens.inkPrimary,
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
      ),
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
        color: KijijiTokens.surfacePaper,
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
                  color: KijijiTokens.inkPrimary,
                  fontFeatures: KijijiTokens.tabularFigures,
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

    String rawRef = (res.invoiceOrReceipt ?? res.traceId ?? 'REF-0001').trim();
    if (rawRef.startsWith('{')) {
      try {
        final Object? decoded = jsonDecode(rawRef);
        if (decoded is Map<String, dynamic>) {
          final Object? candidate =
              decoded['idempotency_key'] ?? decoded['payment_ref'];
          if (candidate is String && candidate.trim().isNotEmpty) {
            rawRef = candidate.trim();
          } else {
            rawRef = (res.traceId ?? 'REF-0001').trim();
          }
        }
      } on Object {
        rawRef = (res.traceId ?? 'REF-0001').trim();
      }
    }
    final String safeShortRef = rawRef.length <= 16
        ? rawRef
        : '${rawRef.substring(0, 8)}…${rawRef.substring(rawRef.length - 4)}';
    final ReceiptDocumentModel receiptDoc = ReceiptDocumentModel(
      shopOrWalletLabel: _isShopSlotActive
          ? 'Shop · ${widget.snapshot.shopName}'
          : 'Personal Wallet',
      communityName: widget.snapshot.communityName,
      receiptRefShort: safeShortRef,
      settledAtUtcBucket: 'Just now',
      amountSats: _completedSats,
      isIncoming: false,
      statusLabel: 'Settled',
      counterpartyLabel: _effectiveRecipientDisplay,
      fiatCurrency: (!_isSatsOnlyLocked &&
              _completedFiatMinor != null &&
              _completedFiatMinor! > 0)
          ? widget.snapshot.fiatCurrency
          : null,
      fiatMajorLabel: (!_isSatsOnlyLocked &&
              _completedFiatMinor != null &&
              _completedFiatMinor! > 0)
          ? _formatFiatMinorForDisplay(_completedFiatMinor!)
          : null,
      paymentMethodLabel:
          _smartSendClassification?.targetKind?.displayLabel ?? 'Lightning',
    );

    return Column(
      key: const Key('amount_sheet_paid_view'),
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        const SizedBox(height: 4),
        const Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: <Widget>[
            KijijiStiftIcon(
              StiftIconId.checkCircle,
              size: 24,
              color: KijijiTokens.statusPaidCelebration,
            ),
            SizedBox(width: 8),
            Text(
              'Paid!',
              style: TextStyle(
                fontSize: 22,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.statusPaidCelebration,
              ),
            ),
          ],
        ),
        const SizedBox(height: 10),
        WalletReceiptCard(
          receipt: receiptDoc,
          facade: widget.facade,
          showSignPrefix: false,
        ),
        if (hint != null) ...<Widget>[
          const SizedBox(height: 16),
          Container(
            key: const Key('organic_community_switch_card'),
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(18),
              border: Border.all(color: KijijiTokens.hairlineWarm),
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
                          color: KijijiTokens.inkPrimary,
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
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                const SizedBox(height: 4),
                const Text(
                  'Your chats, posts, and wallet history always stay safely on your phone.',
                  style: TextStyle(
                    fontSize: 12,
                    color: KijijiTokens.inkSecondary,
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

  static String _stripLightningScheme(String raw) {
    final String trimmed = raw.trim();
    return trimmed.toLowerCase().startsWith('lightning:')
        ? trimmed.substring('lightning:'.length).trim()
        : trimmed;
  }

  Widget _buildReceiveQrResultView(
    BuildContext context,
    WalletOperationResult res,
  ) {
    final String invoice = (res.invoiceOrReceipt ?? '').trim();
    final String cleanInvoice = _stripLightningScheme(invoice);
    final String noteCaption = sanitizePaymentRequestNote(_memoController.text);

    return Column(
      key: const Key('amount_sheet_receive_qr_card'),
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Center(
          child: Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: KijijiTokens.qrQuietZoneBackground,
              borderRadius: BorderRadius.circular(20),
              boxShadow: KijijiTokens.cardShadow,
            ),
            child: QrCodeView(
              data: 'LIGHTNING:${cleanInvoice.toUpperCase()}',
              size: 156,
              semanticLabel: 'One-time payment request QR code',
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
                color: KijijiTokens.inkPrimary,
                fontFeatures: KijijiTokens.tabularFigures,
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
                color: KijijiTokens.inkPrimary,
                fontFeatures: KijijiTokens.tabularFigures,
              ),
            ),
          ),
        if (noteCaption.isNotEmpty) ...<Widget>[
          const SizedBox(height: 4),
          Text(
            '"$noteCaption"',
            textAlign: TextAlign.center,
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w600,
              color: KijijiTokens.inkSecondary,
            ),
          ),
        ],
        const SizedBox(height: 8),
        Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: KijijiTokens.surfacePaper,
            borderRadius: BorderRadius.circular(14),
          ),
          child: Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              invoice,
              key: const Key('receive_invoice_text'),
              textAlign: TextAlign.center,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                fontFamily: 'monospace',
                fontSize: 11.5,
                color: KijijiTokens.inkSecondary,
              ),
            ),
          ),
        ),
        const SizedBox(height: 12),
        SizedBox(
          height: 48,
          child: FilledButton.icon(
            key: const Key('receive_send_dm_request_btn'),
            onPressed: invoice.isEmpty
                ? null
                : () => _openDmRecipientPicker(context, invoice),
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.accentBitcoin,
              foregroundColor: KijijiTokens.surfaceEspresso,
              shape: const StadiumBorder(),
              textStyle: const TextStyle(
                fontSize: 14,
                fontWeight: FontWeight.w800,
              ),
            ),
            icon: const KijijiStiftIcon(StiftIconId.send, size: 17),
            label: const Text('Send Request via DM'),
          ),
        ),
        if (_sentDmPeerName != null && _sentDmPeerPubkey != null) ...<Widget>[
          const SizedBox(height: 10),
          Container(
            key: const Key('receive_dm_request_sent_banner'),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            decoration: BoxDecoration(
              color: KijijiTokens.statusPositiveTint,
              borderRadius: BorderRadius.circular(14),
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
                    'Request sent to $_sentDmPeerName',
                    style: const TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.statusPositive,
                    ),
                  ),
                ),
                TextButton(
                  key: const Key('receive_open_dm_thread_btn'),
                  onPressed: () {
                    final String peerPk = _sentDmPeerPubkey!;
                    Navigator.of(context).pop(res);
                    widget.onOpenDmThread?.call(peerPk);
                  },
                  style: TextButton.styleFrom(
                    minimumSize: const Size(44, 40),
                    padding: const EdgeInsets.symmetric(horizontal: 8),
                  ),
                  child: const Text('Open Chat'),
                ),
              ],
            ),
          ),
        ],
        if (_dmRequestError != null) ...<Widget>[
          const SizedBox(height: 10),
          Container(
            key: const Key('receive_dm_request_error_banner'),
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: KijijiTokens.statusDangerTint,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  _dmRequestError!,
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.statusDanger,
                  ),
                ),
                if (_dmRequestErrorTraceId != null &&
                    _dmRequestErrorTraceId!.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 3),
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      'trace_id: $_dmRequestErrorTraceId',
                      style: const TextStyle(
                        fontSize: 10.5,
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
        const SizedBox(height: 10),
        Row(
          children: <Widget>[
            Expanded(
              child: OutlinedButton.icon(
                key: const Key('receive_copy_invoice_btn'),
                onPressed: () {
                  final String lower = invoice.toLowerCase();
                  final String uri =
                      lower.startsWith('lightning:') ? lower : 'lightning:$lower';
                  Clipboard.setData(ClipboardData(text: uri)).ignore();
                  setState(() => _copiedPrimary = true);
                },
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(44, 44),
                  padding: const EdgeInsets.symmetric(horizontal: 10),
                ),
                icon: KijijiStiftIcon(
                  _copiedPrimary ? StiftIconId.check : StiftIconId.copy,
                  size: 16,
                ),
                label: Text(
                  _copiedPrimary ? 'Copied' : 'Copy Request',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: OutlinedButton(
                key: const Key('receive_new_amount_btn'),
                onPressed: () {
                  setState(() {
                    _completedResult = null;
                    _receiveAmountKeypadActive = true;
                    _sentDmPeerName = null;
                    _sentDmPeerPubkey = null;
                    _dmRequestError = null;
                    _dmRequestErrorTraceId = null;
                  });
                },
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(44, 44),
                  padding: const EdgeInsets.symmetric(horizontal: 10),
                ),
                child: const Text(
                  'New Amount',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildShopPosQrResultView(WalletOperationResult res) {
    final String invoice = (res.invoiceOrReceipt ?? '').trim();
    final String cleanInvoice = _stripLightningScheme(invoice);
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Container(
          key: const Key('pos_invoice_qr_card'),
          padding: const EdgeInsets.all(18),
          decoration: BoxDecoration(
            color: KijijiTokens.qrQuietZoneBackground,
            borderRadius: BorderRadius.circular(20),
            boxShadow: KijijiTokens.cardShadow,
          ),
          child: Column(
            children: <Widget>[
              QrCodeView(
                data: 'LIGHTNING:${cleanInvoice.toUpperCase()}',
                size: 152,
                semanticLabel: 'Customer charge QR code',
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
                      color: KijijiTokens.qrQuietZoneModules,
                      fontFeatures: KijijiTokens.tabularFigures,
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
                    color: KijijiTokens.inkSecondary,
                    fontFeatures: KijijiTokens.tabularFigures,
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
                    color: KijijiTokens.inkSecondary,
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
                icon: KijijiStiftIcon(
                  _copiedPrimary ? StiftIconId.check : StiftIconId.copy,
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
        color: KijijiTokens.surfacePaper,
        borderRadius: BorderRadius.circular(16),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Row(
            children: <Widget>[
              KijijiStiftIcon(
                StiftIconId.tv,
                size: 18,
                color: KijijiTokens.surfaceEspresso,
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
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    Text(
                      'Read-only link · No balance or wallet keys',
                      style: TextStyle(
                        fontSize: 11.5,
                        color: KijijiTokens.inkSecondary,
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
                  icon: KijijiStiftIcon(
                    _copiedDisplayLink ? StiftIconId.check : StiftIconId.link,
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
                  icon: const KijijiStiftIcon(StiftIconId.expand, size: 16),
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

class _PaymentNoteDialog extends StatefulWidget {
  const _PaymentNoteDialog({required this.initialNote});

  final String initialNote;

  @override
  State<_PaymentNoteDialog> createState() => _PaymentNoteDialogState();
}

class _PaymentNoteDialogState extends State<_PaymentNoteDialog> {
  late final TextEditingController _controller =
      TextEditingController(text: widget.initialNote);

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _saveAndClose() {
    Navigator.of(context).pop<String>(_controller.text.trim());
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      key: const Key('amount_note_dialog'),
      backgroundColor: KijijiTokens.surfaceCardWhite,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(22),
      ),
      title: const Text(
        'Payment Note',
        style: TextStyle(
          fontSize: 16,
          fontWeight: FontWeight.w800,
          color: KijijiTokens.inkPrimary,
        ),
      ),
      content: TextField(
        key: const Key('amount_note_dialog_input'),
        controller: _controller,
        autofocus: true,
        maxLength: 120,
        minLines: 1,
        maxLines: 2,
        textInputAction: TextInputAction.done,
        onSubmitted: (_) => _saveAndClose(),
        decoration: InputDecoration(
          hintText: 'e.g. Fresh mangoes',
          filled: true,
          fillColor: KijijiTokens.surfacePaper,
          border: OutlineInputBorder(
            borderRadius: BorderRadius.circular(14),
            borderSide: BorderSide.none,
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          key: const Key('amount_note_clear_btn'),
          style: TextButton.styleFrom(
            minimumSize: const Size(44, 44),
          ),
          onPressed: () => Navigator.of(context).pop<String>(''),
          child: const Text('Clear'),
        ),
        FilledButton(
          key: const Key('amount_note_save_btn'),
          style: FilledButton.styleFrom(
            minimumSize: const Size(72, 44),
          ),
          onPressed: _saveAndClose,
          child: const Text('Save'),
        ),
      ],
    );
  }
}

/// Dedicated >20% L1 Cooperative-Exit Fee Warning Modal (`ADR-0006` §18.3 #4, `DC-FC3-04`).
///
/// Enforces:
/// - Exact fee percentage (`tabularFigures`, LTR) + sats & fresh fiat (suppressed if Sats-Only)
/// - Explicit `546`-sat dust-floor explanation
/// - Full 4-char chunked destination address in unconditional `Directionality(TextDirection.ltr)` (`SEC-EXP-05`)
/// - Mandatory initially-unchecked `CheckboxListTile` (`>= 44×44`, `surfaceEspresso` active fill)
/// - Safe default `Cancel` + `statusCaution` (`#B45309`) `Confirm & Continue` disabled until checked
class _HighOnChainFeeWarningDialog extends StatefulWidget {
  const _HighOnChainFeeWarningDialog({
    required this.quote,
    required this.language,
    required this.fiatCurrency,
    required this.isSatsOnlyLocked,
    this.feeFiatLabel,
    this.totalFiatLabel,
  });

  final PaymentQuoteModel quote;
  final AppLanguage language;
  final String fiatCurrency;
  final bool isSatsOnlyLocked;
  final String? feeFiatLabel;
  final String? totalFiatLabel;

  @override
  State<_HighOnChainFeeWarningDialog> createState() =>
      _HighOnChainFeeWarningDialogState();
}

class _HighOnChainFeeWarningDialogState
    extends State<_HighOnChainFeeWarningDialog> {
  bool _confirmed = false;

  @override
  Widget build(BuildContext context) {
    final PaymentQuoteModel quote = widget.quote;
    final String pctStr = quote.feeRatioPercent.toStringAsFixed(1);
    final String chunkedAddress = quote.l1AddressChunks.join(' ');
    final bool showFiat = !widget.isSatsOnlyLocked &&
        widget.feeFiatLabel != null &&
        widget.feeFiatLabel!.isNotEmpty;

    return AlertDialog(
      key: const Key('l1_dust_exit_warning_dialog'),
      backgroundColor: KijijiTokens.surfaceCardWhite,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(22),
      ),
      title: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Padding(
            padding: EdgeInsets.only(top: 2),
            child: KijijiStiftIcon(
              StiftIconId.warning,
              size: 22,
              color: KijijiTokens.statusCaution,
            ),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              AppStrings.t(widget.language, 'l1_high_fee_title'),
              style: const TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.statusCaution,
              ),
            ),
          ),
        ],
      ),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Text(
              AppStrings.t(widget.language, 'l1_high_fee_body')
                  .replaceAll('{pct}', pctStr),
              style: const TextStyle(
                fontSize: 13,
                height: 1.4,
                fontWeight: FontWeight.w600,
                color: KijijiTokens.inkPrimary,
              ),
            ),
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: KijijiTokens.statusCautionTint,
                borderRadius: BorderRadius.circular(14),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.baseline,
                    textBaseline: TextBaseline.alphabetic,
                    children: <Widget>[
                      Text(
                        '${AppStrings.t(widget.language, 'fee_summary_network_fee')}: ',
                        style: const TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.statusCaution,
                        ),
                      ),
                      Expanded(
                        child: Directionality(
                          textDirection: TextDirection.ltr,
                          child: Text(
                            showFiat
                                ? '${formatGroupedInt(quote.estimatedFeeSats)} sats ($pctStr%) · ≈ ${widget.feeFiatLabel} ${widget.fiatCurrency}'
                                : '${formatGroupedInt(quote.estimatedFeeSats)} sats ($pctStr%)',
                            key: const Key('l1_dust_exit_fee_impact'),
                            style: const TextStyle(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.statusCaution,
                              fontFeatures: KijijiTokens.tabularFigures,
                            ),
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 4),
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.baseline,
                    textBaseline: TextBaseline.alphabetic,
                    children: <Widget>[
                      Text(
                        '${AppStrings.t(widget.language, 'fee_summary_total')}: ',
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w700,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      Expanded(
                        child: Directionality(
                          textDirection: TextDirection.ltr,
                          child: Text(
                            (showFiat &&
                                    widget.totalFiatLabel != null &&
                                    widget.totalFiatLabel!.isNotEmpty)
                                ? '${formatGroupedInt(quote.totalSats)} sats · ≈ ${widget.totalFiatLabel} ${widget.fiatCurrency}'
                                : '${formatGroupedInt(quote.totalSats)} sats',
                            key: const Key('l1_dust_exit_total_impact'),
                            style: const TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkPrimary,
                              fontFeatures: KijijiTokens.tabularFigures,
                            ),
                          ),
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
            const SizedBox(height: 10),
            Text(
              AppStrings.t(widget.language, 'l1_dust_floor_note'),
              key: const Key('l1_dust_exit_floor_note'),
              style: const TextStyle(
                fontSize: 12,
                height: 1.38,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            if (chunkedAddress.isNotEmpty) ...<Widget>[
              const SizedBox(height: 10),
              Text(
                AppStrings.t(widget.language, 'l1_destination_label'),
                style: const TextStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w800,
                  color: KijijiTokens.inkSecondary,
                ),
              ),
              const SizedBox(height: 4),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    chunkedAddress,
                    key: const Key('l1_dust_exit_address_chunks'),
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 12.5,
                      fontWeight: FontWeight.w700,
                      height: 1.45,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                ),
              ),
            ],
            const SizedBox(height: 10),
            ConstrainedBox(
              constraints: const BoxConstraints(minHeight: 44),
              child: CheckboxListTile(
                key: const Key('l1_dust_exit_confirm_checkbox'),
                value: _confirmed,
                onChanged: (bool? next) =>
                    setState(() => _confirmed = next == true),
                controlAffinity: ListTileControlAffinity.leading,
                contentPadding: EdgeInsets.zero,
                activeColor: KijijiTokens.surfaceEspresso,
                checkColor: const Color(0xFFFFFFFF),
                title: Text(
                  AppStrings.t(widget.language, 'l1_high_fee_checkbox'),
                  style: const TextStyle(
                    fontSize: 12.5,
                    height: 1.35,
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
      actions: <Widget>[
        OutlinedButton(
          key: const Key('l1_dust_exit_cancel_btn'),
          style: OutlinedButton.styleFrom(
            minimumSize: const Size(44, 44),
          ),
          onPressed: () => Navigator.of(context).pop(false),
          child: Text(AppStrings.t(widget.language, 'cancel')),
        ),
        FilledButton(
          key: const Key('l1_dust_exit_confirm_btn'),
          style: FilledButton.styleFrom(
            backgroundColor: KijijiTokens.statusCaution,
            foregroundColor: const Color(0xFFFFFFFF),
            disabledBackgroundColor: KijijiTokens.surfaceCappuccino,
            disabledForegroundColor: KijijiTokens.inkMuted,
            minimumSize: const Size(44, 44),
          ),
          onPressed: _confirmed ? () => Navigator.of(context).pop(true) : null,
          child: Text(AppStrings.t(widget.language, 'confirm_and_continue')),
        ),
      ],
    );
  }
}
