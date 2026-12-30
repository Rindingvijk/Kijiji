/// Compact NIP-57 Zap Amount Preset & Optional Comment Bottom Sheet.
///
/// Features:
/// - Recipient avatar (volatile bytes / HTTPS Blossom photo / monogram fallback),
///   display name, and subtle target preview (post excerpt or handle)
/// - Preset amount chips (`21`, `100`, `500` sats) + `Custom` numeric input
///   with `tabular-nums` and live local fiat preview
/// - Optional public Zap comment (`maxLength: 140`) — STRICTLY HIDDEN on
///   restricted private channels (`NEG-01`: `program-mothers`, `board-private`,
///   `classroom-*`, etc.)
/// - WCAG-compliant Bitcoin-Orange (`#F7931A`) CTA with Deep Espresso (`#1E1512`) ink
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `lib/core/security/`,
/// or `rust_ffi_runtime_facade.dart` imports.

import 'dart:typed_data';

import 'package:flutter/services.dart'
    show FilteringTextInputFormatter, TextInputFormatter;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/spark_network_badge.dart';
import '../widgets/stift_icon.dart';

/// Opens the compact [Nip57ZapSheet] inside a `MODAL-CLIP-01` rounded modal.
///
/// Returns `({int amountSats, String comment})` when confirmed, or `null` when dismissed.
Future<({int amountSats, String comment})?> showNip57ZapSheet({
  required BuildContext context,
  AppRuntimeFacade? facade,
  required HomeSnapshot snapshot,
  required String recipientName,
  String? recipientInitials,
  String? recipientPictureUrl,
  Uint8List? recipientPictureBytes,
  String? allowedBlossomOriginUrl,
  bool isInternational = false,
  bool showInternationalImages = false,
  Set<String> privateCommunityHosts = const <String>{},
  String? targetPreview,
  String? channelScope,
  bool? isRestrictedPrivateChannel,
  int initialAmountSats = 21,
  AppLanguage? language,
}) {
  return showRoundedCommunitySheet<({int amountSats, String comment})>(
    context: context,
    builder: (BuildContext sheetContext) {
      return Nip57ZapSheet(
        facade: facade,
        snapshot: snapshot,
        recipientName: recipientName,
        recipientInitials: recipientInitials,
        recipientPictureUrl: recipientPictureUrl,
        recipientPictureBytes: recipientPictureBytes,
        allowedBlossomOriginUrl: allowedBlossomOriginUrl,
        isInternational: isInternational,
        showInternationalImages: showInternationalImages,
        privateCommunityHosts: privateCommunityHosts,
        targetPreview: targetPreview,
        channelScope: channelScope,
        isRestrictedPrivateChannel: isRestrictedPrivateChannel,
        initialAmountSats: initialAmountSats,
        language: language,
      );
    },
  );
}

class Nip57ZapSheet extends StatefulWidget {
  const Nip57ZapSheet({
    super.key,
    this.facade,
    required this.snapshot,
    required this.recipientName,
    this.recipientInitials,
    this.recipientPictureUrl,
    this.recipientPictureBytes,
    this.allowedBlossomOriginUrl,
    this.isInternational = false,
    this.showInternationalImages = false,
    this.privateCommunityHosts = const <String>{},
    this.targetPreview,
    this.channelScope,
    this.isRestrictedPrivateChannel,
    this.initialAmountSats = 21,
    this.language,
  });

  final AppRuntimeFacade? facade;
  final HomeSnapshot snapshot;
  final String recipientName;
  final String? recipientInitials;
  final String? recipientPictureUrl;
  final Uint8List? recipientPictureBytes;
  final String? allowedBlossomOriginUrl;
  final bool isInternational;
  final bool showInternationalImages;
  final Set<String> privateCommunityHosts;
  final String? targetPreview;
  final String? channelScope;
  final bool? isRestrictedPrivateChannel;
  final int initialAmountSats;
  final AppLanguage? language;

  @override
  State<Nip57ZapSheet> createState() => _Nip57ZapSheetState();
}

class _Nip57ZapSheetState extends State<Nip57ZapSheet> {
  static const List<int> _presetAmounts = <int>[21, 100, 500];
  static const int _maxZapSats = 100000000;

  late int _selectedAmountSats;
  late bool _isCustomMode;
  late final TextEditingController _customAmountController;
  final TextEditingController _commentController = TextEditingController();

  bool get _isRestrictedChannel =>
      widget.isRestrictedPrivateChannel ??
      AppRuntimeFacade.isRestrictedChannelScope(widget.channelScope);

  @override
  void initState() {
    super.initState();
    final int initial = widget.initialAmountSats > 0
        ? widget.initialAmountSats
        : 21;
    _isCustomMode = !_presetAmounts.contains(initial);
    _selectedAmountSats = initial;
    _customAmountController = TextEditingController(
      text: _isCustomMode ? '$initial' : '',
    );
  }

  @override
  void dispose() {
    _customAmountController.dispose();
    _commentController.dispose();
    super.dispose();
  }

  static String _initialsFor(String name, String? explicit) {
    final String cleanExplicit = (explicit ?? '').trim();
    if (cleanExplicit.isNotEmpty) {
      return cleanExplicit.length > 2
          ? cleanExplicit.substring(0, 2).toUpperCase()
          : cleanExplicit.toUpperCase();
    }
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

  void _selectPreset(int sats) {
    setState(() {
      _isCustomMode = false;
      _selectedAmountSats = sats;
    });
  }

  void _activateCustomMode() {
    setState(() {
      _isCustomMode = true;
      final int? parsed = int.tryParse(_customAmountController.text.trim());
      if (parsed != null && parsed > 0) {
        _selectedAmountSats = parsed.clamp(1, _maxZapSats);
      } else {
        _selectedAmountSats = 0;
      }
    });
  }

  void _onCustomChanged(String raw) {
    final int? parsed = int.tryParse(raw.trim());
    setState(() {
      if (parsed == null || parsed <= 0) {
        _selectedAmountSats = 0;
      } else {
        _selectedAmountSats = parsed.clamp(1, _maxZapSats);
      }
    });
  }

  void _confirmZap() {
    if (_selectedAmountSats <= 0 || widget.snapshot.isLiveSparkOutage) return;
    final String comment =
        _isRestrictedChannel ? '' : _commentController.text.trim();
    Navigator.of(context).pop<({int amountSats, String comment})>((
      amountSats: _selectedAmountSats,
      comment: comment,
    ));
  }

  Widget _buildRecipientAvatar() {
    final String initials =
        _initialsFor(widget.recipientName, widget.recipientInitials);
    final Widget fallback = Center(
      child: Text(
        initials,
        style: const TextStyle(
          fontSize: 14,
          fontWeight: FontWeight.w800,
          color: KijijiTokens.inkPrimary,
        ),
      ),
    );

    final Widget content = KijijiBlossomImage(
      facade: widget.facade,
      imageUrl: widget.recipientPictureUrl,
      localBytes: widget.recipientPictureBytes,
      allowedBlossomOriginUrl:
          widget.allowedBlossomOriginUrl ??
          widget.facade?.activeBlossomOriginUrl,
      isInternational: widget.isInternational,
      showInternationalImages:
          widget.showInternationalImages ||
          (widget.facade?.showInternationalImages ?? false),
      privateCommunityHosts: widget.privateCommunityHosts.isNotEmpty
          ? widget.privateCommunityHosts
          : (widget.facade?.privateCommunityHosts ?? const <String>{}),
      width: 40,
      height: 40,
      fit: BoxFit.cover,
      fallbackBuilder: (_) => fallback,
    );

    return Container(
      width: 40,
      height: 40,
      decoration: const BoxDecoration(
        color: KijijiTokens.surfacePaper,
        shape: BoxShape.circle,
      ),
      clipBehavior: Clip.antiAlias,
      child: content,
    );
  }

  Widget _buildAmountChip({
    required Key key,
    required String label,
    required bool selected,
    required VoidCallback onTap,
    bool showBolt = true,
  }) {
    final Color bg =
        selected ? KijijiTokens.accentBitcoin : KijijiTokens.surfacePaper;
    final Color fg = KijijiTokens.surfaceEspresso;

    return Material(
      color: bg,
      borderRadius: BorderRadius.circular(999),
      child: InkWell(
        key: key,
        onTap: onTap,
        borderRadius: BorderRadius.circular(999),
        child: ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 56, minHeight: 44),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                if (showBolt) ...<Widget>[
                  KijijiStiftIcon(
                    StiftIconId.bolt,
                    size: 14,
                    color: selected
                        ? KijijiTokens.surfaceEspresso
                        : KijijiTokens.accentBitcoinInk,
                  ),
                  const SizedBox(width: 4),
                ],
                Text(
                  label,
                  maxLines: 1,
                  softWrap: false,
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w800,
                    color: fg,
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

  @override
  Widget build(BuildContext context) {
    final AppLanguage lang = resolveAppLanguage(context, widget.language);
    final bool isOutagePaused = widget.snapshot.isLiveSparkOutage;
    final int? fiatMajor = _selectedAmountSats > 0
        ? widget.snapshot.fiatMajorForSats(_selectedAmountSats)
        : null;
    final String? cleanPreview = widget.targetPreview?.trim();

    return RoundedSheetFrame(
      key: const Key('nip57_zap_sheet'),
      backgroundColor: KijijiTokens.surfaceCardWhite,
      closeButtonKey: const Key('zap_sheet_close_btn'),
      headerContent: Row(
        children: <Widget>[
          _buildRecipientAvatar(),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                Text(
                  widget.recipientName,
                  key: const Key('zap_recipient_name'),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                if (cleanPreview != null &&
                    cleanPreview.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 2),
                  Text(
                    cleanPreview,
                    key: const Key('zap_target_preview'),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 12.5,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
      child: Column(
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
                key: const Key('zap_sheet_network_badge'),
                walletBackendMode: widget.snapshot.walletBackendMode,
                language: lang,
              ),
            ),
            const SizedBox(height: 10),
          ],

          if (isOutagePaused) ...<Widget>[
            Semantics(
              liveRegion: true,
              child: Container(
                key: const Key('zap_sheet_outage_notice'),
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
                            AppStrings.t(lang, 'wallet_outage_title'),
                            style: const TextStyle(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.statusCaution,
                            ),
                          ),
                          const SizedBox(height: 3),
                          Text(
                            AppStrings.t(lang, 'wallet_outage_body'),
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
            const SizedBox(height: 10),
          ],

          // Amount Presets + Custom Chip
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              for (final int preset in _presetAmounts)
                _buildAmountChip(
                  key: Key('zap_preset_$preset'),
                  label: '$preset',
                  selected: !_isCustomMode && _selectedAmountSats == preset,
                  onTap: () => _selectPreset(preset),
                ),
              _buildAmountChip(
                key: const Key('zap_preset_custom'),
                label: 'Custom',
                selected: _isCustomMode,
                showBolt: false,
                onTap: _activateCustomMode,
              ),
            ],
          ),

          if (_isCustomMode) ...<Widget>[
            const SizedBox(height: 12),
            TextField(
              key: const Key('zap_custom_amount_input'),
              controller: _customAmountController,
              autofocus: true,
              keyboardType: TextInputType.number,
              inputFormatters: <TextInputFormatter>[
                FilteringTextInputFormatter.digitsOnly,
              ],
              onChanged: _onCustomChanged,
              style: const TextStyle(
                fontSize: 15,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.inkPrimary,
                fontFeatures: KijijiTokens.tabularFigures,
              ),
              decoration: InputDecoration(
                hintText: 'Enter sats amount',
                suffixText: 'sats',
                isDense: true,
                filled: true,
                fillColor: KijijiTokens.surfacePaper,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
          ],
          const SizedBox(height: 12),

          // Live Amount + Local Fiat Estimate Pill
          Container(
            key: const Key('zap_amount_preview'),
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
            decoration: BoxDecoration(
              color: KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Row(
              children: <Widget>[
                Expanded(
                  child: Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      _selectedAmountSats > 0
                          ? '${formatGroupedInt(_selectedAmountSats)} sats'
                          : '0 sats',
                      style: const TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  ),
                ),
                if (fiatMajor != null)
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      '≈ ${formatGroupedInt(fiatMajor)} ${widget.snapshot.fiatCurrency}',
                      key: const Key('zap_fiat_preview'),
                      style: const TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w700,
                        color: KijijiTokens.inkSecondary,
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  ),
              ],
            ),
          ),
          const SizedBox(height: 12),

          // Optional Comment (STRICTLY HIDDEN on restricted private channels per NEG-01!)
          if (_isRestrictedChannel)
            Container(
              key: const Key('zap_restricted_channel_note'),
              padding: const EdgeInsets.symmetric(
                horizontal: 12,
                vertical: 10,
              ),
              decoration: BoxDecoration(
                color: KijijiTokens.surfacePaper,
                borderRadius: BorderRadius.circular(14),
              ),
              child: const Row(
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.padlock,
                    size: 16,
                    color: KijijiTokens.inkSecondary,
                  ),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Private channel — zaps are sent without public comments.',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        height: 1.35,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  ),
                ],
              ),
            )
          else
            TextField(
              key: const Key('zap_comment_input'),
              controller: _commentController,
              maxLength: 140,
              maxLines: 2,
              minLines: 1,
              textInputAction: TextInputAction.done,
              onSubmitted: (_) => _confirmZap(),
              decoration: InputDecoration(
                hintText: 'Add a public note (optional)…',
                isDense: true,
                filled: true,
                fillColor: KijijiTokens.surfacePaper,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
          const SizedBox(height: 12),

          // Primary Bitcoin-Orange CTA (#F7931A bg / #1E1512 ink — NEVER white!)
          SizedBox(
            height: 50,
            child: FilledButton.icon(
              key: const Key('zap_confirm_btn'),
              onPressed: (_selectedAmountSats > 0 && !isOutagePaused)
                  ? _confirmZap
                  : null,
              style: FilledButton.styleFrom(
                backgroundColor: KijijiTokens.accentBitcoin,
                foregroundColor: KijijiTokens.surfaceEspresso,
                disabledBackgroundColor: KijijiTokens.surfaceCappuccino,
                disabledForegroundColor: KijijiTokens.inkMuted,
                shape: const StadiumBorder(),
                textStyle: const TextStyle(
                  fontSize: 15,
                  fontWeight: FontWeight.w800,
                  fontFeatures: KijijiTokens.tabularFigures,
                ),
              ),
              icon: const KijijiStiftIcon(
                StiftIconId.bolt,
                size: 18,
                color: KijijiTokens.surfaceEspresso,
              ),
              label: Text(
                _selectedAmountSats > 0
                    ? 'Zap ${formatGroupedInt(_selectedAmountSats)} sats'
                    : 'Enter amount',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
