/// Shop Management Sheet opened from Settings -> My Shop (`FINETUNE_ROUND_1_UX_SPEC.md` §7).
///
/// Strictly separated from the live POS charge keypad (which lives in `BitcoinAmountSheet(mode: shopPos)`
/// opened from Home -> My Shop · Open Till & Wallet -> Shop POS!):
/// 1. Edit Shop Profile shortcut (opens `EditProfilePage(initialShopTab: true)`)
/// 2. Customer Countertop Display link + 1-tap `Preview Customer Screen`
/// 3. Cashier Staff pairing (5-min receive-only code, 64-hex/demo claim & 1-tap Revoke)
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi` or `lib/core/security/` imports.

import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/screen_security_controller.dart';
import '../theme.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';
import 'customer_pos_display_screen.dart';

/// Opens the clipped rounded Shop Management sheet (`MODAL-CLIP-01`).
Future<void> showMerchantPosSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required HomeSnapshot snapshot,
  required VoidCallback onStateChanged,
  VoidCallback? onEditShopProfile,
  ScreenSecurityController? screenSecurity,
}) {
  return showRoundedCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return MerchantPosSheet(
        facade: facade,
        snapshot: snapshot,
        onStateChanged: onStateChanged,
        onEditShopProfile: onEditShopProfile,
        screenSecurity: screenSecurity,
      );
    },
  );
}

/// Alias matching Finetune Round 1 naming.
typedef ShopManagementSheet = MerchantPosSheet;

class MerchantPosSheet extends StatefulWidget {
  const MerchantPosSheet({
    super.key,
    required this.facade,
    required this.snapshot,
    required this.onStateChanged,
    this.onEditShopProfile,
    this.screenSecurity,
  });

  final AppRuntimeFacade facade;
  final HomeSnapshot snapshot;
  final VoidCallback onStateChanged;
  final VoidCallback? onEditShopProfile;
  final ScreenSecurityController? screenSecurity;

  @override
  State<MerchantPosSheet> createState() => _MerchantPosSheetState();
}

class _MerchantPosSheetState extends State<MerchantPosSheet> {
  static final RegExp _hex64Pattern = RegExp(r'^[0-9a-f]{64}$');

  final TextEditingController _staffPubkeyController = TextEditingController();
  ScreenSecurityController? _activeScreenSecurity;

  bool _copiedDisplayLink = false;
  String? _pendingPairingCode;
  String? _staffStatusMessage;
  String? _staffStatusTraceId;
  bool _staffStatusIsError = false;

  @override
  void initState() {
    super.initState();
    _activeScreenSecurity =
        widget.screenSecurity ??
        ScreenSecurityScope.readOf(context) ??
        ScreenSecurityController.shared;
    _activeScreenSecurity!.acquireSensitiveLock().ignore();
  }

  @override
  void didUpdateWidget(covariant MerchantPosSheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.screenSecurity, widget.screenSecurity)) {
      final ScreenSecurityController? previous = _activeScreenSecurity;
      final ScreenSecurityController next =
          widget.screenSecurity ??
          ScreenSecurityScope.readOf(context) ??
          ScreenSecurityController.shared;
      if (!identical(previous, next)) {
        _activeScreenSecurity = next;
        next.acquireSensitiveLock().ignore();
        previous?.releaseSensitiveLock().ignore();
      }
    }
  }

  @override
  void dispose() {
    _activeScreenSecurity?.releaseSensitiveLock().ignore();
    _activeScreenSecurity = null;
    _staffPubkeyController.clear();
    _staffPubkeyController.dispose();
    super.dispose();
  }

  static Widget _buildTraceIdLine(String? traceId, {Key? key}) {
    if (traceId == null || traceId.isEmpty) {
      return const SizedBox.shrink();
    }
    return Padding(
      padding: const EdgeInsets.only(top: 4),
      child: Directionality(
        textDirection: TextDirection.ltr,
        child: Text(
          'trace_id: $traceId',
          key: key,
          style: const TextStyle(
            fontSize: 11,
            fontFamily: 'monospace',
            color: KijijiTokens.inkSecondary,
          ),
        ),
      ),
    );
  }

  void _copyDisplayLink() {
    final String url = widget.facade.buildPosDisplayShareUrl();
    Clipboard.setData(ClipboardData(text: url)).ignore();
    setState(() => _copiedDisplayLink = true);
  }

  void _rotateDisplayLink() {
    widget.facade.rotatePosDisplayToken();
    setState(() => _copiedDisplayLink = false);
    widget.onStateChanged();
  }

  void _previewCustomerDisplay() {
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

  void _issueCashierCode() {
    final StaffPairingResult res = widget.facade.issueStaffPairing(
      shopPubkey: widget.facade.activeShopPubkey,
      role: 'cashier_pos',
    );
    setState(() {
      if (res.success && res.pairingCode != null) {
        _pendingPairingCode = res.pairingCode;
        _staffStatusMessage = res.message;
        _staffStatusTraceId = null;
        _staffStatusIsError = false;
      } else {
        _staffStatusMessage = res.errorCode != null
            ? '${res.message} (${res.errorCode})'
            : res.message;
        _staffStatusTraceId = res.traceId;
        _staffStatusIsError = true;
      }
    });
    widget.onStateChanged();
  }

  void _claimPendingPairing() {
    final String? code = _pendingPairingCode;
    if (code == null) return;

    final int nextSeq = widget.facade.loadMerchantStaff().length + 1;
    final String staffPubkey;
    if (widget.facade.supportsDemoBackupUnlock) {
      final String suffix = nextSeq.toRadixString(16).padLeft(4, '0');
      staffPubkey =
          'c0ffee00112233445566778899aabbccddeeff00112233445566778899aa$suffix';
    } else {
      final String entered = _staffPubkeyController.text.trim();
      if (!_hex64Pattern.hasMatch(entered)) {
        setState(() {
          _staffStatusMessage =
              'Enter a valid 64-character lowercase hex cashier device key.';
          _staffStatusTraceId = null;
          _staffStatusIsError = true;
        });
        return;
      }
      staffPubkey = entered;
    }

    final StaffPairingResult res = widget.facade.claimStaffPairing(
      pairingCode: code,
      staffPubkey: staffPubkey,
      displayName: 'Cashier Till #$nextSeq',
    );
    setState(() {
      if (res.success) {
        _pendingPairingCode = null;
        _staffPubkeyController.clear();
        _staffStatusMessage = res.message;
        _staffStatusTraceId = null;
        _staffStatusIsError = false;
      } else {
        _staffStatusMessage = res.errorCode != null
            ? '${res.message} (${res.errorCode})'
            : res.message;
        _staffStatusTraceId = res.traceId;
        _staffStatusIsError = true;
      }
    });
    widget.onStateChanged();
  }

  Future<void> _confirmAndRevokeStaff(MerchantStaffMember member) async {
    final bool? confirmed = await showDialog<bool>(
      context: context,
      builder: (BuildContext dialogContext) {
        return AlertDialog(
          key: const Key('pos_revoke_staff_confirm_dialog'),
          backgroundColor: KijijiTokens.surfaceCardWhite,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(22),
          ),
          title: const Text(
            'Revoke Cashier Access?',
            style: TextStyle(
              fontSize: 16.5,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          content: Text(
            '${member.displayName} will immediately lose receive-only POS access for ${widget.snapshot.shopName}.',
            style: const TextStyle(
              fontSize: 13.5,
              height: 1.4,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          actions: <Widget>[
            TextButton(
              key: const Key('pos_revoke_staff_cancel_btn'),
              style: TextButton.styleFrom(minimumSize: const Size(44, 44)),
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              key: const Key('pos_revoke_staff_confirm_btn'),
              style: FilledButton.styleFrom(
                backgroundColor: KijijiTokens.statusDanger,
                foregroundColor: const Color(0xFFFFFFFF),
                minimumSize: const Size(44, 44),
              ),
              onPressed: () => Navigator.of(dialogContext).pop(true),
              child: const Text('Revoke'),
            ),
          ],
        );
      },
    );
    if (!mounted || confirmed != true) {
      return;
    }
    _revokeStaff(member);
  }

  void _revokeStaff(MerchantStaffMember member) {
    final StaffPairingResult res = widget.facade.revokeStaffDelegation(
      shopPubkey: widget.facade.activeShopPubkey,
      staffPubkey: member.staffPubkey,
      autoPauseOffers: true,
    );
    setState(() {
      _staffStatusMessage = res.success
          ? res.message
          : '${res.message} (${res.errorCode ?? 'ERROR'})';
      _staffStatusTraceId = res.success ? null : res.traceId;
      _staffStatusIsError = !res.success;
    });
    widget.onStateChanged();
  }

  @override
  Widget build(BuildContext context) {
    final List<MerchantStaffMember> staffList =
        widget.facade.loadMerchantStaff();
    final String displayUrl = widget.facade.buildPosDisplayShareUrl();

    return RoundedSheetFrame(
      key: const Key('merchant_pos_sheet'),
      leading: Container(
        width: 38,
        height: 38,
        decoration: BoxDecoration(
          color: KijijiTokens.surfaceSunGold,
          borderRadius: BorderRadius.circular(12),
        ),
        child: const KijijiStiftIcon(
          StiftIconId.marketStall,
          size: 20,
          color: KijijiTokens.surfaceEspresso,
        ),
      ),
      title: 'My Shop · ${widget.snapshot.shopName}',
      subtitle: 'Shop Profile, Cashiers & Customer Display',
      closeButtonKey: const Key('shop_mgmt_close_btn'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          // 1. Edit Shop Profile Shortcut Card
          Container(
            key: const Key('shop_mgmt_profile_card'),
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceSunGold,
              borderRadius: BorderRadius.circular(18),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Text(
                  'Shop Profile',
                  style: TextStyle(
                    fontSize: 14.5,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                const SizedBox(height: 4),
                const Text(
                  'Update your shop photo, bio, market stall location, and payout Lightning Address.',
                  style: TextStyle(
                    fontSize: 12.5,
                    height: 1.35,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                if (widget.onEditShopProfile != null) ...<Widget>[
                  const SizedBox(height: 10),
                  FilledButton.icon(
                    key: const Key('shop_mgmt_edit_profile_btn'),
                    onPressed: () {
                      Navigator.of(context).pop();
                      widget.onEditShopProfile!();
                    },
                    icon: const KijijiStiftIcon(StiftIconId.edit, size: 17),
                    label: const Text('Edit Shop Profile'),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(height: 14),

          // 2. Customer Countertop Display Setup Card
          Container(
            key: const Key('shop_mgmt_display_card'),
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.circular(18),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Row(
                  children: <Widget>[
                    KijijiStiftIcon(
                      StiftIconId.tv,
                      size: 19,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                    SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        'Customer Countertop Display',
                        style: TextStyle(
                          fontSize: 14.5,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                const Text(
                  'Open this read-only link on a second phone or tablet at your counter. Customers see only the price and payment QR — never your wallet balance or keys.',
                  style: TextStyle(
                    fontSize: 12,
                    height: 1.4,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                const SizedBox(height: 8),
                Container(
                  width: double.infinity,
                  padding:
                      const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceCardWhite,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      displayUrl,
                      key: const Key('shop_mgmt_display_url_text'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 11.5,
                        fontFamily: 'monospace',
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 10),
                Row(
                  children: <Widget>[
                    Expanded(
                      child: OutlinedButton.icon(
                        key: const Key('shop_mgmt_copy_display_link_btn'),
                        onPressed: _copyDisplayLink,
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(44, 42),
                          padding: const EdgeInsets.symmetric(horizontal: 10),
                        ),
                        icon: KijijiStiftIcon(
                          _copiedDisplayLink
                              ? StiftIconId.check
                              : StiftIconId.link,
                          size: 16,
                        ),
                        label: Text(
                          _copiedDisplayLink ? 'Link Copied' : 'Copy Link',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: FilledButton.icon(
                        key: const Key('shop_mgmt_preview_display_btn'),
                        onPressed: _previewCustomerDisplay,
                        style: FilledButton.styleFrom(
                          minimumSize: const Size(44, 42),
                          padding: const EdgeInsets.symmetric(horizontal: 10),
                        ),
                        icon: const KijijiStiftIcon(
                          StiftIconId.expand,
                          size: 16,
                        ),
                        label: const Text(
                          'Preview Screen',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                    ),
                  ],
                ),
                Align(
                  alignment: AlignmentDirectional.centerEnd,
                  child: TextButton.icon(
                    key: const Key('shop_mgmt_rotate_display_link_btn'),
                    onPressed: _rotateDisplayLink,
                    icon: const KijijiStiftIcon(StiftIconId.refresh, size: 15),
                    label: const Text('Reset Display Link'),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),

          // 3. Cashier Staff Section (ZERO POS keypad in Settings!)
          Container(
            key: const Key('shop_mgmt_staff_card'),
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceEditorialTint,
              borderRadius: BorderRadius.circular(18),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Text(
                  'Cashier Staff',
                  style: TextStyle(
                    fontSize: 14.5,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                const SizedBox(height: 4),
                const Text(
                  'Receive-Only Cashiers can charge customers from their till, but can never spend funds, change payout addresses, or view recovery words.',
                  style: TextStyle(
                    fontSize: 12,
                    height: 1.4,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                const SizedBox(height: 12),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    key: const Key('pos_issue_staff_code_btn'),
                    onPressed: _issueCashierCode,
                    icon: const KijijiStiftIcon(StiftIconId.qrScan, size: 18),
                    label: const Text('Issue 5-Min Cashier Code'),
                  ),
                ),
                if (_pendingPairingCode != null) ...<Widget>[
                  const SizedBox(height: 12),
                  Container(
                    key: const Key('pos_pairing_code_card'),
                    width: double.infinity,
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: KijijiTokens.surfaceSunGold,
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        const Text(
                          '5-MIN RECEIVE-ONLY PAIRING CODE',
                          style: TextStyle(
                            fontSize: 10,
                            fontWeight: FontWeight.w800,
                            letterSpacing: 0.6,
                            color: KijijiTokens.inkSecondary,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Directionality(
                          textDirection: TextDirection.ltr,
                          child: Text(
                            _pendingPairingCode!,
                            key: const Key('pos_pairing_code_text'),
                            style: const TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w800,
                              fontFamily: 'monospace',
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                        ),
                        if (!widget.facade.supportsDemoBackupUnlock) ...<Widget>[
                          const SizedBox(height: 8),
                          TextField(
                            key: const Key('pos_staff_pubkey_input'),
                            controller: _staffPubkeyController,
                            autocorrect: false,
                            enableSuggestions: false,
                            style: const TextStyle(
                              fontSize: 12,
                              fontFamily: 'monospace',
                            ),
                            decoration: InputDecoration(
                              labelText: 'Cashier Device Key (64-hex)',
                              hintText: 'Paste 64-char lowercase hex key',
                              filled: true,
                              fillColor: KijijiTokens.surfaceCardWhite,
                              border: OutlineInputBorder(
                                borderRadius: BorderRadius.circular(12),
                                borderSide: BorderSide.none,
                              ),
                            ),
                          ),
                        ],
                        const SizedBox(height: 8),
                        SizedBox(
                          width: double.infinity,
                          child: FilledButton(
                            key: const Key('pos_claim_pairing_btn'),
                            onPressed: _claimPendingPairing,
                            child: Text(
                              widget.facade.supportsDemoBackupUnlock
                                  ? 'Pair Cashier Device'
                                  : 'Pair Staff Device',
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
                if (_staffStatusMessage != null) ...<Widget>[
                  const SizedBox(height: 10),
                  Container(
                    key: const Key('pos_staff_status_banner'),
                    width: double.infinity,
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: _staffStatusIsError
                          ? KijijiTokens.statusDangerTint
                          : KijijiTokens.statusPositiveTint,
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          _staffStatusMessage!,
                          style: TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w700,
                            color: _staffStatusIsError
                                ? KijijiTokens.statusDanger
                                : KijijiTokens.statusPositiveInk,
                          ),
                        ),
                        if (_staffStatusIsError)
                          _buildTraceIdLine(
                            _staffStatusTraceId,
                            key: const Key('pos_staff_error_trace_id'),
                          ),
                      ],
                    ),
                  ),
                ],
                const SizedBox(height: 14),
                const Text(
                  'PAIRED CASHIERS',
                  style: TextStyle(
                    fontSize: 10.5,
                    fontWeight: FontWeight.w800,
                    letterSpacing: 0.7,
                    color: KijijiTokens.inkMuted,
                  ),
                ),
                const SizedBox(height: 8),
                if (staffList.isEmpty)
                  const Padding(
                    padding: EdgeInsets.symmetric(vertical: 4),
                    child: Text(
                      'No cashiers paired yet. Issue a 5-minute code above to add a receive-only till device.',
                      style: TextStyle(
                        fontSize: 12.5,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  )
                else
                  ...staffList.map((MerchantStaffMember member) {
                    final String shortKey = member.staffPubkey.length >= 12
                        ? '${member.staffPubkey.substring(0, 8)}…${member.staffPubkey.substring(member.staffPubkey.length - 4)}'
                        : member.staffPubkey;
                    return Container(
                      key: Key('pos_staff_row_${member.staffPubkey}'),
                      margin: const EdgeInsets.only(bottom: 8),
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: KijijiTokens.surfaceCardWhite,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: Row(
                        children: <Widget>[
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Text(
                                  member.displayName,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 13.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                                Text(
                                  '${member.role == 'shop_manager' ? 'Shop Manager' : 'Receive-Only Cashier'} · $shortKey',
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
                          const SizedBox(width: 8),
                          if (member.isRevoked)
                            Container(
                              key: Key(
                                'pos_staff_revoked_${member.staffPubkey}',
                              ),
                              padding: const EdgeInsets.symmetric(
                                horizontal: 10,
                                vertical: 5,
                              ),
                              decoration: BoxDecoration(
                                color: KijijiTokens.statusDangerTint,
                                borderRadius: BorderRadius.circular(999),
                              ),
                              child: const Text(
                                'Revoked',
                                style: TextStyle(
                                  fontSize: 11.5,
                                  fontWeight: FontWeight.w800,
                                  color: KijijiTokens.statusDanger,
                                ),
                              ),
                            )
                          else
                            FilledButton(
                              key: Key('pos_revoke_staff_${member.staffPubkey}'),
                              onPressed: () =>
                                  _confirmAndRevokeStaff(member).ignore(),
                              style: FilledButton.styleFrom(
                                backgroundColor:
                                    KijijiTokens.statusDanger,
                                foregroundColor: const Color(0xFFFFFFFF),
                                minimumSize: const Size(44, 44),
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 12,
                                  vertical: 6,
                                ),
                              ),
                              child: const Text(
                                'Revoke',
                                maxLines: 1,
                                softWrap: false,
                                style: TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w800,
                                ),
                              ),
                            ),
                        ],
                      ),
                    );
                  }),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
