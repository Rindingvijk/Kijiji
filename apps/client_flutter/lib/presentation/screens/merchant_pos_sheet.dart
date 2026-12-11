/// Interactive Merchant POS & Decision A1 Staff Delegation Bottom Sheet.
///
/// - Tab 1 (`POS Till`): Generate Spark/BOLT11 POS invoices rendered inside high-contrast
///   `qrQuietZoneBackground` (`#FFFFFF`) card with copyable invoice string.
/// - Tab 2 (`Staff · Decision A1`): Issue 5-minute Receive-Only Cashier pairing codes,
///   pair cashier devices, inspect active staff, and revoke delegations in 1 tap (auto-pausing offers).
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi` or `lib/core/security/` imports.

import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';

Future<void> showMerchantPosSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required HomeSnapshot snapshot,
  required VoidCallback onStateChanged,
}) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    backgroundColor: BitcoinBabiesTokens.surfaceCardWhite,
    shape: const RoundedRectangleBorder(
      borderRadius: BorderRadius.vertical(
        top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius),
      ),
    ),
    builder: (BuildContext sheetContext) {
      return MerchantPosSheet(
        facade: facade,
        snapshot: snapshot,
        onStateChanged: onStateChanged,
      );
    },
  );
}

class MerchantPosSheet extends StatefulWidget {
  const MerchantPosSheet({
    super.key,
    required this.facade,
    required this.snapshot,
    required this.onStateChanged,
  });

  final AppRuntimeFacade facade;
  final HomeSnapshot snapshot;
  final VoidCallback onStateChanged;

  @override
  State<MerchantPosSheet> createState() => _MerchantPosSheetState();
}

class _MerchantPosSheetState extends State<MerchantPosSheet> {
  static final RegExp _hex64Pattern = RegExp(r'^[0-9a-f]{64}$');

  int _activeTab = 0; // 0 = POS Till, 1 = Staff · Decision A1
  final TextEditingController _amountController =
      TextEditingController(text: '2500');
  final TextEditingController _staffPubkeyController = TextEditingController();
  WalletOperationResult? _invoiceResult;
  bool _copiedInvoice = false;

  String? _pendingPairingCode;
  String? _staffStatusMessage;
  String? _staffStatusTraceId;
  bool _staffStatusIsError = false;

  @override
  void dispose() {
    _amountController.dispose();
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
            color: BitcoinBabiesTokens.inkSecondary,
          ),
        ),
      ),
    );
  }

  void _generateInvoice() {
    final int sats = int.tryParse(_amountController.text.trim()) ?? 0;
    final WalletOperationResult res = widget.facade.createMerchantPosInvoice(
      shopPubkey: widget.facade.activeShopPubkey,
      actorRole: 'merchant_owner',
      staffPubkey: null,
      amountSats: sats,
    );
    setState(() {
      _invoiceResult = res;
      _copiedInvoice = false;
    });
    widget.onStateChanged();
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
              'Enter a valid 64-character lowercase hex cashier device pubkey.';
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
    final double maxH = MediaQuery.of(context).size.height * 0.88;
    return ConstrainedBox(
      key: const Key('merchant_pos_sheet'),
      constraints: BoxConstraints(maxHeight: maxH),
      child: SingleChildScrollView(
        padding: EdgeInsets.fromLTRB(
          18,
          16,
          18,
          MediaQuery.of(context).viewInsets.bottom + 24,
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Center(
              child: Container(
                width: 40,
                height: 4,
                margin: const EdgeInsets.only(bottom: 12),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.surfaceCappuccino,
                  borderRadius: BorderRadius.circular(999),
                ),
              ),
            ),
            Row(
              children: <Widget>[
                Container(
                  width: 38,
                  height: 38,
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.surfaceSunGold,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: const Icon(
                    Icons.point_of_sale_outlined,
                    size: 20,
                    color: BitcoinBabiesTokens.surfaceEspresso,
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        '${widget.snapshot.shopName} · Spark POS',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 16.5,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                      const Text(
                        'Receive-Only Till & Decision A1 Staff Delegation',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 11.5,
                          color: BitcoinBabiesTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
                IconButton(
                  tooltip: 'Close',
                  icon: const Icon(Icons.close, size: 20),
                  onPressed: () => Navigator.of(context).pop(),
                ),
              ],
            ),
            const SizedBox(height: 12),

            // 2-Tab Segmented Switcher
            Container(
              padding: const EdgeInsets.all(3),
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.surfacePaper,
                borderRadius: BorderRadius.circular(999),
              ),
              child: Row(
                children: <Widget>[
                  _buildSegment(
                    key: const Key('pos_tab_till'),
                    label: 'POS Till',
                    selected: _activeTab == 0,
                    onTap: () => setState(() => _activeTab = 0),
                  ),
                  _buildSegment(
                    key: const Key('pos_tab_staff'),
                    label: 'Staff · Decision A1',
                    selected: _activeTab == 1,
                    onTap: () => setState(() => _activeTab = 1),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 14),

            if (_activeTab == 0) _buildPosTillTab() else _buildStaffTab(),
          ],
        ),
      ),
    );
  }

  Widget _buildSegment({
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
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 8),
            child: Text(
              label,
              textAlign: TextAlign.center,
              maxLines: 1,
              softWrap: false,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 12.5,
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

  Widget _buildPosTillTab() {
    final WalletOperationResult? res = _invoiceResult;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        TextField(
          key: const Key('pos_amount_input'),
          controller: _amountController,
          keyboardType: TextInputType.number,
          decoration: InputDecoration(
            labelText: 'Charge Amount (sats)',
            filled: true,
            fillColor: BitcoinBabiesTokens.surfaceEditorialTint,
            border: OutlineInputBorder(
              borderRadius: BorderRadius.circular(14),
              borderSide: BorderSide.none,
            ),
          ),
        ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          runSpacing: 6,
          children: const <int>[500, 1000, 2500, 5000].map((int preset) {
            return ActionChip(
              label: Text(
                '${formatGroupedInt(preset)} sats',
                style: const TextStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w700,
                  fontFeatures: BitcoinBabiesTokens.tabularFigures,
                ),
              ),
              backgroundColor: BitcoinBabiesTokens.surfacePaper,
              side: BorderSide.none,
              onPressed: () {
                _amountController.text = '$preset';
              },
            );
          }).toList(),
        ),
        const SizedBox(height: 12),
        SizedBox(
          width: double.infinity,
          child: FilledButton(
            key: const Key('pos_generate_invoice_btn'),
            onPressed: _generateInvoice,
            child: const Text('Generate POS Invoice'),
          ),
        ),
        if (res != null && !res.success) ...<Widget>[
          const SizedBox(height: 12),
          Container(
            key: const Key('pos_error_banner'),
            width: double.infinity,
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.statusDangerTint,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  res.errorCode != null
                      ? '${res.message} (${res.errorCode})'
                      : res.message,
                  style: const TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w700,
                    color: BitcoinBabiesTokens.statusDanger,
                  ),
                ),
                _buildTraceIdLine(
                  res.traceId,
                  key: const Key('pos_error_trace_id'),
                ),
              ],
            ),
          ),
        ],
        if (res != null && res.success && res.invoiceOrReceipt != null) ...<Widget>[
          const SizedBox(height: 14),
          // Strictly high-contrast qrQuietZoneBackground (#FFFFFF) + dark modules (#1E1512)
          Container(
            key: const Key('pos_invoice_qr_card'),
            width: double.infinity,
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.qrQuietZoneBackground,
              borderRadius: BorderRadius.circular(18),
              boxShadow: BitcoinBabiesTokens.cardShadow,
            ),
            child: Column(
              children: <Widget>[
                const Icon(
                  Icons.qr_code_2,
                  size: 112,
                  color: BitcoinBabiesTokens.qrQuietZoneModules,
                ),
                const SizedBox(height: 8),
                Text(
                  res.message,
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    fontSize: 13.5,
                    fontWeight: FontWeight.w800,
                    color: BitcoinBabiesTokens.qrQuietZoneModules,
                  ),
                ),
                const SizedBox(height: 6),
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    res.invoiceOrReceipt!,
                    key: const Key('pos_invoice_text'),
                    textAlign: TextAlign.center,
                    maxLines: 3,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 11.5,
                      fontFamily: 'monospace',
                      color: BitcoinBabiesTokens.inkSecondary,
                    ),
                  ),
                ),
                const SizedBox(height: 10),
                OutlinedButton.icon(
                  key: const Key('pos_copy_invoice_btn'),
                  onPressed: () {
                    Clipboard.setData(
                      ClipboardData(text: res.invoiceOrReceipt!),
                    ).ignore();
                    setState(() => _copiedInvoice = true);
                  },
                  icon: const Icon(Icons.copy_outlined, size: 16),
                  label: Text(_copiedInvoice ? 'Invoice Copied' : 'Copy Invoice'),
                ),
              ],
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildStaffTab() {
    final List<MerchantStaffMember> staffList = widget.facade.loadMerchantStaff();

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Container(
          width: double.infinity,
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: BitcoinBabiesTokens.surfaceEditorialTint,
            borderRadius: BorderRadius.circular(14),
          ),
          child: const Text(
            'Decision A1 Receive-Only Cashiers can create POS invoices for your shop but can NEVER spend funds, edit payout addresses, or view recovery words.',
            style: TextStyle(
              fontSize: 12,
              height: 1.4,
              color: BitcoinBabiesTokens.inkSecondary,
            ),
          ),
        ),
        const SizedBox(height: 12),
        SizedBox(
          width: double.infinity,
          child: FilledButton.icon(
            key: const Key('pos_issue_staff_code_btn'),
            onPressed: _issueCashierCode,
            icon: const Icon(Icons.qr_code_scanner_outlined, size: 18),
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
              color: BitcoinBabiesTokens.surfaceSunGold,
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
                    color: BitcoinBabiesTokens.inkSecondary,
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
                      color: BitcoinBabiesTokens.inkPrimary,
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
                      labelText: 'Cashier Device Pubkey (64-hex)',
                      hintText: 'Paste 64-char lowercase hex pubkey',
                      filled: true,
                      fillColor: BitcoinBabiesTokens.surfaceCardWhite,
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
                  ? BitcoinBabiesTokens.statusDangerTint
                  : BitcoinBabiesTokens.statusPositiveTint,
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
                        ? BitcoinBabiesTokens.statusDanger
                        : BitcoinBabiesTokens.statusPositive,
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
          'SHOP STAFF',
          style: TextStyle(
            fontSize: 10.5,
            fontWeight: FontWeight.w800,
            letterSpacing: 0.7,
            color: BitcoinBabiesTokens.inkMuted,
          ),
        ),
        const SizedBox(height: 8),
        if (staffList.isEmpty)
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 8),
            child: Text(
              'No cashiers paired yet. Issue a 5-minute code above to add a receive-only till device.',
              style: TextStyle(
                fontSize: 12.5,
                color: BitcoinBabiesTokens.inkSecondary,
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
                color: BitcoinBabiesTokens.surfacePaper,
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
                            color: BitcoinBabiesTokens.inkPrimary,
                          ),
                        ),
                        Text(
                          '${member.role == 'shop_manager' ? 'Shop Manager' : 'Receive-Only Cashier'} · $shortKey',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 11.5,
                            color: BitcoinBabiesTokens.inkSecondary,
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 8),
                  if (member.isRevoked)
                    Container(
                      key: Key('pos_staff_revoked_${member.staffPubkey}'),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 5,
                      ),
                      decoration: BoxDecoration(
                        color: BitcoinBabiesTokens.statusDangerTint,
                        borderRadius: BorderRadius.circular(999),
                      ),
                      child: const Text(
                        'Revoked',
                        style: TextStyle(
                          fontSize: 11.5,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.statusDanger,
                        ),
                      ),
                    )
                  else
                    FilledButton(
                      key: Key('pos_revoke_staff_${member.staffPubkey}'),
                      onPressed: () => _revokeStaff(member),
                      style: FilledButton.styleFrom(
                        backgroundColor: BitcoinBabiesTokens.statusDanger,
                        foregroundColor: const Color(0xFFFFFFFF),
                        minimumSize: const Size(44, 34),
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
    );
  }
}
