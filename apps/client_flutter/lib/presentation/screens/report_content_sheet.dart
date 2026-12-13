/// Confidential NIP-56 / NIP-59 Moderation Report Bottom Sheet.
///
/// Features:
/// - Double-ephemeral Gift-Wrap assurance (`Your npub is never exposed`)
/// - Canonical moderation categories (`spam`, `scam_or_phishing`, `harassment`,
///   `csam_or_illegal`, `impersonation`)
/// - Confirmation banner with LTR monospace `trace_id:`
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `lib/core/security/`, or `rust_ffi_runtime_facade.dart`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';

Future<void> showReportContentSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required String targetRef,
  required String targetLabel,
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
      return ReportContentSheet(
        facade: facade,
        targetRef: targetRef,
        targetLabel: targetLabel,
      );
    },
  );
}

class ReportContentSheet extends StatefulWidget {
  const ReportContentSheet({
    super.key,
    required this.facade,
    required this.targetRef,
    required this.targetLabel,
  });

  final AppRuntimeFacade facade;
  final String targetRef;
  final String targetLabel;

  @override
  State<ReportContentSheet> createState() => _ReportContentSheetState();
}

class _ReportContentSheetState extends State<ReportContentSheet> {
  static const List<({String id, String title, String subtitle})> _categories =
      <({String id, String title, String subtitle})>[
    (
      id: 'spam',
      title: 'Spam',
      subtitle: 'Repetitive ads, floods, or irrelevant promotion',
    ),
    (
      id: 'scam_or_phishing',
      title: 'Scam / Phishing',
      subtitle: 'Fake giveaways, seed-phrase traps, or payout spoofing',
    ),
    (
      id: 'harassment',
      title: 'Harassment',
      subtitle: 'Abusive targeting, threats, or doxxing attempts',
    ),
    (
      id: 'csam_or_illegal',
      title: 'Illegal / Unsafe',
      subtitle: 'Severe harm or illegal content requiring urgent removal',
    ),
    (
      id: 'impersonation',
      title: 'Impersonation',
      subtitle: 'Pretending to be a verified merchant or steward',
    ),
  ];

  String _selectedCategory = 'scam_or_phishing';
  ReportOperationResult? _result;

  void _submit() {
    final ReportOperationResult res = widget.facade.submitConfidentialReport(
      category: _selectedCategory,
      targetRef: widget.targetRef,
    );
    setState(() => _result = res);
  }

  @override
  Widget build(BuildContext context) {
    final double maxH = MediaQuery.of(context).size.height * 0.88;
    final ReportOperationResult? res = _result;

    return ConstrainedBox(
      key: const Key('report_content_sheet'),
      constraints: BoxConstraints(maxHeight: maxH),
      child: SingleChildScrollView(
        padding: EdgeInsets.fromLTRB(
          16,
          14,
          16,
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
                  width: 36,
                  height: 36,
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.surfaceEspresso,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: const Icon(
                    Icons.flag_outlined,
                    size: 19,
                    color: BitcoinBabiesTokens.accentBitcoin,
                  ),
                ),
                const SizedBox(width: 10),
                const Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        'Confidential Report',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                      Text(
                        'Anonymous NIP-56 / NIP-59 Steward Alert',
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
                  key: const Key('report_close_btn'),
                  tooltip: 'Close',
                  icon: const Icon(Icons.close, size: 20),
                  onPressed: () => Navigator.of(context).pop(),
                ),
              ],
            ),
            const SizedBox(height: 10),

            // Privacy Assurance Banner
            Container(
              key: const Key('report_privacy_assurance'),
              width: double.infinity,
              padding: const EdgeInsets.all(11),
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.statusPositiveTint,
                borderRadius: BorderRadius.circular(14),
              ),
              child: const Row(
                children: <Widget>[
                  Icon(
                    Icons.verified_user_outlined,
                    size: 18,
                    color: BitcoinBabiesTokens.statusPositive,
                  ),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Double-ephemeral Gift-Wrap to Stewards · Your npub is never exposed',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w700,
                        color: BitcoinBabiesTokens.statusPositive,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 10),

            // Target Summary
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: BitcoinBabiesTokens.surfacePaper,
                borderRadius: BorderRadius.circular(12),
              ),
              child: Text(
                'Reporting: ${widget.targetLabel}',
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: BitcoinBabiesTokens.inkSecondary,
                ),
              ),
            ),
            const SizedBox(height: 12),

            if (res != null && res.success) ...<Widget>[
              Container(
                key: const Key('report_confirmation_banner'),
                width: double.infinity,
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.statusPositiveTint,
                  borderRadius: BorderRadius.circular(14),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      res.message,
                      style: const TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w800,
                        color: BitcoinBabiesTokens.statusPositive,
                      ),
                    ),
                    if (res.traceId != null && res.traceId!.isNotEmpty) ...<Widget>[
                      const SizedBox(height: 6),
                      Directionality(
                        textDirection: TextDirection.ltr,
                        child: Text(
                          'trace_id: ${res.traceId!}',
                          key: const Key('report_trace_id'),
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
              const SizedBox(height: 12),
              SizedBox(
                width: double.infinity,
                child: FilledButton(
                  onPressed: () => Navigator.of(context).pop(),
                  child: const Text('Done'),
                ),
              ),
            ] else ...<Widget>[
              ..._categories.map((cat) {
                final bool selected = _selectedCategory == cat.id;
                return Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Material(
                    color: selected
                        ? BitcoinBabiesTokens.surfaceSunGold
                        : BitcoinBabiesTokens.surfaceEditorialTint,
                    borderRadius: BorderRadius.circular(14),
                    child: InkWell(
                      key: Key('report_cat_${cat.id}'),
                      onTap: () => setState(() => _selectedCategory = cat.id),
                      borderRadius: BorderRadius.circular(14),
                      child: Padding(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 10,
                        ),
                        child: Row(
                          children: <Widget>[
                            Icon(
                              selected
                                  ? Icons.radio_button_checked
                                  : Icons.radio_button_off,
                              size: 18,
                              color: BitcoinBabiesTokens.surfaceEspresso,
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: <Widget>[
                                  Text(
                                    cat.title,
                                    style: const TextStyle(
                                      fontSize: 13.5,
                                      fontWeight: FontWeight.w800,
                                      color: BitcoinBabiesTokens.inkPrimary,
                                    ),
                                  ),
                                  Text(
                                    cat.subtitle,
                                    style: const TextStyle(
                                      fontSize: 11.5,
                                      color: BitcoinBabiesTokens.inkSecondary,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),
                );
              }),
              if (res != null && !res.success) ...<Widget>[
                const SizedBox(height: 6),
                Container(
                  key: const Key('report_error_banner'),
                  width: double.infinity,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.statusDangerTint,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        res.errorCode != null
                            ? '${res.message} (${res.errorCode})'
                            : res.message,
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w700,
                          color: BitcoinBabiesTokens.statusDanger,
                        ),
                      ),
                      if (res.traceId != null &&
                          res.traceId!.isNotEmpty) ...<Widget>[
                        const SizedBox(height: 4),
                        Directionality(
                          textDirection: TextDirection.ltr,
                          child: Text(
                            'trace_id: ${res.traceId!}',
                            key: const Key('report_error_trace_id'),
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
              const SizedBox(height: 12),
              SizedBox(
                width: double.infinity,
                child: FilledButton(
                  key: const Key('report_submit_btn'),
                  onPressed: _submit,
                  child: const Text('Send Confidential Report'),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
