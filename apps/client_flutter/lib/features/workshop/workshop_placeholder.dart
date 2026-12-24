/// Reserved Release 1.1 Workshop Surface (`lib/features/workshop/`).
///
/// Strictly isolated per `DAG-02`: ZERO imports from `lib/core/security/`, custody, wallet,
/// DM, or homework layers. Renders AI responses strictly as non-clickable plain text (`SEC-EXP-03`).

import 'package:material_ui/material_ui.dart';

import '../../presentation/widgets/stift_icon.dart';

class WorkshopReservedPlaceholder extends StatelessWidget {
  const WorkshopReservedPlaceholder({
    super.key,
    this.samplePlainTextAiAnswer,
  });

  /// Strictly rendered via plain non-interactive `Text` — zero auto-linked URLs/lightning/nostr URIs.
  final String? samplePlainTextAiAnswer;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: const Color(0xFFFFFFFF),
        borderRadius: BorderRadius.circular(22),
        boxShadow: const <BoxShadow>[
          BoxShadow(
            color: Color(0x0D1E1512),
            blurRadius: 10,
            offset: Offset(0, 2),
          ),
        ],
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          const Row(
            children: <Widget>[
              KijijiStiftIcon(
                StiftIconId.shield,
                size: 18,
                color: Color(0xFFF7931A),
              ),
              SizedBox(width: 8),
              Expanded(
                child: Text(
                  'Workshop · Community AI Helper',
                  style: TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w800,
                    color: Color(0xFF1E1512),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          const Text(
            'Community tools and a privacy-first helper. Never accesses your wallet, keys, or private messages.',
            style: TextStyle(
              fontSize: 13,
              height: 1.4,
              color: Color(0xFF5D4B43),
            ),
          ),
          if (samplePlainTextAiAnswer != null) ...<Widget>[
            const SizedBox(height: 14),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: const Color(0xFFFDFBF7),
                borderRadius: BorderRadius.circular(16),
              ),
              // SEC-EXP-03: non-clickable plain Text only (zero GestureDetector / InkWell / Linkify)
              child: Text(
                samplePlainTextAiAnswer!,
                key: const Key('workshop_ai_plain_text'),
                style: const TextStyle(
                  fontSize: 14,
                  height: 1.45,
                  color: Color(0xFF1E1512),
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}
