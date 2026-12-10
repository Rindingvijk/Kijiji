/// Reserved Release 1.1 Workshop Surface (`lib/features/workshop/`).
///
/// Strictly isolated per `DAG-02`: ZERO imports from `lib/core/security/`, custody, wallet,
/// DM, or homework layers. Renders AI responses strictly as non-clickable plain text (`SEC-EXP-03`).

import 'package:material_ui/material_ui.dart';

class WorkshopReservedPlaceholder extends StatelessWidget {
  const WorkshopReservedPlaceholder({
    super.key,
    this.samplePlainTextAiAnswer,
  });

  /// Strictly rendered via plain non-interactive `Text` — zero auto-linked URLs/lightning/nostr URIs.
  final String? samplePlainTextAiAnswer;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Text(
            'Workshop · Coming in Release 1.1',
            style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 8),
          const Text(
            'Sandboxed community tools & opt-in privacy-first assistant (disabled in MVP 1.0).',
          ),
          if (samplePlainTextAiAnswer != null) ...<Widget>[
            const SizedBox(height: 12),
            // SEC-EXP-03: non-clickable plain Text only (zero GestureDetector / Link / SelectableLinkify)
            Text(
              samplePlainTextAiAnswer!,
              key: const Key('workshop_ai_plain_text'),
            ),
          ],
        ],
      ),
    );
  }
}
