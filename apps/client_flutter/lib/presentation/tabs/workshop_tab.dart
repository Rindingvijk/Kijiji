/// Workshop Tab Body (`DAG-02` & `SEC-EXP-03` strictly preserved).
///
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.

import 'package:material_ui/material_ui.dart';

import '../../features/workshop/workshop_placeholder.dart';
import '../widgets/empty_state_sticker.dart';

class WorkshopTabBody extends StatelessWidget {
  const WorkshopTabBody({
    super.key,
    required this.plainTextAiAnswer,
  });

  final String? plainTextAiAnswer;

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 116),
      children: <Widget>[
        WorkshopReservedPlaceholder(
          samplePlainTextAiAnswer: plainTextAiAnswer,
        ),
        const SizedBox(height: 14),
        if (plainTextAiAnswer == null)
          const EmptyStateStickerView(
            key: Key('workshop_empty_sticker'),
            assetPath: 'assets/stickers/workshop_empty.png',
            title: 'Community Tools · Preview',
            subtitle:
                'Tap any quick prompt in the header to test plain-text community guidance — zero clickable links, zero wallet or message access.',
            imageSize: 152,
          ),
      ],
    );
  }
}
