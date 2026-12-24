/// Strictly `DAG-02` & `SEC-EXP-03` Isolated Local AI Assistant Drawer (`ADR-0006` §11.1).
///
/// Architectural Isolation (`DAG-02`):
/// - Imports ONLY `package:material_ui/material_ui.dart`, `../../presentation/theme.dart`,
///   `../../presentation/widgets/rounded_sheet.dart`, and `../../presentation/widgets/stift_icon.dart`.
/// - ZERO imports of `app_runtime_facade.dart`, `core/security/`, wallet, custody, DM,
///   or Classroom homework layers!
/// - Renders AI responses strictly via non-clickable plain `Text` (`SEC-EXP-03`,
///   `Key('workshop_ai_plain_text')` — zero links, zero Markdown/HTML, zero tap handlers).

import 'package:material_ui/material_ui.dart';

import '../../presentation/theme.dart';
import '../../presentation/widgets/rounded_sheet.dart';
import '../../presentation/widgets/stift_icon.dart';

/// Plain-text response tuple passed from the host into the strictly isolated AI drawer.
typedef LocalAiPlainTextCallback = ({
  bool success,
  String answerPlainText,
  String disclaimer,
}) Function(String prompt);

Future<void> showWorkshopLocalAiSheet({
  required BuildContext context,
  required LocalAiPlainTextCallback onAskPrompt,
  String? initialPrompt,
}) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    useSafeArea: false,
    backgroundColor: Colors.transparent,
    builder: (BuildContext _) {
      return WorkshopLocalAiSheet(
        onAskPrompt: onAskPrompt,
        initialPrompt: initialPrompt,
      );
    },
  );
}

class _LocalAiBubble {
  const _LocalAiBubble({
    required this.isUser,
    required this.plainText,
  });

  final bool isUser;
  final String plainText;
}

class WorkshopLocalAiSheet extends StatefulWidget {
  const WorkshopLocalAiSheet({
    super.key,
    required this.onAskPrompt,
    this.initialPrompt,
  });

  final LocalAiPlainTextCallback onAskPrompt;
  final String? initialPrompt;

  @override
  State<WorkshopLocalAiSheet> createState() => _WorkshopLocalAiSheetState();
}

class _WorkshopLocalAiSheetState extends State<WorkshopLocalAiSheet> {
  static const double _kInitialExtent = 0.82;
  static const double _kMaxExtent = 1.0;

  static const List<String> _starterPrompts = <String>[
    'How do sats work?',
    'Backup checklist',
    'Market tips',
  ];

  final TextEditingController _inputController = TextEditingController();
  final List<_LocalAiBubble> _messages = <_LocalAiBubble>[];
  double _sheetExtent = _kInitialExtent;
  String _disclaimer =
      'Plain-text helper · Never accesses wallet, keys, or DMs.';

  @override
  void initState() {
    super.initState();
    final String? initial = widget.initialPrompt?.trim();
    if (initial != null && initial.isNotEmpty) {
      _submitPrompt(initial);
    }
  }

  @override
  void dispose() {
    _inputController.dispose();
    super.dispose();
  }

  void _submitPrompt(String rawPrompt) {
    final String clean = rawPrompt.trim();
    if (clean.isEmpty) return;
    final ({bool success, String answerPlainText, String disclaimer}) res =
        widget.onAskPrompt(clean);
    setState(() {
      _messages.add(_LocalAiBubble(isUser: true, plainText: clean));
      _messages.add(
        _LocalAiBubble(
          isUser: false,
          plainText: res.answerPlainText.trim(),
        ),
      );
      if (res.disclaimer.trim().isNotEmpty) {
        _disclaimer = res.disclaimer.trim();
      }
    });
    _inputController.clear();
  }

  @override
  Widget build(BuildContext context) {
    final double expandProgress =
        ((_sheetExtent - _kInitialExtent) / (_kMaxExtent - _kInitialExtent))
            .clamp(0.0, 1.0);
    final double topRadius = KijijiTokens.sheetTopRadius * (1.0 - expandProgress);
    final double padTop = MediaQuery.paddingOf(context).top;
    final double viewPadTop = MediaQuery.viewPaddingOf(context).top;
    final double topSafe = viewPadTop > padTop ? viewPadTop : padTop;
    final double bottomInset = MediaQuery.viewInsetsOf(context).bottom;
    final double bottomSafe = effectiveBottomSafeInset(context);

    // Identify the latest assistant message index so Key('workshop_ai_plain_text') stays unique.
    int latestAssistantIndex = -1;
    for (int i = _messages.length - 1; i >= 0; i--) {
      if (!_messages[i].isUser) {
        latestAssistantIndex = i;
        break;
      }
    }

    return DraggableScrollableSheet(
      initialChildSize: _kInitialExtent,
      minChildSize: 0.52,
      maxChildSize: _kMaxExtent,
      snap: true,
      snapSizes: const <double>[_kInitialExtent, _kMaxExtent],
      builder: (BuildContext context, ScrollController scrollController) {
        return NotificationListener<DraggableScrollableNotification>(
          onNotification: (DraggableScrollableNotification n) {
            if ((n.extent - _sheetExtent).abs() > 0.008) {
              setState(() => _sheetExtent = n.extent);
            }
            return false;
          },
          child: Container(
            key: const Key('workshop_local_ai_sheet'),
            decoration: BoxDecoration(
              color: KijijiTokens.surfacePaper,
              borderRadius: BorderRadius.vertical(
                top: Radius.circular(topRadius),
              ),
            ),
            child: Column(
              children: <Widget>[
                SizedBox(height: topSafe * expandProgress + 8),
                Container(
                  width: 38,
                  height: 4,
                  decoration: BoxDecoration(
                    color: KijijiTokens.inkMuted.withValues(alpha: 0.35),
                    borderRadius: BorderRadius.circular(999),
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 10, 10, 10),
                  child: Row(
                    children: <Widget>[
                      Container(
                        width: 36,
                        height: 36,
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfaceSunGold,
                          borderRadius: BorderRadius.circular(12),
                        ),
                        child: const Center(
                          child: KijijiStiftIcon(
                            StiftIconId.sparkle,
                            size: 18,
                            color: KijijiTokens.surfaceEspresso,
                          ),
                        ),
                      ),
                      const SizedBox(width: 10),
                      const Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              'Local AI Helper',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                fontSize: 15.5,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                            Text(
                              'Plain-text helper · Never accesses wallet, keys, or DMs',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                fontSize: 11.5,
                                color: KijijiTokens.inkSecondary,
                              ),
                            ),
                          ],
                        ),
                      ),
                      IconButton(
                        key: const Key('workshop_local_ai_close_btn'),
                        tooltip: 'Close',
                        onPressed: () => Navigator.of(context).maybePop(),
                        icon: const KijijiStiftIcon(
                          StiftIconId.close,
                          size: 20,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                    ],
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
                  child: Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 11,
                      vertical: 8,
                    ),
                    decoration: BoxDecoration(
                      color: KijijiTokens.surfaceCardWhite,
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: Row(
                      children: <Widget>[
                        const KijijiStiftIcon(
                          StiftIconId.shield,
                          size: 15,
                          color: KijijiTokens.accentBitcoin,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            _disclaimer,
                            style: const TextStyle(
                              fontSize: 11.5,
                              height: 1.35,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
                Expanded(
                  child: ListView(
                    controller: scrollController,
                    padding: const EdgeInsets.fromLTRB(16, 4, 16, 12),
                    children: <Widget>[
                      if (_messages.isEmpty) ...<Widget>[
                        const Padding(
                          padding: EdgeInsets.only(top: 12, bottom: 10),
                          child: Text(
                            'Try a starter question:',
                            style: TextStyle(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                        ),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: _starterPrompts.map((String q) {
                            return ActionChip(
                              key: Key('workshop_ai_starter_$q'),
                              label: Text(q),
                              backgroundColor: KijijiTokens.surfaceCardWhite,
                              side: BorderSide.none,
                              onPressed: () => _submitPrompt(q),
                            );
                          }).toList(),
                        ),
                      ] else
                        for (int i = 0; i < _messages.length; i++)
                          Align(
                            alignment: _messages[i].isUser
                                ? Alignment.centerRight
                                : Alignment.centerLeft,
                            child: Container(
                              margin: const EdgeInsets.only(bottom: 8),
                              constraints: const BoxConstraints(maxWidth: 320),
                              padding: const EdgeInsets.symmetric(
                                horizontal: 13,
                                vertical: 10,
                              ),
                              decoration: BoxDecoration(
                                color: _messages[i].isUser
                                    ? KijijiTokens.surfaceEspresso
                                    : KijijiTokens.surfaceCardWhite,
                                borderRadius: BorderRadius.circular(16),
                              ),
                              // SEC-EXP-03: Strictly non-clickable plain Text only (zero links/HTML/tap handlers!)
                              child: Text(
                                _messages[i].plainText,
                                key: i == latestAssistantIndex
                                    ? const Key('workshop_ai_plain_text')
                                    : null,
                                style: TextStyle(
                                  fontSize: 13.5,
                                  height: 1.42,
                                  color: _messages[i].isUser
                                      ? const Color(0xFFFFFFFF)
                                      : KijijiTokens.inkPrimary,
                                ),
                              ),
                            ),
                          ),
                    ],
                  ),
                ),
                Container(
                  padding: EdgeInsets.fromLTRB(
                    12,
                    8,
                    12,
                    (bottomInset > 0 ? bottomInset : bottomSafe) + 10,
                  ),
                  decoration: const BoxDecoration(
                    color: KijijiTokens.surfaceCardWhite,
                    border: Border(
                      top: BorderSide(color: KijijiTokens.surfaceCappuccino),
                    ),
                  ),
                  child: Row(
                    children: <Widget>[
                      Expanded(
                        child: TextField(
                          key: const Key('workshop_ai_prompt_input'),
                          controller: _inputController,
                          textInputAction: TextInputAction.send,
                          onSubmitted: _submitPrompt,
                          decoration: InputDecoration(
                            hintText: 'Ask a plain-text community question…',
                            filled: true,
                            fillColor: KijijiTokens.surfacePaper,
                            isDense: true,
                            border: OutlineInputBorder(
                              borderRadius: BorderRadius.circular(18),
                              borderSide: BorderSide.none,
                            ),
                            contentPadding: const EdgeInsets.symmetric(
                              horizontal: 14,
                              vertical: 10,
                            ),
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      FilledButton(
                        key: const Key('workshop_ai_send_btn'),
                        onPressed: () => _submitPrompt(_inputController.text),
                        style: FilledButton.styleFrom(
                          minimumSize: const Size(44, 42),
                          padding: const EdgeInsets.symmetric(horizontal: 12),
                        ),
                        child: const KijijiStiftIcon(
                          StiftIconId.send,
                          size: 18,
                          color: Color(0xFFFFFFFF),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        );
      },
    );
  }
}
