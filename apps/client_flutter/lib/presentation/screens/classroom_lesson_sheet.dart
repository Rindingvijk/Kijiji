/// Offline Nostr `kind 30023` Classroom Lesson Reader & 1-Question Deterministic Mastery Check.
///
/// Strictly renders plain-text lesson content (zero raw HTML) and updates lesson mastery
/// offline via `AppRuntimeFacade` (`DAG-03`: ZERO `dart:ffi` or `lib/core/security/`).

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';

Future<void> showClassroomLessonSheet({
  required BuildContext context,
  required ClassroomTrackItem lesson,
  required ValueChanged<String> onLessonCompleted,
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
      return ClassroomLessonSheet(
        lesson: lesson,
        onLessonCompleted: onLessonCompleted,
      );
    },
  );
}

class ClassroomLessonSheet extends StatefulWidget {
  const ClassroomLessonSheet({
    super.key,
    required this.lesson,
    required this.onLessonCompleted,
  });

  final ClassroomTrackItem lesson;
  final ValueChanged<String> onLessonCompleted;

  @override
  State<ClassroomLessonSheet> createState() => _ClassroomLessonSheetState();
}

class _ClassroomLessonSheetState extends State<ClassroomLessonSheet> {
  int? _selectedChoice;
  bool _submittedWrong = false;
  late bool _completed = widget.lesson.isCompleted;

  void _submitAnswer() {
    if (_selectedChoice == null) return;
    if (_selectedChoice == widget.lesson.correctChoiceIndex) {
      setState(() {
        _submittedWrong = false;
        _completed = true;
      });
      widget.onLessonCompleted(widget.lesson.id);
      return;
    }
    setState(() {
      _submittedWrong = true;
    });
  }

  @override
  Widget build(BuildContext context) {
    final ClassroomTrackItem lesson = widget.lesson;
    final double maxH = MediaQuery.of(context).size.height * 0.88;

    return ConstrainedBox(
      key: const Key('classroom_lesson_sheet'),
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
                  padding: const EdgeInsets.symmetric(
                    horizontal: 9,
                    vertical: 4,
                  ),
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.surfaceEditorialTint,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: const Text(
                    'OFFLINE NOSTR · KIND 30023',
                    style: TextStyle(
                      fontSize: 10,
                      fontWeight: FontWeight.w800,
                      letterSpacing: 0.6,
                      color: BitcoinBabiesTokens.accentBitcoin,
                    ),
                  ),
                ),
                const Spacer(),
                IconButton(
                  tooltip: 'Close',
                  icon: const Icon(Icons.close, size: 20),
                  onPressed: () => Navigator.of(context).pop(),
                ),
              ],
            ),
            Text(
              lesson.title,
              style: const TextStyle(
                fontSize: 18,
                fontWeight: FontWeight.w800,
                color: BitcoinBabiesTokens.inkPrimary,
              ),
            ),
            const SizedBox(height: 4),
            Text(
              '${lesson.durationLabel} · ${lesson.formatLabel}',
              style: const TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: BitcoinBabiesTokens.inkMuted,
                fontFeatures: BitcoinBabiesTokens.tabularFigures,
              ),
            ),
            const SizedBox(height: 12),
            if (lesson.isDripLocked) ...<Widget>[
              Container(
                key: const Key('classroom_drip_locked_banner'),
                width: double.infinity,
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.statusCautionTint,
                  borderRadius: BorderRadius.circular(14),
                ),
                child: const Text(
                  'This lesson unlocks in Week 2 of your cohort drip schedule (CLASSROOM_DRIP_LOCKED). Complete active lessons first.',
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w700,
                    color: BitcoinBabiesTokens.statusCaution,
                  ),
                ),
              ),
              const SizedBox(height: 14),
              SizedBox(
                width: double.infinity,
                child: FilledButton(
                  onPressed: () => Navigator.of(context).pop(),
                  child: const Text('Back to Classroom'),
                ),
              ),
            ] else ...<Widget>[
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.surfaceEditorialTint,
                  borderRadius: BorderRadius.circular(16),
                ),
                child: Text(
                  lesson.lessonBodyPlainText.isNotEmpty
                      ? lesson.lessonBodyPlainText
                      : lesson.summary,
                  key: const Key('classroom_lesson_body'),
                  style: const TextStyle(
                    fontSize: 13.5,
                    height: 1.5,
                    color: BitcoinBabiesTokens.inkPrimary,
                  ),
                ),
              ),
              if (lesson.quizChoices.isNotEmpty) ...<Widget>[
                const SizedBox(height: 16),
                Container(
                  key: const Key('classroom_mastery_quiz'),
                  width: double.infinity,
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.surfacePaper,
                    borderRadius: BorderRadius.circular(16),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      const Text(
                        'OFFLINE MASTERY CHECK',
                        style: TextStyle(
                          fontSize: 10.5,
                          fontWeight: FontWeight.w800,
                          letterSpacing: 0.6,
                          color: BitcoinBabiesTokens.accentBitcoin,
                        ),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        lesson.quizQuestion,
                        style: const TextStyle(
                          fontSize: 14,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                      const SizedBox(height: 10),
                      for (int i = 0; i < lesson.quizChoices.length; i++)
                        Padding(
                          padding: const EdgeInsets.only(bottom: 8),
                          child: Material(
                            color: _selectedChoice == i
                                ? BitcoinBabiesTokens.surfaceSunGold
                                : BitcoinBabiesTokens.surfaceCardWhite,
                            borderRadius: BorderRadius.circular(12),
                            child: InkWell(
                              key: Key('classroom_choice_$i'),
                              onTap: () => setState(() {
                                _selectedChoice = i;
                                _submittedWrong = false;
                              }),
                              borderRadius: BorderRadius.circular(12),
                              child: Padding(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 12,
                                  vertical: 10,
                                ),
                                child: Row(
                                  children: <Widget>[
                                    Icon(
                                      _selectedChoice == i
                                          ? Icons.radio_button_checked
                                          : Icons.radio_button_off,
                                      size: 18,
                                      color: BitcoinBabiesTokens.surfaceEspresso,
                                    ),
                                    const SizedBox(width: 10),
                                    Expanded(
                                      child: Text(
                                        lesson.quizChoices[i],
                                        style: const TextStyle(
                                          fontSize: 13,
                                          fontWeight: FontWeight.w600,
                                          color: BitcoinBabiesTokens.inkPrimary,
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                          ),
                        ),
                      if (_submittedWrong) ...<Widget>[
                        Container(
                          key: const Key('classroom_quiz_retry_banner'),
                          width: double.infinity,
                          margin: const EdgeInsets.only(bottom: 10),
                          padding: const EdgeInsets.all(10),
                          decoration: BoxDecoration(
                            color: BitcoinBabiesTokens.statusDangerTint,
                            borderRadius: BorderRadius.circular(12),
                          ),
                          child: const Text(
                            'Not quite — review the lesson above and try another option.',
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w700,
                              color: BitcoinBabiesTokens.statusDanger,
                            ),
                          ),
                        ),
                      ],
                      if (_completed)
                        Container(
                          key: const Key('classroom_quiz_passed_banner'),
                          width: double.infinity,
                          padding: const EdgeInsets.all(12),
                          decoration: BoxDecoration(
                            color: BitcoinBabiesTokens.statusPositiveTint,
                            borderRadius: BorderRadius.circular(12),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              const Text(
                                'Mastery Complete ✓',
                                style: TextStyle(
                                  fontSize: 13.5,
                                  fontWeight: FontWeight.w800,
                                  color: BitcoinBabiesTokens.statusPositive,
                                ),
                              ),
                              if (lesson.quizExplanation.isNotEmpty) ...<Widget>[
                                const SizedBox(height: 4),
                                Text(
                                  lesson.quizExplanation,
                                  style: const TextStyle(
                                    fontSize: 12,
                                    color: BitcoinBabiesTokens.inkPrimary,
                                  ),
                                ),
                              ],
                            ],
                          ),
                        )
                      else
                        SizedBox(
                          width: double.infinity,
                          child: FilledButton(
                            key: const Key('classroom_submit_answer_btn'),
                            onPressed:
                                _selectedChoice != null ? _submitAnswer : null,
                            child: const Text('Check Answer & Complete Lesson'),
                          ),
                        ),
                    ],
                  ),
                ),
              ],
              const SizedBox(height: 12),
              SizedBox(
                width: double.infinity,
                child: OutlinedButton(
                  onPressed: () => Navigator.of(context).pop(),
                  child: const Text('Close Reader'),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
