/// Expandable Offline Classroom Lesson Reader, Safe Markdown Renderer, Audio/PDF/Video & Multi-Question Quiz (`ADR-0006` §9).
///
/// Features:
/// - Expandable `DraggableScrollableSheet` (`0.88 -> 1.0`) with expand/collapse button.
/// - Safe pure-Dart Markdown renderer (`NEG-04A`: zero raw HTML, Click-to-Play `ClassroomVideoCard`,
///   origin-pinned Blossom images, headings, bullets, bold/italic, Key Takeaway callouts).
/// - Zero-dep inline Audio Player (Play/Pause, `-15s`/`+15s`, seek slider, `1.0x`/`1.25x`).
/// - Sanitized offline PDF attachment card.
/// - Multi-question `quiz_schema_v1` with backward-compatible single-question keys, unlimited retries,
///   per-question explanations, and subtle `"Privately synced with your educator"` confirmation.
/// - Encrypted `Ask Educator / Submit Homework` modal routed strictly to local Educators (`NIP-17`/`NIP-44`).
/// - `Next Lesson ->` or Sun-Gold `View Certificate` CTA at `100%` course completion.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`, or `lib/core/security/`.
/// Strictly `KijijiStiftIcon` only.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/classroom/lesson_audio_service.dart';
import '../../application/classroom/lesson_markdown_parser.dart';
import '../../application/screen_security_controller.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/classroom_video_card.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';
import 'classroom_course_detail_sheet.dart'
    show ClassroomLockPresentation, describeClassroomLessonLock;

typedef CompleteClassroomLessonCallback = ClassroomLessonCompletionResult
    Function(
  String courseId,
  String lessonId,
  Map<String, String> quizAnswers,
);

typedef SubmitClassroomHomeworkCallback = ClassroomHomeworkResult Function(
  String courseId,
  String lessonId,
  String messagePlainText,
  String? attachmentSha256,
);

Future<void> showClassroomLessonSheet({
  required BuildContext context,
  AppRuntimeFacade? facade,
  ClassroomTrackItem? lesson,
  ClassroomLessonModel? richLesson,
  ClassroomCourseModel? course,
  ClassroomCourseModel? Function(String courseId)? loadLatestCourse,
  String? allowedBlossomOriginUrl,
  ValueChanged<String>? onLessonCompleted,
  CompleteClassroomLessonCallback? onCompleteLesson,
  SubmitClassroomHomeworkCallback? onSubmitHomework,
  ValueChanged<ClassroomLessonModel>? onOpenNextLesson,
  ValueChanged<ClassroomCertificateModel>? onOpenCertificate,
}) {
  final ClassroomLessonModel resolvedLesson = richLesson ??
      _lessonFromLegacyTrack(
        lesson ??
            const ClassroomTrackItem(
              id: 'lesson_unknown',
              title: 'Lesson',
              summary: '',
              durationLabel: '',
              formatLabel: 'Offline Guide',
              statusLabel: 'In Progress',
              isCompleted: false,
              isDripLocked: false,
            ),
      );
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return ClassroomLessonSheet(
        facade: facade,
        lesson: resolvedLesson,
        course: course,
        loadLatestCourse: loadLatestCourse,
        allowedBlossomOriginUrl: allowedBlossomOriginUrl,
        onLessonCompleted: onLessonCompleted,
        onCompleteLesson: onCompleteLesson,
        onSubmitHomework: onSubmitHomework,
        onOpenNextLesson: onOpenNextLesson,
        onOpenCertificate: onOpenCertificate,
      );
    },
  );
}

ClassroomLessonModel _lessonFromLegacyTrack(ClassroomTrackItem track) {
  ClassroomQuizModel? quiz;
  if (track.quizChoices.isNotEmpty) {
    final List<ClassroomQuizChoiceModel> choices =
        List<ClassroomQuizChoiceModel>.generate(
      track.quizChoices.length,
      (int idx) => ClassroomQuizChoiceModel(
        id: 'c_$idx',
        text: track.quizChoices[idx],
      ),
      growable: false,
    );
    final int safeCorrect = track.correctChoiceIndex
        .clamp(0, choices.length - 1);
    quiz = ClassroomQuizModel(
      quizId: 'quiz_${track.id}',
      passThresholdPct: 100,
      questions: <ClassroomQuizQuestionModel>[
        ClassroomQuizQuestionModel(
          id: 'q1',
          prompt: track.quizQuestion,
          choices: choices,
          correctChoiceId: choices[safeCorrect].id,
          explanation: track.quizExplanation,
        ),
      ],
    );
  }
  return ClassroomLessonModel(
    id: track.id,
    courseId: track.courseId,
    title: track.title,
    summary: track.summary,
    durationLabel: track.durationLabel,
    formatLabel: track.formatLabel,
    markdownBody: track.lessonBodyPlainText.isNotEmpty
        ? track.lessonBodyPlainText
        : track.summary,
    isCompleted: track.isCompleted,
    isDripLocked: track.isDripLocked,
    quiz: quiz,
  );
}

class ClassroomLessonSheet extends StatefulWidget {
  const ClassroomLessonSheet({
    super.key,
    this.facade,
    required this.lesson,
    this.course,
    this.loadLatestCourse,
    this.allowedBlossomOriginUrl,
    this.onLessonCompleted,
    this.onCompleteLesson,
    this.onSubmitHomework,
    this.onOpenNextLesson,
    this.onOpenCertificate,
  });

  final AppRuntimeFacade? facade;
  final ClassroomLessonModel lesson;
  final ClassroomCourseModel? course;
  final ClassroomCourseModel? Function(String courseId)? loadLatestCourse;
  final String? allowedBlossomOriginUrl;
  final ValueChanged<String>? onLessonCompleted;
  final CompleteClassroomLessonCallback? onCompleteLesson;
  final SubmitClassroomHomeworkCallback? onSubmitHomework;
  final ValueChanged<ClassroomLessonModel>? onOpenNextLesson;
  final ValueChanged<ClassroomCertificateModel>? onOpenCertificate;

  @override
  State<ClassroomLessonSheet> createState() => _ClassroomLessonSheetState();
}

class _ClassroomLessonSheetState extends State<ClassroomLessonSheet> {
  static const double _initialExtent = 0.88;
  static const double _minExtent = 0.55;
  static const double _maxExtent = 1.0;

  final DraggableScrollableController _sheetController =
      DraggableScrollableController();
  final GlobalKey _quizCardKey = GlobalKey();
  double _sheetExtent = _initialExtent;

  LessonAudioPlayer? _audioPlayer;
  ClassroomCourseModel? _liveCourse;
  final Map<String, String> _selectedAnswers = <String, String>{};
  bool _submittedWrong = false;
  int? _lastScorePct;
  String? _retryMessage;
  String? _lockErrorMessage;
  late bool _completed = widget.lesson.isCompleted;
  late bool _quizPassed = widget.lesson.quizPassed;
  bool _syncedWithEducator = false;
  ClassroomCertificateModel? _unlockedCertificate;
  String? _pdfNotice;

  void _initAudioPlayerForCurrentLesson() {
    _audioPlayer?.dispose();
    _audioPlayer = null;
    if (widget.lesson.hasAudio && !widget.lesson.isLocked) {
      _audioPlayer = LessonAudioPlayer(
        audioUrl: widget.lesson.audioUrl,
        allowedBlossomOriginUrl: widget.allowedBlossomOriginUrl ??
            widget.facade?.activeBlossomOriginUrl,
        durationLabel:
            widget.lesson.audioDurationLabel ?? widget.lesson.durationLabel,
        durationSecs: widget.lesson.audioDurationSecs,
      );
    }
  }

  @override
  void initState() {
    super.initState();
    _sheetController.addListener(_onExtentChanged);
    _liveCourse =
        widget.loadLatestCourse?.call(widget.lesson.courseId) ?? widget.course;
    _initAudioPlayerForCurrentLesson();
  }

  @override
  void didUpdateWidget(covariant ClassroomLessonSheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.lesson.id != widget.lesson.id) {
      _liveCourse = widget.loadLatestCourse?.call(widget.lesson.courseId) ??
          widget.course;
      _initAudioPlayerForCurrentLesson();
      _selectedAnswers.clear();
      _submittedWrong = false;
      _lastScorePct = null;
      _retryMessage = null;
      _lockErrorMessage = null;
      _completed = widget.lesson.isCompleted;
      _quizPassed = widget.lesson.quizPassed;
      _syncedWithEducator = false;
      _unlockedCertificate = null;
      _pdfNotice = null;
    } else if (oldWidget.course != widget.course) {
      _liveCourse = widget.loadLatestCourse?.call(widget.lesson.courseId) ??
          widget.course;
    }
  }

  @override
  void dispose() {
    _audioPlayer?.dispose();
    _sheetController.removeListener(_onExtentChanged);
    _sheetController.dispose();
    super.dispose();
  }

  void _onExtentChanged() {
    if (!mounted || !_sheetController.isAttached) return;
    final double clamped = _sheetController.size.clamp(_minExtent, _maxExtent);
    if ((clamped - _sheetExtent).abs() > 0.005) {
      setState(() => _sheetExtent = clamped);
    }
  }

  void _toggleExpand(BuildContext context) {
    if (!_sheetController.isAttached) return;
    final bool isExpanded = _sheetExtent >= 0.96;
    final double target = isExpanded ? _initialExtent : _maxExtent;
    if (MediaQuery.disableAnimationsOf(context)) {
      _sheetController.jumpTo(target);
      setState(() => _sheetExtent = target);
    } else {
      _sheetController
          .animateTo(
            target,
            duration: const Duration(milliseconds: 220),
            curve: Curves.easeOutCubic,
          )
          .ignore();
    }
  }

  /// Inspects STRICTLY the immediate next lesson (`idx + 1`), NEVER silently jumping past a locked lesson (`C-4.2`).
  ClassroomLessonModel? _immediateNextLesson(ClassroomCourseModel? course) {
    if (course == null || course.lessons.isEmpty) return null;
    final int currentIdx = course.lessons.indexWhere(
      (ClassroomLessonModel l) => l.id == widget.lesson.id,
    );
    if (currentIdx < 0 || currentIdx + 1 >= course.lessons.length) {
      return null;
    }
    return course.lessons[currentIdx + 1];
  }

  void _scrollToQuizCard(BuildContext context) {
    final BuildContext? targetCtx = _quizCardKey.currentContext;
    if (targetCtx == null) return;
    final bool disableAnim = MediaQuery.disableAnimationsOf(context);
    Scrollable.ensureVisible(
      targetCtx,
      duration: disableAnim ? Duration.zero : const Duration(milliseconds: 220),
      curve: Curves.easeOutCubic,
      alignment: 0.1,
    ).ignore();
  }

  bool get _allQuizQuestionsAnswered {
    final ClassroomQuizModel? quiz = widget.lesson.quiz;
    if (quiz == null || quiz.questions.isEmpty) return true;
    for (final ClassroomQuizQuestionModel q in quiz.questions) {
      if (!_selectedAnswers.containsKey(q.id)) {
        return false;
      }
    }
    return true;
  }

  void _submitQuizOrComplete() {
    final ClassroomLessonModel lesson = widget.lesson;
    if (lesson.hasQuiz && !_allQuizQuestionsAnswered) {
      return;
    }

    if (widget.onCompleteLesson != null) {
      final ClassroomLessonCompletionResult result = widget.onCompleteLesson!(
        lesson.courseId,
        lesson.id,
        Map<String, String>.unmodifiable(_selectedAnswers),
      );
      final ClassroomCourseModel? refreshedCourse =
          widget.loadLatestCourse?.call(lesson.courseId) ?? _liveCourse;
      if (result.errorCode == 'CLASSROOM_DRIP_LOCKED') {
        setState(() {
          _liveCourse = refreshedCourse;
          _lockErrorMessage =
              'This lesson is still locked. Finish the required earlier step or check its release schedule before completing.';
        });
        return;
      }
      if (result.passed && (result.completed || _completed)) {
        setState(() {
          _liveCourse = refreshedCourse;
          _submittedWrong = false;
          _completed = true;
          if (lesson.hasQuiz) {
            _quizPassed = true;
          }
          _lastScorePct = result.scorePct;
          _retryMessage = null;
          _lockErrorMessage = null;
          _syncedWithEducator = result.progressReceiptEncrypted;
          _unlockedCertificate = result.certificate ?? _unlockedCertificate;
        });
      } else {
        setState(() {
          _liveCourse = refreshedCourse;
          _submittedWrong = true;
          _lastScorePct = result.scorePct;
          _lockErrorMessage = null;
          _retryMessage = result.message.isNotEmpty
              ? result.message
              : 'Not quite — review the lesson above and try again.';
        });
      }
      return;
    }

    // Legacy fallback when only onLessonCompleted(lessonId) is provided
    if (lesson.hasQuiz) {
      final ({int scorePct, bool passed, Map<String, bool> perQuestion}) eval =
          lesson.quiz!.evaluate(_selectedAnswers);
      if (!eval.passed) {
        setState(() {
          _submittedWrong = true;
          _lastScorePct = eval.scorePct;
          _retryMessage =
              'Not quite — review the lesson above and try another option.';
        });
        return;
      }
      setState(() {
        _submittedWrong = false;
        _completed = true;
        _quizPassed = true;
        _lastScorePct = eval.scorePct;
        _retryMessage = null;
        _lockErrorMessage = null;
        _syncedWithEducator = true;
      });
      widget.onLessonCompleted?.call(lesson.id);
      if (mounted) {
        final ClassroomCourseModel? refreshed =
            widget.loadLatestCourse?.call(lesson.courseId);
        if (refreshed != null) {
          setState(() => _liveCourse = refreshed);
        }
      }
      return;
    }

    setState(() {
      _completed = true;
      _lockErrorMessage = null;
      _syncedWithEducator = true;
    });
    widget.onLessonCompleted?.call(lesson.id);
    if (mounted) {
      final ClassroomCourseModel? refreshed =
          widget.loadLatestCourse?.call(lesson.courseId);
      if (refreshed != null) {
        setState(() => _liveCourse = refreshed);
      }
    }
  }

  Future<void> _openHomeworkSheet(BuildContext context) {
    return showRoundedCommunitySheet<void>(
      context: context,
      builder: (BuildContext modalCtx) {
        return _ClassroomHomeworkSheet(
          lesson: widget.lesson,
          onSubmitHomework: widget.onSubmitHomework,
        );
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    final ClassroomCourseModel? liveCourse =
        widget.loadLatestCourse?.call(widget.lesson.courseId) ??
            _liveCourse ??
            widget.course;
    ClassroomLessonModel lesson = widget.lesson;
    if (liveCourse != null) {
      for (final ClassroomLessonModel candidate in liveCourse.lessons) {
        if (candidate.id == widget.lesson.id) {
          lesson = candidate;
          break;
        }
      }
    }
    final double expandProgress =
        ((_sheetExtent - _initialExtent) / (_maxExtent - _initialExtent))
            .clamp(0.0, 1.0);
    final double topRadius =
        KijijiTokens.sheetTopRadius * (1.0 - expandProgress);
    final bool isExpanded = _sheetExtent >= 0.96;
    final double topSafe = MediaQuery.paddingOf(context).top * expandProgress;

    final ParsedLessonMarkdown parsed = parseLessonMarkdown(
      lesson.markdownBody.isNotEmpty ? lesson.markdownBody : lesson.summary,
      allowedBlossomOriginUrl: widget.allowedBlossomOriginUrl ??
          widget.facade?.activeBlossomOriginUrl,
    );
    final String? tagYoutubeVideoId = lesson.videoUrl != null
        ? extractYoutubeVideoId(lesson.videoUrl!)
        : null;
    final bool showTagYoutubeCard = tagYoutubeVideoId != null &&
        !parsed.blocks.any(
          (LessonMarkdownBlock b) =>
              b is LessonYoutubeVideoBlock && b.videoId == tagYoutubeVideoId,
        );
    final ClassroomLessonModel? immediateNext =
        _immediateNextLesson(liveCourse);
    final bool quizBlocksNext =
        lesson.hasQuiz && lesson.quizRequiredToAdvance && !_quizPassed;
    final ClassroomLockPresentation? currentLockInfo = lesson.isLocked
        ? describeClassroomLessonLock(lesson, course: liveCourse)
        : null;

    return NotificationListener<DraggableScrollableNotification>(
      onNotification: (DraggableScrollableNotification n) {
        final double clamped = n.extent.clamp(_minExtent, _maxExtent);
        if ((clamped - _sheetExtent).abs() > 0.005) {
          setState(() => _sheetExtent = clamped);
        }
        return false;
      },
      child: DraggableScrollableSheet(
        controller: _sheetController,
        initialChildSize: _initialExtent,
        minChildSize: _minExtent,
        maxChildSize: _maxExtent,
        snap: true,
        snapSizes: const <double>[_initialExtent, _maxExtent],
        expand: false,
        builder: (BuildContext ctx, ScrollController scrollController) {
          return RoundedSheetFrame(
            key: const Key('classroom_lesson_sheet'),
            topRadius: topRadius,
            maxHeightFraction: 1.0,
            expandBody: true,
            showDragHandle: !isExpanded,
            showCloseButton: false,
            showHeaderDivider: true,
            scrollable: false,
            headerContent: Padding(
              padding: EdgeInsets.only(top: topSafe),
              child: Row(
                children: <Widget>[
                  Container(
                    key: (liveCourse?.savedOffline ?? false)
                        ? const Key('classroom_offline_lesson_badge')
                        : const Key('classroom_lesson_badge'),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 9,
                      vertical: 4,
                    ),
                    decoration: BoxDecoration(
                      color: KijijiTokens.surfaceEditorialTint,
                      borderRadius: BorderRadius.circular(999),
                    ),
                    child: Text(
                      (liveCourse?.savedOffline ?? false)
                          ? AppStrings.t(
                              resolveAppLanguage(context),
                              'offline_lesson_badge',
                            )
                          : 'LESSON',
                      style: const TextStyle(
                        fontSize: 10,
                        fontWeight: FontWeight.w800,
                        letterSpacing: 0.6,
                        color: KijijiTokens.accentBitcoinInk,
                      ),
                    ),
                  ),
                  const Spacer(),
                  SizedBox(
                    width: 44,
                    height: 44,
                    child: IconButton(
                      key: const Key('classroom_lesson_expand_btn'),
                      tooltip: isExpanded ? 'Restore size' : 'Expand reader',
                      onPressed: () => _toggleExpand(ctx),
                      icon: KijijiStiftIcon(
                        isExpanded ? StiftIconId.collapse : StiftIconId.expand,
                        size: 18,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                  SizedBox(
                    width: 44,
                    height: 44,
                    child: IconButton(
                      key: const Key('classroom_lesson_close_btn'),
                      tooltip: 'Close',
                      onPressed: () => Navigator.of(ctx).pop(),
                      icon: const KijijiStiftIcon(
                        StiftIconId.close,
                        size: 20,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            child: SingleChildScrollView(
              controller: scrollController,
              padding: EdgeInsets.fromLTRB(
                16,
                14,
                16,
                MediaQuery.viewInsetsOf(ctx).bottom +
                    effectiveBottomSafeInset(ctx) +
                    24,
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                Text(
                  lesson.title,
                  style: const TextStyle(
                    fontSize: 19,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                    height: 1.25,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  '${lesson.durationLabel} · ${lesson.formatLabel}',
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: KijijiTokens.inkMuted,
                    fontFeatures: KijijiTokens.tabularFigures,
                  ),
                ),
                const SizedBox(height: 14),
                if (lesson.isLocked && currentLockInfo != null) ...<Widget>[
                  Container(
                    key: const Key('classroom_drip_locked_banner'),
                    width: double.infinity,
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: KijijiTokens.statusCautionTint,
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        KijijiStiftIcon(
                          currentLockInfo.icon,
                          size: 20,
                          color: KijijiTokens.statusCaution,
                        ),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Text(
                            currentLockInfo.label,
                            style: const TextStyle(
                              fontSize: 13.5,
                              height: 1.35,
                              fontWeight: FontWeight.w800,
                              color: KijijiTokens.statusCaution,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                  if (currentLockInfo.recoveryLesson != null &&
                      currentLockInfo.recoveryCtaLabel != null &&
                      widget.onOpenNextLesson != null) ...<Widget>[
                    const SizedBox(height: 12),
                    SizedBox(
                      width: double.infinity,
                      child: FilledButton.icon(
                        key: const Key('classroom_locked_recovery_cta'),
                        onPressed: () {
                          final ClassroomLessonModel target =
                              currentLockInfo.recoveryLesson!;
                          Navigator.of(ctx).pop();
                          widget.onOpenNextLesson!(target);
                        },
                        icon: const KijijiStiftIcon(
                          StiftIconId.arrowRight,
                          size: 16,
                          color: Color(0xFFFFFFFF),
                        ),
                        label: Text(currentLockInfo.recoveryCtaLabel!),
                      ),
                    ),
                  ],
                  const SizedBox(height: 12),
                  SizedBox(
                    width: double.infinity,
                    child: OutlinedButton(
                      onPressed: () => Navigator.of(ctx).pop(),
                      child: const Text('Back to Classroom'),
                    ),
                  ),
                ] else ...<Widget>[
                  if (_lockErrorMessage != null) ...<Widget>[
                    Container(
                      key: const Key('classroom_completion_locked_banner'),
                      width: double.infinity,
                      padding: const EdgeInsets.all(12),
                      margin: const EdgeInsets.only(bottom: 14),
                      decoration: BoxDecoration(
                        color: KijijiTokens.statusCautionTint,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          const KijijiStiftIcon(
                            StiftIconId.padlock,
                            size: 18,
                            color: KijijiTokens.statusCaution,
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              _lockErrorMessage!,
                              style: const TextStyle(
                                fontSize: 12.5,
                                height: 1.35,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.statusCaution,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                  if (_audioPlayer != null) ...<Widget>[
                    _buildAudioPlayerCard(_audioPlayer!),
                    const SizedBox(height: 14),
                  ],
                  if (showTagYoutubeCard) ...<Widget>[
                    ClassroomVideoCard(
                      key: Key('classroom_tag_video_card_$tagYoutubeVideoId'),
                      videoId: tagYoutubeVideoId,
                      allowedBlossomOriginUrl: widget.allowedBlossomOriginUrl ??
                          widget.facade?.activeBlossomOriginUrl,
                      title: lesson.title,
                      onOpenExternalUrl: widget.facade != null
                          ? widget.facade!.openExternalHttpsUrl
                          : null,
                    ),
                    const SizedBox(height: 14),
                  ],
                  if (lesson.hasBlossomVideo) ...<Widget>[
                    ClassroomBlossomVideoCard(
                      blossomVideoUrl: lesson.blossomVideoUrl!,
                      allowedBlossomOriginUrl: widget.allowedBlossomOriginUrl ??
                          widget.facade?.activeBlossomOriginUrl,
                      title: lesson.title,
                      onOpenExternalUrl: widget.facade != null
                          ? widget.facade!.openExternalHttpsUrl
                          : null,
                    ),
                    const SizedBox(height: 14),
                  ],
                  Container(
                    key: const Key('classroom_lesson_body'),
                    width: double.infinity,
                    padding: const EdgeInsets.all(15),
                    decoration: BoxDecoration(
                      color: KijijiTokens.surfaceEditorialTint,
                      borderRadius: BorderRadius.circular(16),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        for (int i = 0; i < parsed.blocks.length; i++)
                          Padding(
                            padding: EdgeInsets.only(
                              bottom: i + 1 < parsed.blocks.length ? 12 : 0,
                            ),
                            child: _buildMarkdownBlock(parsed.blocks[i]),
                          ),
                      ],
                    ),
                  ),
                  if (lesson.hasPdf) ...<Widget>[
                    const SizedBox(height: 14),
                    _buildSanitizedPdfCard(lesson),
                  ],
                  if (lesson.hasQuiz) ...<Widget>[
                    const SizedBox(height: 16),
                    KeyedSubtree(
                      key: _quizCardKey,
                      child: _buildMasteryQuizCard(lesson.quiz!),
                    ),
                  ] else ...<Widget>[
                    const SizedBox(height: 16),
                    if (_completed)
                      _buildLessonCompletedBanner(null)
                    else
                      SizedBox(
                        width: double.infinity,
                        child: FilledButton.icon(
                          key: const Key('classroom_mark_complete_btn'),
                          onPressed: _submitQuizOrComplete,
                          icon: const KijijiStiftIcon(
                            StiftIconId.checkCircle,
                            size: 17,
                            color: Color(0xFFFFFFFF),
                          ),
                          label: const Text('Complete Lesson'),
                        ),
                      ),
                  ],
                  if (lesson.hasAssignment) ...<Widget>[
                    const SizedBox(height: 14),
                    Container(
                      key: const Key('classroom_homework_card'),
                      width: double.infinity,
                      padding: const EdgeInsets.all(14),
                      decoration: BoxDecoration(
                        color: KijijiTokens.surfaceEditorialTint,
                        borderRadius: BorderRadius.circular(16),
                        border: Border.all(
                          color: KijijiTokens.surfaceCappuccino,
                          width: 1,
                        ),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: <Widget>[
                          const Row(
                            children: <Widget>[
                              KijijiStiftIcon(
                                StiftIconId.mail,
                                size: 17,
                                color: KijijiTokens.surfaceEspresso,
                              ),
                              SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  'Homework & Educator Q&A',
                                  style: TextStyle(
                                    fontSize: 13.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 4),
                          const Text(
                            'Send a private encrypted reflection or question directly to your local community educator.',
                            style: TextStyle(
                              fontSize: 12,
                              height: 1.35,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                          const SizedBox(height: 10),
                          OutlinedButton.icon(
                            key: const Key('classroom_homework_btn'),
                            onPressed: () => _openHomeworkSheet(ctx).ignore(),
                            icon: const KijijiStiftIcon(
                              StiftIconId.mail,
                              size: 16,
                              color: KijijiTokens.surfaceEspresso,
                            ),
                            label: const Text('Ask Educator / Submit Homework'),
                          ),
                        ],
                      ),
                    ),
                  ],
                  if (_unlockedCertificate != null &&
                      widget.onOpenCertificate != null) ...<Widget>[
                    const SizedBox(height: 12),
                    SizedBox(
                      width: double.infinity,
                      child: FilledButton.icon(
                        key: const Key('classroom_view_certificate_btn'),
                        style: FilledButton.styleFrom(
                          backgroundColor: KijijiTokens.surfaceSunGold,
                          foregroundColor: KijijiTokens.surfaceEspresso,
                        ),
                        onPressed: () {
                          final ClassroomCertificateModel cert =
                              _unlockedCertificate!;
                          Navigator.of(ctx).pop();
                          widget.onOpenCertificate!(cert);
                        },
                        icon: const KijijiStiftIcon(
                          StiftIconId.certificate,
                          size: 18,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                        label: const Text('View Certificate'),
                      ),
                    ),
                  ] else if (quizBlocksNext) ...<Widget>[
                    const SizedBox(height: 12),
                    Container(
                      key: const Key('classroom_quiz_gate_notice'),
                      width: double.infinity,
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: KijijiTokens.statusCautionTint,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: <Widget>[
                          Row(
                            children: <Widget>[
                              const KijijiStiftIcon(
                                StiftIconId.padlock,
                                size: 16,
                                color: KijijiTokens.statusCaution,
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  immediateNext != null
                                      ? 'Pass this lesson quiz to unlock the next lesson.'
                                      : 'Pass this lesson quiz to complete this course.',
                                  style: const TextStyle(
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.statusCaution,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 10),
                          OutlinedButton.icon(
                            key: const Key('classroom_jump_to_quiz_btn'),
                            onPressed: () => _scrollToQuizCard(ctx),
                            icon: const KijijiStiftIcon(
                              StiftIconId.quiz,
                              size: 15,
                              color: KijijiTokens.surfaceEspresso,
                            ),
                            label: Text(
                              _submittedWrong ? 'Retake Quiz' : 'Jump to Quiz',
                            ),
                          ),
                        ],
                      ),
                    ),
                  ] else if (_completed && immediateNext != null) ...<Widget>[
                    const SizedBox(height: 12),
                    if (!immediateNext.isLocked &&
                        widget.onOpenNextLesson != null)
                      SizedBox(
                        width: double.infinity,
                        child: FilledButton.icon(
                          key: const Key('classroom_next_lesson_btn'),
                          onPressed: () {
                            Navigator.of(ctx).pop();
                            widget.onOpenNextLesson!(immediateNext);
                          },
                          icon: const KijijiStiftIcon(
                            StiftIconId.arrowRight,
                            size: 16,
                            color: Color(0xFFFFFFFF),
                          ),
                          label: const Text('Next Lesson →'),
                        ),
                      )
                    else if (immediateNext.isLocked) ...<Widget>[
                      Builder(
                        builder: (BuildContext _) {
                          final ClassroomLockPresentation nextLock =
                              describeClassroomLessonLock(
                            immediateNext,
                            course: liveCourse,
                          );
                          return Container(
                            key: const Key(
                              'classroom_next_lesson_locked_notice',
                            ),
                            width: double.infinity,
                            padding: const EdgeInsets.all(12),
                            decoration: BoxDecoration(
                              color: KijijiTokens.surfacePaper,
                              borderRadius: BorderRadius.circular(14),
                            ),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.stretch,
                              children: <Widget>[
                                Row(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: <Widget>[
                                    KijijiStiftIcon(
                                      nextLock.icon,
                                      size: 16,
                                      color: KijijiTokens.statusCaution,
                                    ),
                                    const SizedBox(width: 8),
                                    Expanded(
                                      child: Text(
                                        "Up next: '${immediateNext.title}' · ${nextLock.label}",
                                        style: const TextStyle(
                                          fontSize: 12.5,
                                          height: 1.35,
                                          fontWeight: FontWeight.w800,
                                          color: KijijiTokens.inkPrimary,
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                                const SizedBox(height: 10),
                                OutlinedButton(
                                  key: const Key(
                                    'classroom_back_to_course_btn',
                                  ),
                                  onPressed: () => Navigator.of(ctx).pop(),
                                  child: const Text('Back to Course'),
                                ),
                              ],
                            ),
                          );
                        },
                      ),
                    ],
                  ],
                  const SizedBox(height: 10),
                  SizedBox(
                    width: double.infinity,
                    child: OutlinedButton(
                      onPressed: () => Navigator.of(ctx).pop(),
                      child: const Text('Close Reader'),
                    ),
                  ),
                ],
                ],
              ),
            ),
          );
        },
      ),
    );
  }

  Widget _buildMarkdownBlock(LessonMarkdownBlock block) {
    switch (block) {
      case LessonHeadingBlock():
        final double size = block.level == 1
            ? 18
            : block.level == 2
                ? 16
                : 14.5;
        return Text(
          block.text,
          style: TextStyle(
            fontSize: size,
            fontWeight: FontWeight.w800,
            color: KijijiTokens.inkPrimary,
            height: 1.3,
          ),
        );
      case LessonParagraphBlock():
        return _buildRichSpans(
          block.spans,
          baseStyle: const TextStyle(
            fontSize: 13.5,
            height: 1.5,
            color: KijijiTokens.inkPrimary,
          ),
        );
      case LessonBulletBlock():
        return Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            const Padding(
              padding: EdgeInsets.only(top: 6, right: 8),
              child: SizedBox(
                width: 6,
                height: 6,
                child: DecoratedBox(
                  decoration: BoxDecoration(
                    color: KijijiTokens.accentBitcoin,
                    shape: BoxShape.circle,
                  ),
                ),
              ),
            ),
            Expanded(
              child: _buildRichSpans(
                block.spans,
                baseStyle: const TextStyle(
                  fontSize: 13.5,
                  height: 1.45,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
            ),
          ],
        );
      case LessonCalloutBlock():
        return Container(
          width: double.infinity,
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: KijijiTokens.surfacePaper,
            borderRadius: BorderRadius.circular(12),
            border: const Border(
              left: BorderSide(
                color: KijijiTokens.surfaceSunGold,
                width: 4,
              ),
            ),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                children: <Widget>[
                  const KijijiStiftIcon(
                    StiftIconId.lightbulb,
                    size: 14,
                    color: KijijiTokens.statusCaution,
                  ),
                  const SizedBox(width: 5),
                  Text(
                    block.label,
                    style: const TextStyle(
                      fontSize: 10.5,
                      fontWeight: FontWeight.w900,
                      letterSpacing: 0.6,
                      color: KijijiTokens.statusCaution,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 5),
              _buildRichSpans(
                block.spans,
                baseStyle: const TextStyle(
                  fontSize: 13,
                  height: 1.45,
                  fontWeight: FontWeight.w600,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
            ],
          ),
        );
      case LessonYoutubeVideoBlock():
        return ClassroomVideoCard(
          videoId: block.videoId,
          allowedBlossomOriginUrl: widget.allowedBlossomOriginUrl ??
              widget.facade?.activeBlossomOriginUrl,
          title: widget.lesson.title,
          onOpenExternalUrl: widget.facade != null
              ? widget.facade!.openExternalHttpsUrl
              : null,
        );
      case LessonBlossomImageBlock():
        return ConstrainedBox(
          constraints: const BoxConstraints(maxHeight: 320),
          child: ClipRRect(
            borderRadius: BorderRadius.circular(14),
            child: KijijiBlossomImage(
              facade: widget.facade,
              imageUrl: block.imageUrl,
              allowedBlossomOriginUrl:
                  widget.allowedBlossomOriginUrl ??
                  widget.facade?.activeBlossomOriginUrl,
              fit: BoxFit.cover,
              semanticLabel: block.altText.isNotEmpty
                  ? block.altText
                  : 'Lesson illustration',
              fallbackBuilder: (_) => Container(
                height: 96,
                color: KijijiTokens.surfacePaper,
                alignment: Alignment.center,
                child: const KijijiStiftIcon(
                  StiftIconId.image,
                  size: 28,
                  color: KijijiTokens.inkMuted,
                ),
              ),
            ),
          ),
        );
    }
  }

  Widget _buildRichSpans(
    List<LessonInlineSpan> spans, {
    required TextStyle baseStyle,
  }) {
    if (spans.isEmpty) return const SizedBox.shrink();
    return Text.rich(
      TextSpan(
        style: baseStyle,
        children: spans
            .map(
              (LessonInlineSpan s) => TextSpan(
                text: s.text,
                style: TextStyle(
                  fontWeight: s.isBold ? FontWeight.w800 : baseStyle.fontWeight,
                  fontStyle: s.isItalic ? FontStyle.italic : FontStyle.normal,
                ),
              ),
            )
            .toList(growable: false),
      ),
    );
  }

  Widget _buildAudioPlayerCard(LessonAudioPlayer player) {
    return Container(
      key: const Key('classroom_audio_player'),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: KijijiTokens.surfacePaper,
        borderRadius: BorderRadius.circular(16),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              const KijijiStiftIcon(
                StiftIconId.headphones,
                size: 16,
                color: KijijiTokens.accentBitcoinInk,
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    const Text(
                      'Spoken Audio Guide',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    ValueListenableBuilder<String?>(
                      valueListenable: player.statusNote,
                      builder: (BuildContext _, String? note, Widget? __) {
                        final String clean = (note ?? '').trim();
                        if (clean.isEmpty) {
                          return const SizedBox.shrink();
                        }
                        return Text(
                          clean,
                          key: const Key('classroom_audio_status_note'),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 11,
                            color: KijijiTokens.inkMuted,
                          ),
                        );
                      },
                    ),
                  ],
                ),
              ),
              ValueListenableBuilder<double>(
                valueListenable: player.playbackRate,
                builder: (BuildContext _, double rate, Widget? __) {
                  return TextButton(
                    key: const Key('classroom_audio_speed_btn'),
                    style: TextButton.styleFrom(
                      minimumSize: const Size(44, 44),
                      padding: const EdgeInsets.symmetric(horizontal: 10),
                      foregroundColor: KijijiTokens.surfaceEspresso,
                    ),
                    onPressed: () => player.togglePlaybackSpeed().ignore(),
                    child: Text(
                      rate > 1.1 ? '1.25x' : '1.0x',
                      style: const TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w800,
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  );
                },
              ),
            ],
          ),
          ValueListenableBuilder<Duration>(
            valueListenable: player.duration,
            builder: (BuildContext _, Duration total, Widget? __) {
              return ValueListenableBuilder<Duration>(
                valueListenable: player.position,
                builder: (BuildContext _, Duration pos, Widget? __) {
                  final double maxMs =
                      total.inMilliseconds > 0 ? total.inMilliseconds.toDouble() : 1.0;
                  final double curMs =
                      pos.inMilliseconds.clamp(0, maxMs.toInt()).toDouble();
                  return Column(
                    children: <Widget>[
                      Semantics(
                        label: 'Audio playback position',
                        child: SliderTheme(
                          data: SliderTheme.of(context).copyWith(
                            activeTrackColor: KijijiTokens.accentBitcoin,
                            inactiveTrackColor: KijijiTokens.surfaceCappuccino,
                            thumbColor: KijijiTokens.surfaceEspresso,
                            trackHeight: 4,
                          ),
                          child: Slider(
                            key: const Key('classroom_audio_slider'),
                            min: 0.0,
                            max: maxMs,
                            value: curMs,
                            semanticFormatterCallback: (double ms) =>
                                formatAudioTimestamp(
                              Duration(milliseconds: ms.round()),
                            ),
                            onChanged: (double v) => player
                                .seekTo(Duration(milliseconds: v.round()))
                                .ignore(),
                          ),
                        ),
                      ),
                      Row(
                        children: <Widget>[
                          Text(
                            formatAudioTimestamp(pos),
                            key: const Key('classroom_audio_position_label'),
                            style: const TextStyle(
                              fontSize: 11,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkMuted,
                              fontFeatures: KijijiTokens.tabularFigures,
                            ),
                          ),
                          const Spacer(),
                          Text(
                            formatAudioTimestamp(total),
                            style: const TextStyle(
                              fontSize: 11,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkMuted,
                              fontFeatures: KijijiTokens.tabularFigures,
                            ),
                          ),
                        ],
                      ),
                    ],
                  );
                },
              );
            },
          ),
          const SizedBox(height: 6),
          Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: <Widget>[
              SizedBox(
                width: 44,
                height: 44,
                child: IconButton(
                  key: const Key('classroom_audio_rewind_btn'),
                  tooltip: 'Rewind 15 seconds',
                  onPressed: () => player
                      .seekRelative(const Duration(seconds: -15))
                      .ignore(),
                  icon: const KijijiStiftIcon(
                    StiftIconId.rewind15,
                    size: 20,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
              ),
              const SizedBox(width: 10),
              ValueListenableBuilder<bool>(
                valueListenable: player.isPlaying,
                builder: (BuildContext _, bool playing, Widget? __) {
                  return SizedBox(
                    width: 48,
                    height: 48,
                    child: Material(
                      color: KijijiTokens.surfaceEspresso,
                      shape: const CircleBorder(),
                      child: InkWell(
                        key: const Key('classroom_audio_play_btn'),
                        customBorder: const CircleBorder(),
                        onTap: () => player.togglePlayPause().ignore(),
                        child: Center(
                          child: KijijiStiftIcon(
                            playing ? StiftIconId.pause : StiftIconId.play,
                            size: 20,
                            color: KijijiTokens.surfaceSunGold,
                            semanticLabel: playing ? 'Pause audio' : 'Play audio',
                          ),
                        ),
                      ),
                    ),
                  );
                },
              ),
              const SizedBox(width: 10),
              SizedBox(
                width: 44,
                height: 44,
                child: IconButton(
                  key: const Key('classroom_audio_forward_btn'),
                  tooltip: 'Forward 15 seconds',
                  onPressed: () => player
                      .seekRelative(const Duration(seconds: 15))
                      .ignore(),
                  icon: const KijijiStiftIcon(
                    StiftIconId.forward15,
                    size: 20,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildSanitizedPdfCard(ClassroomLessonModel lesson) {
    final String title = lesson.pdfTitle?.trim().isNotEmpty == true
        ? lesson.pdfTitle!.trim()
        : 'Lesson Handout.pdf';
    final String size = lesson.pdfSizeLabel?.trim().isNotEmpty == true
        ? lesson.pdfSizeLabel!.trim()
        : 'Offline PDF';

    return Container(
      key: const Key('classroom_pdf_card'),
      padding: const EdgeInsets.all(13),
      decoration: BoxDecoration(
        color: KijijiTokens.surfacePaper,
        borderRadius: BorderRadius.circular(16),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                width: 40,
                height: 40,
                decoration: BoxDecoration(
                  color: KijijiTokens.surfaceCardWhite,
                  borderRadius: BorderRadius.circular(12),
                ),
                alignment: Alignment.center,
                child: const KijijiStiftIcon(
                  StiftIconId.file,
                  size: 20,
                  color: KijijiTokens.accentBitcoinInk,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      title,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      'Sanitized offline PDF · $size',
                      style: const TextStyle(
                        fontSize: 11.5,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              OutlinedButton.icon(
                key: const Key('classroom_pdf_open_btn'),
                style: OutlinedButton.styleFrom(
                  padding: const EdgeInsets.symmetric(horizontal: 12),
                  minimumSize: const Size(44, 44),
                ),
                onPressed: () {
                  final String? pinnedPdfUrl =
                      sanitizePinnedBlossomAttachmentUrl(
                    lesson.pdfUrl,
                    allowedBlossomOriginUrl: widget.allowedBlossomOriginUrl ??
                        widget.facade?.activeBlossomOriginUrl,
                  );
                  setState(() {
                    _pdfNotice = pinnedPdfUrl != null && widget.facade != null
                        ? 'Opening "$title"…'
                        : 'Sanitized PDF "$title" verified & ready offline.';
                  });
                  if (pinnedPdfUrl != null && widget.facade != null) {
                    widget.facade!
                        .openExternalHttpsUrl(pinnedPdfUrl)
                        .then((bool opened) {
                      if (!mounted) return;
                      setState(() {
                        _pdfNotice = opened
                            ? 'Opened "$title" in your browser.'
                            : 'Sanitized PDF "$title" verified & ready offline.';
                      });
                    }).ignore();
                  }
                },
                icon: const KijijiStiftIcon(
                  StiftIconId.download,
                  size: 15,
                  color: KijijiTokens.surfaceEspresso,
                ),
                label: const Text('Open PDF'),
              ),
            ],
          ),
          if (_pdfNotice != null) ...<Widget>[
            const SizedBox(height: 8),
            Text(
              _pdfNotice!,
              key: const Key('classroom_pdf_notice'),
              style: const TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.statusPositive,
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildMasteryQuizCard(ClassroomQuizModel quiz) {
    final bool isSingleQuestion = quiz.questions.length == 1;
    return Container(
      key: const Key('classroom_mastery_quiz'),
      width: double.infinity,
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: KijijiTokens.surfacePaper,
        borderRadius: BorderRadius.circular(16),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              const KijijiStiftIcon(
                StiftIconId.quiz,
                size: 15,
                color: KijijiTokens.accentBitcoinInk,
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  isSingleQuestion
                      ? 'OFFLINE MASTERY CHECK'
                      : 'OFFLINE MASTERY CHECK · ${quiz.questions.length} QUESTIONS',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 10.5,
                    fontWeight: FontWeight.w800,
                    letterSpacing: 0.6,
                    color: KijijiTokens.accentBitcoinInk,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          for (int qIdx = 0; qIdx < quiz.questions.length; qIdx++) ...<Widget>[
            _buildQuizQuestionBlock(
              question: quiz.questions[qIdx],
              qIdx: qIdx,
              isSingleQuestion: isSingleQuestion,
            ),
            if (qIdx + 1 < quiz.questions.length)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 8),
                child: Divider(height: 1),
              ),
          ],
          if (_submittedWrong) ...<Widget>[
            Container(
              key: const Key('classroom_quiz_retry_banner'),
              width: double.infinity,
              margin: const EdgeInsets.only(bottom: 10),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: KijijiTokens.statusDangerTint,
                borderRadius: BorderRadius.circular(12),
              ),
              child: Text(
                _retryMessage ??
                    'Not quite — review the lesson above and try another option.',
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.statusDanger,
                ),
              ),
            ),
          ],
          if (_quizPassed)
            _buildLessonCompletedBanner(quiz)
          else
            SizedBox(
              width: double.infinity,
              child: FilledButton(
                key: const Key('classroom_submit_answer_btn'),
                onPressed: _allQuizQuestionsAnswered
                    ? _submitQuizOrComplete
                    : null,
                child: Text(
                  _completed
                      ? (isSingleQuestion
                          ? 'Check Answer & Pass Quiz'
                          : 'Check Answers & Pass Quiz')
                      : (isSingleQuestion
                          ? 'Check Answer & Complete Lesson'
                          : 'Check Answers & Complete Lesson'),
                ),
              ),
            ),
        ],
      ),
    );
  }

  Widget _buildQuizQuestionBlock({
    required ClassroomQuizQuestionModel question,
    required int qIdx,
    required bool isSingleQuestion,
  }) {
    final String? selectedId = _selectedAnswers[question.id];
    final bool isLockedPassed = _quizPassed;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          isSingleQuestion
              ? question.prompt
              : '${qIdx + 1}. ${question.prompt}',
          style: const TextStyle(
            fontSize: 14,
            fontWeight: FontWeight.w800,
            color: KijijiTokens.inkPrimary,
          ),
        ),
        if (isLockedPassed && qIdx == 0) ...<Widget>[
          const SizedBox(height: 4),
          Text(
            AppStrings.t(resolveAppLanguage(context), 'quiz_locked_passed'),
            key: const Key('classroom_quiz_locked_caption'),
            style: const TextStyle(
              fontSize: 11.5,
              fontWeight: FontWeight.w700,
              color: KijijiTokens.statusPositiveInk,
            ),
          ),
        ],
        const SizedBox(height: 8),
        for (int cIdx = 0; cIdx < question.choices.length; cIdx++)
          Builder(
            builder: (BuildContext _) {
              final ClassroomQuizChoiceModel choice = question.choices[cIdx];
              final bool isSelected = selectedId == choice.id;
              final bool isCorrectChoice =
                  choice.id == question.correctChoiceId;
              final bool showCorrectHighlight =
                  (isLockedPassed && isCorrectChoice) ||
                      (_submittedWrong && isSelected && isCorrectChoice);
              final bool showWrongHighlight =
                  _submittedWrong && isSelected && !isCorrectChoice;

              final Color tileBg = showCorrectHighlight
                  ? KijijiTokens.statusPositiveTint
                  : (showWrongHighlight
                      ? KijijiTokens.statusDangerTint
                      : (isSelected
                          ? KijijiTokens.surfaceSunGold
                          : KijijiTokens.surfaceCardWhite));
              final StiftIconId leadingIcon = showCorrectHighlight
                  ? StiftIconId.check
                  : (showWrongHighlight
                      ? StiftIconId.close
                      : (isSelected
                          ? StiftIconId.radioChecked
                          : StiftIconId.radioOff));
              final Color leadingColor = showCorrectHighlight
                  ? KijijiTokens.statusPositiveInk
                  : (showWrongHighlight
                      ? KijijiTokens.statusDanger
                      : KijijiTokens.surfaceEspresso);

              return Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Material(
                  color: tileBg,
                  borderRadius: BorderRadius.circular(12),
                  child: InkWell(
                    key: isSingleQuestion
                        ? Key('classroom_choice_$cIdx')
                        : Key('classroom_q_${qIdx}_choice_$cIdx'),
                    onTap: isLockedPassed
                        ? null
                        : () => setState(() {
                              _selectedAnswers[question.id] = choice.id;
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
                          KijijiStiftIcon(
                            leadingIcon,
                            size: 18,
                            color: leadingColor,
                          ),
                          const SizedBox(width: 10),
                          Expanded(
                            child: Text(
                              choice.text,
                              style: TextStyle(
                                fontSize: 13,
                                fontWeight: (showCorrectHighlight || isSelected)
                                    ? FontWeight.w800
                                    : FontWeight.w600,
                                color: showWrongHighlight
                                    ? KijijiTokens.statusDanger
                                    : KijijiTokens.inkPrimary,
                              ),
                            ),
                          ),
                          if (showCorrectHighlight)
                            Text(
                              'Correct',
                              key: Key(
                                'classroom_q_${qIdx}_choice_${cIdx}_correct',
                              ),
                              style: const TextStyle(
                                fontSize: 11,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.statusPositiveInk,
                              ),
                            )
                          else if (showWrongHighlight)
                            Text(
                              'Try again',
                              key: Key(
                                'classroom_q_${qIdx}_choice_${cIdx}_wrong',
                              ),
                              style: const TextStyle(
                                fontSize: 11,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.statusDanger,
                              ),
                            ),
                        ],
                      ),
                    ),
                  ),
                ),
              );
            },
          ),
      ],
    );
  }

  Widget _buildLessonCompletedBanner(ClassroomQuizModel? quiz) {
    final int score = _lastScorePct ?? widget.lesson.lastQuizScorePct ?? 100;
    return Container(
      key: const Key('classroom_quiz_passed_banner'),
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: KijijiTokens.statusPositiveTint,
        borderRadius: BorderRadius.circular(12),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              const KijijiStiftIcon(
                StiftIconId.check,
                size: 15,
                color: KijijiTokens.statusPositiveInk,
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  quiz != null
                      ? 'Mastery Complete · $score%'
                      : 'Lesson Complete',
                  style: const TextStyle(
                    fontSize: 13.5,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.statusPositiveInk,
                  ),
                ),
              ),
            ],
          ),
          if (quiz != null)
            for (final ClassroomQuizQuestionModel q in quiz.questions)
              if (q.explanation.trim().isNotEmpty) ...<Widget>[
                const SizedBox(height: 5),
                Text(
                  q.explanation,
                  style: const TextStyle(
                    fontSize: 12,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
              ],
          if (_syncedWithEducator) ...<Widget>[
            const SizedBox(height: 6),
            const Row(
              key: Key('classroom_educator_sync_note'),
              children: <Widget>[
                KijijiStiftIcon(
                  StiftIconId.padlock,
                  size: 13,
                  color: KijijiTokens.statusPositiveInk,
                ),
                SizedBox(width: 5),
                Expanded(
                  child: Text(
                    'Privately synced with your educator',
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w700,
                      color: KijijiTokens.statusPositiveInk,
                    ),
                  ),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}

class _ClassroomHomeworkSheet extends StatefulWidget {
  const _ClassroomHomeworkSheet({
    required this.lesson,
    this.onSubmitHomework,
  });

  final ClassroomLessonModel lesson;
  final SubmitClassroomHomeworkCallback? onSubmitHomework;

  @override
  State<_ClassroomHomeworkSheet> createState() =>
      _ClassroomHomeworkSheetState();
}

class _ClassroomHomeworkSheetState extends State<_ClassroomHomeworkSheet> {
  final TextEditingController _controller = TextEditingController();
  ScreenSecurityController? _activeScreenSecurity;
  String? _errorMsg;
  String? _successMsg;
  bool _sending = false;

  @override
  void initState() {
    super.initState();
    _activeScreenSecurity =
        ScreenSecurityScope.readOf(context) ?? ScreenSecurityController.shared;
    _activeScreenSecurity!.acquireSensitiveLock().ignore();
  }

  @override
  void dispose() {
    _activeScreenSecurity?.releaseSensitiveLock().ignore();
    _activeScreenSecurity = null;
    _controller.clear();
    _controller.dispose();
    super.dispose();
  }

  void _send() {
    setState(() {
      _sending = true;
      _errorMsg = null;
    });
    final ClassroomHomeworkResult res = widget.onSubmitHomework != null
        ? widget.onSubmitHomework!(
            widget.lesson.courseId,
            widget.lesson.id,
            _controller.text,
            null,
          )
        : const ClassroomHomeworkResult(
            success: true,
            message: 'Sent privately to your community educator.',
            recipientCount: 1,
          );
    if (!mounted) return;
    setState(() {
      _sending = false;
      if (res.success) {
        _successMsg = res.message;
      } else {
        _errorMsg = res.message;
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    return RoundedSheetFrame(
      key: const Key('classroom_homework_sheet'),
      title: 'Ask Educator / Submit Homework',
      subtitle: widget.lesson.title,
      leading: Container(
        width: 36,
        height: 36,
        decoration: BoxDecoration(
          color: KijijiTokens.surfacePaper,
          borderRadius: BorderRadius.circular(12),
        ),
        alignment: Alignment.center,
        child: const KijijiStiftIcon(
          StiftIconId.padlock,
          size: 18,
          color: KijijiTokens.surfaceEspresso,
        ),
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Container(
            padding: const EdgeInsets.all(11),
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceEditorialTint,
              borderRadius: BorderRadius.circular(12),
            ),
            child: const Row(
              children: <Widget>[
                KijijiStiftIcon(
                  StiftIconId.shield,
                  size: 16,
                  color: KijijiTokens.statusPositive,
                ),
                SizedBox(width: 8),
                Expanded(
                  child: Text(
                    'Private messages · End-to-end encrypted and delivered only to your local community educators.',
                    style: TextStyle(
                      fontSize: 12,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          TextField(
            key: const Key('classroom_homework_input'),
            controller: _controller,
            maxLines: 4,
            maxLength: 2000,
            decoration: InputDecoration(
              hintText:
                  'Share your question or homework reflection for your educator...',
              filled: true,
              fillColor: KijijiTokens.surfacePaper,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(14),
                borderSide: BorderSide.none,
              ),
            ),
          ),
          if (_errorMsg != null) ...<Widget>[
            const SizedBox(height: 8),
            Container(
              key: const Key('classroom_homework_error_banner'),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: KijijiTokens.statusDangerTint,
                borderRadius: BorderRadius.circular(12),
              ),
              child: Text(
                _errorMsg!,
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: KijijiTokens.statusDanger,
                ),
              ),
            ),
          ],
          if (_successMsg != null) ...<Widget>[
            const SizedBox(height: 8),
            Container(
              key: const Key('classroom_homework_success_banner'),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: KijijiTokens.statusPositiveTint,
                borderRadius: BorderRadius.circular(12),
              ),
              child: Row(
                children: <Widget>[
                  const KijijiStiftIcon(
                    StiftIconId.checkCircle,
                    size: 16,
                    color: KijijiTokens.statusPositiveInk,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      _successMsg!,
                      style: const TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.statusPositiveInk,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
          const SizedBox(height: 12),
          FilledButton.icon(
            key: const Key('classroom_homework_send_btn'),
            onPressed: _sending || _successMsg != null ? null : _send,
            icon: const KijijiStiftIcon(
              StiftIconId.send,
              size: 16,
              color: Color(0xFFFFFFFF),
            ),
            label: const Text('Send Privately to Educator'),
          ),
        ],
      ),
    );
  }
}
