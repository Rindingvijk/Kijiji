/// Expandable Classroom Course Detail Sheet (`ADR-0006` §9).
///
/// Features:
/// - Smooth expandable `DraggableScrollableSheet` (`0.88 -> 1.0`) with top corner radius interpolation.
/// - Course cover (origin-pinned Blossom photo, local asset, or Kijiji vector fallback),
///   calm provenance badge, Tourist access badge, optional Learn & Earn pool summary,
///   `Save Course Offline` toggle, calm educator-privacy note, and ordered lessons list
///   with media tags (`Video`, `Audio`, `PDF`, `Quiz`) and drip-unlock countdowns.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`, or `lib/core/security/`.
/// Strictly `KijijiStiftIcon` only.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/classroom/lesson_markdown_parser.dart'
    show
        LessonMarkdownBlock,
        LessonYoutubeVideoBlock,
        parseLessonMarkdownBlocks,
        sanitizePinnedBlossomAttachmentUrl;
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';
import 'classroom_certificate_sheet.dart' show classroomRewardStatusCopy;

Future<void> showClassroomCourseDetailSheet({
  required BuildContext context,
  AppRuntimeFacade? facade,
  required ClassroomCourseModel initialCourse,
  required ClassroomCourseModel? Function(String courseId) loadLatestCourse,
  required String? allowedBlossomOriginUrl,
  required bool Function(String courseId, bool savedOffline) onToggleSaveOffline,
  required void Function(
    ClassroomCourseModel course,
    ClassroomLessonModel lesson,
  ) onOpenLesson,
  VoidCallback? onViewCertificate,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return ClassroomCourseDetailSheet(
        facade: facade,
        initialCourse: initialCourse,
        loadLatestCourse: loadLatestCourse,
        allowedBlossomOriginUrl: allowedBlossomOriginUrl,
        onToggleSaveOffline: onToggleSaveOffline,
        onOpenLesson: onOpenLesson,
        onViewCertificate: onViewCertificate,
      );
    },
  );
}

class ClassroomCourseDetailSheet extends StatefulWidget {
  const ClassroomCourseDetailSheet({
    super.key,
    this.facade,
    required this.initialCourse,
    required this.loadLatestCourse,
    required this.allowedBlossomOriginUrl,
    required this.onToggleSaveOffline,
    required this.onOpenLesson,
    this.onViewCertificate,
  });

  final AppRuntimeFacade? facade;
  final ClassroomCourseModel initialCourse;
  final ClassroomCourseModel? Function(String courseId) loadLatestCourse;
  final String? allowedBlossomOriginUrl;
  final bool Function(String courseId, bool savedOffline) onToggleSaveOffline;
  final void Function(
    ClassroomCourseModel course,
    ClassroomLessonModel lesson,
  ) onOpenLesson;
  final VoidCallback? onViewCertificate;

  @override
  State<ClassroomCourseDetailSheet> createState() =>
      _ClassroomCourseDetailSheetState();
}

class _ClassroomCourseDetailSheetState
    extends State<ClassroomCourseDetailSheet> {
  static const double _initialExtent = 0.88;
  static const double _minExtent = 0.55;
  static const double _maxExtent = 1.0;

  final DraggableScrollableController _sheetController =
      DraggableScrollableController();
  double _sheetExtent = _initialExtent;

  @override
  void initState() {
    super.initState();
    _sheetController.addListener(_onExtentChanged);
  }

  @override
  void dispose() {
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

  List<String> _mediaTagsForLesson(ClassroomLessonModel lesson) {
    final List<String> tags = <String>[];
    final List<LessonMarkdownBlock> blocks =
        parseLessonMarkdownBlocks(lesson.markdownBody);
    final bool hasYoutube = blocks.any(
      (LessonMarkdownBlock b) => b is LessonYoutubeVideoBlock,
    );
    if (hasYoutube || lesson.hasBlossomVideo) {
      tags.add('Video');
    }
    if (lesson.hasAudio) {
      tags.add('Audio');
    }
    if (lesson.hasPdf) {
      tags.add('PDF');
    }
    if (lesson.hasQuiz) {
      tags.add('Quiz');
    }
    return tags;
  }

  @override
  Widget build(BuildContext context) {
    final ClassroomCourseModel course =
        widget.loadLatestCourse(widget.initialCourse.id) ??
            widget.initialCourse;

    final double expandProgress =
        ((_sheetExtent - _initialExtent) / (_maxExtent - _initialExtent))
            .clamp(0.0, 1.0);
    final double topRadius =
        KijijiTokens.sheetTopRadius * (1.0 - expandProgress);
    final bool isExpanded = _sheetExtent >= 0.96;
    final double topSafe = MediaQuery.paddingOf(context).top * expandProgress;

    final String? pinnedCoverUrl = sanitizePinnedBlossomAttachmentUrl(
      course.coverImageUrl,
      allowedBlossomOriginUrl: widget.allowedBlossomOriginUrl,
    );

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
            key: const Key('classroom_course_detail_sheet'),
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
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        Text(
                          course.title,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                        const SizedBox(height: 2),
                        Text(
                          '${course.completedLessonsCount}/${course.totalLessonsCount} lessons completed',
                          style: const TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkSecondary,
                            fontFeatures: KijijiTokens.tabularFigures,
                          ),
                        ),
                      ],
                    ),
                  ),
                  SizedBox(
                    width: 44,
                    height: 44,
                    child: IconButton(
                      key: const Key('course_detail_expand_btn'),
                      tooltip: isExpanded ? 'Restore size' : 'Expand',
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
                      key: const Key('course_detail_close_btn'),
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
                effectiveBottomSafeInset(ctx) + 24,
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                ClipRRect(
                  borderRadius: BorderRadius.circular(18),
                  child: SizedBox(
                    height: 156,
                    width: double.infinity,
                    child: _buildCourseCover(course, pinnedCoverUrl),
                  ),
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: <Widget>[
                    if (course.provenanceLabel.isNotEmpty)
                      Container(
                        key: const Key('course_detail_provenance_badge'),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 10,
                          vertical: 5,
                        ),
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfacePaper,
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            const KijijiStiftIcon(
                              StiftIconId.book,
                              size: 13,
                              color: KijijiTokens.inkSecondary,
                            ),
                            const SizedBox(width: 5),
                            Flexible(
                              child: Text(
                                course.provenanceLabel,
                                style: const TextStyle(
                                  fontSize: 11.5,
                                  fontWeight: FontWeight.w700,
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    if (course.isOpenToTourists)
                      Container(
                        key: const Key('course_detail_tourist_pill'),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 10,
                          vertical: 5,
                        ),
                        decoration: BoxDecoration(
                          color: KijijiTokens.statusPositiveTint,
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: const Row(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            KijijiStiftIcon(
                              StiftIconId.tourist,
                              size: 13,
                              color: KijijiTokens.statusPositiveInk,
                            ),
                            SizedBox(width: 5),
                            Text(
                              'Open to Visitors',
                              style: TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.statusPositiveInk,
                              ),
                            ),
                          ],
                        ),
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                Text(
                  course.description,
                  style: const TextStyle(
                    fontSize: 13.5,
                    height: 1.45,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                if (course.rewardSats > 0) ...<Widget>[
                  const SizedBox(height: 12),
                  _buildRewardPoolBanner(course),
                ],
                const SizedBox(height: 12),
                Row(
                  children: <Widget>[
                    Expanded(
                      child: OutlinedButton.icon(
                        key: const Key('course_save_offline_btn'),
                        style: OutlinedButton.styleFrom(
                          backgroundColor: course.savedOffline
                              ? KijijiTokens.statusPositiveTint
                              : KijijiTokens.surfaceCardWhite,
                          foregroundColor: course.savedOffline
                              ? KijijiTokens.statusPositiveInk
                              : KijijiTokens.surfaceEspresso,
                          side: BorderSide(
                            color: course.savedOffline
                                ? KijijiTokens.statusPositive
                                : KijijiTokens.surfaceCappuccino,
                          ),
                        ),
                        onPressed: () {
                          widget.onToggleSaveOffline(
                            course.id,
                            !course.savedOffline,
                          );
                          setState(() {});
                        },
                        icon: KijijiStiftIcon(
                          course.savedOffline
                              ? StiftIconId.checkCircle
                              : StiftIconId.download,
                          size: 16,
                          color: course.savedOffline
                              ? KijijiTokens.statusPositiveInk
                              : KijijiTokens.surfaceEspresso,
                        ),
                        label: Text(
                          course.savedOffline
                              ? 'Saved Offline'
                              : 'Save Course Offline',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                    ),
                    if (course.isCompleted &&
                        widget.onViewCertificate != null) ...<Widget>[
                      const SizedBox(width: 8),
                      FilledButton.icon(
                        key: const Key('course_detail_view_certificate_btn'),
                        style: FilledButton.styleFrom(
                          backgroundColor: KijijiTokens.surfaceSunGold,
                          foregroundColor: KijijiTokens.surfaceEspresso,
                        ),
                        onPressed: widget.onViewCertificate,
                        icon: const KijijiStiftIcon(
                          StiftIconId.certificate,
                          size: 16,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                        label: const Text('Certificate'),
                      ),
                    ],
                  ],
                ),
                const SizedBox(height: 10),
                Container(
                  key: const Key('course_progress_privacy_note'),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 8,
                  ),
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceEditorialTint,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: const Row(
                    children: <Widget>[
                      KijijiStiftIcon(
                        StiftIconId.padlock,
                        size: 14,
                        color: KijijiTokens.inkMuted,
                      ),
                      SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          'Progress is shared privately with your community educator',
                          style: TextStyle(
                            fontSize: 12,
                            color: KijijiTokens.inkSecondary,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 16),
                const Text(
                  'Lessons',
                  style: TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                const SizedBox(height: 8),
                for (int i = 0; i < course.lessons.length; i++)
                  _buildLessonRow(course, course.lessons[i], i + 1),
                ],
              ),
            ),
          );
        },
      ),
    );
  }

  Widget _buildCourseCover(
    ClassroomCourseModel course,
    String? pinnedCoverUrl,
  ) {
    if (pinnedCoverUrl != null) {
      return KijijiBlossomImage(
        facade: widget.facade,
        imageUrl: pinnedCoverUrl,
        allowedBlossomOriginUrl:
            widget.allowedBlossomOriginUrl ??
            widget.facade?.activeBlossomOriginUrl,
        fit: BoxFit.cover,
        fallbackBuilder: (_) => _buildFallbackCover(course),
      );
    }
    if (course.coverAssetPath != null &&
        course.coverAssetPath!.startsWith('assets/')) {
      return ColoredBox(
        color: KijijiTokens.surfaceEditorialTint,
        child: Image.asset(
          course.coverAssetPath!,
          fit: BoxFit.cover,
          alignment: Alignment.topCenter,
          semanticLabel: course.title,
        ),
      );
    }
    return _buildFallbackCover(course);
  }

  Widget _buildFallbackCover(ClassroomCourseModel course) {
    return Container(
      color: KijijiTokens.surfaceEspresso,
      alignment: Alignment.center,
      child: KijijiStiftIcon(
        course.isOpenToTourists
            ? StiftIconId.compass
            : StiftIconId.graduationCap,
        size: 44,
        color: KijijiTokens.surfaceSunGold,
      ),
    );
  }

  Widget _buildRewardPoolBanner(ClassroomCourseModel course) {
    final String statusCopy = classroomRewardStatusCopy(
      course.rewardStatus,
      course.rewardSats,
    );
    final bool isSpotsFilled =
        course.rewardStatus == ClassroomRewardStatus.spotsFilled ||
            (course.rewardMaxSpots > 0 && course.rewardSpotsRemaining == 0);
    final String headline = statusCopy.isNotEmpty
        ? statusCopy
        : isSpotsFilled
            ? 'All reward spots filled — certificate still available'
            : 'Learn & Earn: +${formatGroupedInt(course.rewardSats)} sats · ${course.rewardSpotsRemaining} of ${course.rewardMaxSpots} spots left';

    return Container(
      key: const Key('course_detail_reward_banner'),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: isSpotsFilled
            ? KijijiTokens.surfacePaper
            : KijijiTokens.surfaceSunGold,
        borderRadius: BorderRadius.circular(14),
      ),
      child: Row(
        children: <Widget>[
          KijijiStiftIcon(
            isSpotsFilled ? StiftIconId.info : StiftIconId.coins,
            size: 18,
            color: KijijiTokens.surfaceEspresso,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              headline,
              style: const TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.surfaceEspresso,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildLessonRow(
    ClassroomCourseModel course,
    ClassroomLessonModel lesson,
    int indexNumber,
  ) {
    final List<String> mediaTags = _mediaTagsForLesson(lesson);
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: Material(
        color: KijijiTokens.surfaceEditorialTint,
        borderRadius: BorderRadius.circular(16),
        child: InkWell(
          key: Key('course_lesson_row_${lesson.id}'),
          borderRadius: BorderRadius.circular(16),
          onTap: () => widget.onOpenLesson(course, lesson),
          child: Padding(
            padding: const EdgeInsets.all(13),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Container(
                  width: 38,
                  height: 38,
                  decoration: BoxDecoration(
                    color: lesson.isCompleted
                        ? KijijiTokens.statusPositiveTint
                        : lesson.isDripLocked
                            ? KijijiTokens.surfacePaper
                            : KijijiTokens.statusCautionTint,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  alignment: Alignment.center,
                  child: KijijiStiftIcon(
                    lesson.isCompleted
                        ? StiftIconId.checkCircle
                        : lesson.isDripLocked
                            ? StiftIconId.clock
                            : StiftIconId.play,
                    size: 19,
                    color: lesson.isCompleted
                        ? KijijiTokens.statusPositive
                        : lesson.isDripLocked
                            ? KijijiTokens.inkMuted
                            : KijijiTokens.accentBitcoin,
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        lesson.title,
                        style: const TextStyle(
                          fontSize: 14,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      const SizedBox(height: 3),
                      Text(
                        lesson.summary,
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 12,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                      const SizedBox(height: 6),
                      Wrap(
                        spacing: 6,
                        runSpacing: 4,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: <Widget>[
                          Text(
                            '#$indexNumber · ${lesson.durationLabel}',
                            style: const TextStyle(
                              fontSize: 11,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkMuted,
                              fontFeatures: KijijiTokens.tabularFigures,
                            ),
                          ),
                          if (lesson.isDripLocked)
                            Container(
                              key: Key('course_lesson_drip_${lesson.id}'),
                              padding: const EdgeInsets.symmetric(
                                horizontal: 7,
                                vertical: 2,
                              ),
                              decoration: BoxDecoration(
                                color: KijijiTokens.statusCautionTint,
                                borderRadius: BorderRadius.circular(999),
                              ),
                              child: Text(
                                lesson.dripStatusLabel,
                                style: const TextStyle(
                                  fontSize: 10.5,
                                  fontWeight: FontWeight.w800,
                                  color: KijijiTokens.statusCaution,
                                ),
                              ),
                            ),
                          for (final String tag in mediaTags)
                            Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 7,
                                vertical: 2,
                              ),
                              decoration: BoxDecoration(
                                color: KijijiTokens.surfacePaper,
                                borderRadius: BorderRadius.circular(999),
                              ),
                              child: Text(
                                tag,
                                style: const TextStyle(
                                  fontSize: 10.5,
                                  fontWeight: FontWeight.w700,
                                  color: KijijiTokens.inkSecondary,
                                ),
                              ),
                            ),
                        ],
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 6),
                const Padding(
                  padding: EdgeInsets.only(top: 8),
                  child: KijijiStiftIcon(
                    StiftIconId.chevronRight,
                    size: 17,
                    color: KijijiTokens.inkMuted,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
