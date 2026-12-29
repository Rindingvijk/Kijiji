/// Redesigned Classroom Tab Body (`ADR-0006` §9 — 2-Column Visual Course Grid).
///
/// Features:
/// - Conditional `Continue Learning` card shown ONLY when learner has an in-progress unlocked course.
/// - Compact `My Certificates` entry row opening the earned `NIP-58` certificate gallery.
/// - Responsive 2-column visual course grid matching Market's borderless card grammar, with
///   cover image (or Kijiji vector cover fallback), Course Title, slim progress bar (`3/5` or
///   `3 lessons`), offline checkmark when saved, `Visitors Welcome` badge on Tourist-enabled
///   courses, and `+500 sats` badge when a Learn & Earn reward pool has open spots.
/// - Clean empty state (`Key('classroom_live_empty_state')`) with zero mockup data when `courses.isEmpty`.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`, or `lib/core/security/`.
/// Strictly `KijijiStiftIcon` only.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../application/classroom/lesson_markdown_parser.dart'
    show sanitizePinnedBlossomAttachmentUrl;
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/stift_icon.dart';

class ClassroomTabBody extends StatelessWidget {
  const ClassroomTabBody({
    super.key,
    required this.courses,
    required this.certificatesCount,
    required this.onOpenCourse,
    required this.onContinueLesson,
    required this.onOpenCertificates,
    this.facade,
    this.allowedBlossomOriginUrl,
    this.onRefresh,
  });

  final List<ClassroomCourseModel> courses;
  final int certificatesCount;
  final ValueChanged<ClassroomCourseModel> onOpenCourse;
  final void Function(
    ClassroomCourseModel course,
    ClassroomLessonModel lesson,
  ) onContinueLesson;
  final VoidCallback onOpenCertificates;
  final AppRuntimeFacade? facade;
  final String? allowedBlossomOriginUrl;
  final VoidCallback? onRefresh;

  ClassroomCourseModel? _findContinueCourse() {
    for (final ClassroomCourseModel course in courses) {
      final ClassroomLessonModel? next = course.nextActiveLesson;
      if (course.isInProgress &&
          next != null &&
          next.lockState == 'unlocked' &&
          !next.isDripLocked) {
        return course;
      }
    }
    return null;
  }

  @override
  Widget build(BuildContext context) {
    if (courses.isEmpty) {
      return ListView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: const EdgeInsets.fromLTRB(16, 24, 16, 116),
        children: <Widget>[
          EmptyStateStickerView(
            key: const Key('classroom_live_empty_state'),
            assetPath: 'assets/stickers/classroom_empty.png',
            title: 'No courses available yet',
            subtitle:
                'Community courses for your role will appear here as soon as your educators publish them.',
            ctaLabel: onRefresh != null ? 'Refresh' : null,
            onCtaPressed: onRefresh,
          ),
        ],
      );
    }

    final ClassroomCourseModel? continueCourse = _findContinueCourse();
    final ClassroomLessonModel? continueLesson =
        continueCourse?.nextActiveLesson;

    final double textScale =
        MediaQuery.textScalerOf(context).scale(14.0) / 14.0;
    final double cardExtent =
        (238.0 + (textScale > 1.05 ? (textScale - 1.0) * 68.0 : 0.0))
            .clamp(238.0, 320.0);

    return CustomScrollView(
      key: const Key('classroom_courses_scroll'),
      physics: const AlwaysScrollableScrollPhysics(),
      slivers: <Widget>[
        SliverPadding(
          padding: const EdgeInsets.fromLTRB(16, 14, 16, 0),
          sliver: SliverList(
            delegate: SliverChildListDelegate(
              <Widget>[
                if (continueCourse != null && continueLesson != null) ...<Widget>[
                  _buildContinueLearningCard(continueCourse, continueLesson),
                  const SizedBox(height: 12),
                ],
                _buildCertificatesEntryRow(),
                const SizedBox(height: 14),
                const Text(
                  'Courses',
                  style: TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                const SizedBox(height: 10),
              ],
            ),
          ),
        ),
        SliverPadding(
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 116),
          sliver: SliverGrid(
            key: const Key('classroom_courses_grid'),
            gridDelegate: SliverGridDelegateWithFixedCrossAxisCount(
              crossAxisCount: courses.length == 1 ? 1 : 2,
              mainAxisSpacing: 12,
              crossAxisSpacing: 12,
              mainAxisExtent: cardExtent,
            ),
            delegate: SliverChildBuilderDelegate(
              (BuildContext ctx, int index) {
                return _buildCourseGridCard(courses[index]);
              },
              childCount: courses.length,
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildContinueLearningCard(
    ClassroomCourseModel course,
    ClassroomLessonModel nextLesson,
  ) {
    return BorderlessCard(
      key: const Key('classroom_continue_learning_card'),
      color: KijijiTokens.surfaceCardWhite,
      padding: EdgeInsets.zero,
      child: InkWell(
        onTap: () => onContinueLesson(course, nextLesson),
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        child: ConstrainedBox(
          constraints: const BoxConstraints(minHeight: 44),
          child: Padding(
            padding: const EdgeInsets.all(14),
          child: Row(
            children: <Widget>[
              Container(
                width: 48,
                height: 48,
                decoration: BoxDecoration(
                  color: KijijiTokens.surfaceSunGold,
                  borderRadius: BorderRadius.circular(14),
                ),
                alignment: Alignment.center,
                child: const KijijiStiftIcon(
                  StiftIconId.play,
                  size: 22,
                  color: KijijiTokens.surfaceEspresso,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    const Text(
                      'CONTINUE LEARNING',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 10.5,
                        fontWeight: FontWeight.w800,
                        letterSpacing: 0.6,
                        color: KijijiTokens.accentBitcoinInk,
                      ),
                    ),
                    const SizedBox(height: 3),
                    Text(
                      nextLesson.title,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 14.5,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      '${course.title} · ${course.completedLessonsCount}/${course.totalLessonsCount}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 12,
                        color: KijijiTokens.inkSecondary,
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              Container(
                width: 34,
                height: 34,
                decoration: const BoxDecoration(
                  color: KijijiTokens.surfaceEspresso,
                  shape: BoxShape.circle,
                ),
                alignment: Alignment.center,
                child: const KijijiStiftIcon(
                  StiftIconId.arrowRight,
                  size: 16,
                  color: Color(0xFFFFFFFF),
                ),
              ),
            ],
          ),
          ),
        ),
      ),
    );
  }

  Widget _buildCertificatesEntryRow() {
    return BorderlessCard(
      padding: EdgeInsets.zero,
      child: InkWell(
        key: const Key('classroom_certificates_entry'),
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        onTap: onOpenCertificates,
        child: ConstrainedBox(
          constraints: const BoxConstraints(minHeight: 44),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 11),
            child: Row(
              children: <Widget>[
                Container(
                  width: 36,
                  height: 36,
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceSunGold,
                    borderRadius: BorderRadius.circular(11),
                  ),
                  alignment: Alignment.center,
                  child: const KijijiStiftIcon(
                    StiftIconId.certificate,
                    size: 19,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
                const SizedBox(width: 11),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      const Text(
                        'My Certificates',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      Text(
                        certificatesCount == 0
                            ? 'Earn verified badges as you finish courses'
                            : '$certificatesCount earned · Manage profile badges',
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
                if (certificatesCount > 0) ...<Widget>[
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 3,
                    ),
                    decoration: BoxDecoration(
                      color: KijijiTokens.surfaceEspresso,
                      borderRadius: BorderRadius.circular(999),
                    ),
                    child: Text(
                      '$certificatesCount',
                      style: const TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.surfaceSunGold,
                        fontFeatures: KijijiTokens.tabularFigures,
                      ),
                    ),
                  ),
                  const SizedBox(width: 6),
                ],
                const KijijiStiftIcon(
                  StiftIconId.chevronRight,
                  size: 17,
                  color: KijijiTokens.inkMuted,
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildCourseGridCard(ClassroomCourseModel course) {
    final String? pinnedCoverUrl = sanitizePinnedBlossomAttachmentUrl(
      course.coverImageUrl,
      allowedBlossomOriginUrl: allowedBlossomOriginUrl,
    );
    final String progressLabel = course.completedLessonsCount > 0
        ? '${course.completedLessonsCount}/${course.totalLessonsCount}'
        : '${course.totalLessonsCount} ${course.totalLessonsCount == 1 ? 'lesson' : 'lessons'}';

    return BorderlessCard(
      padding: EdgeInsets.zero,
      child: InkWell(
        key: Key('classroom_course_card_${course.id}'),
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        onTap: () => onOpenCourse(course),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            SizedBox(
              height: 112,
              child: Stack(
                fit: StackFit.expand,
                children: <Widget>[
                  _buildCardCover(course, pinnedCoverUrl),
                  if (course.isOpenToTourists)
                    Positioned(
                      left: 8,
                      top: 8,
                      child: Container(
                        key: Key('course_visitors_badge_${course.id}'),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 7,
                          vertical: 3,
                        ),
                        decoration: BoxDecoration(
                          color: KijijiTokens.statusPositiveTint,
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: const Text(
                          'Visitors Welcome',
                          style: TextStyle(
                            fontSize: 9.5,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.statusPositiveInk,
                          ),
                        ),
                      ),
                    ),
                  if (course.hasOpenRewardPool)
                    Positioned(
                      right: 8,
                      bottom: 8,
                      child: Container(
                        key: Key('course_reward_badge_${course.id}'),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 7,
                          vertical: 3,
                        ),
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfaceSunGold,
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: Text(
                          '+${formatGroupedInt(course.rewardSats)} sats',
                          style: const TextStyle(
                            fontSize: 9.5,
                            fontWeight: FontWeight.w900,
                            color: KijijiTokens.surfaceEspresso,
                            fontFeatures: KijijiTokens.tabularFigures,
                          ),
                        ),
                      ),
                    ),
                  if (course.savedOffline)
                    Positioned(
                      right: 8,
                      top: 8,
                      child: Container(
                        key: Key('course_offline_check_${course.id}'),
                        width: 24,
                        height: 24,
                        decoration: const BoxDecoration(
                          color: KijijiTokens.surfaceCardWhite,
                          shape: BoxShape.circle,
                        ),
                        alignment: Alignment.center,
                        child: const KijijiStiftIcon(
                          StiftIconId.checkCircle,
                          size: 15,
                          color: KijijiTokens.statusPositive,
                          semanticLabel: 'Saved offline',
                        ),
                      ),
                    ),
                ],
              ),
            ),
            Expanded(
              child: Padding(
                padding: const EdgeInsets.fromLTRB(11, 10, 11, 10),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      course.title,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w800,
                        height: 1.25,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    const Spacer(),
                    Row(
                      children: <Widget>[
                        Expanded(
                          child: ClipRRect(
                            borderRadius: BorderRadius.circular(999),
                            child: LinearProgressIndicator(
                              minHeight: 5,
                              value: course.progressFraction,
                              backgroundColor: KijijiTokens.surfacePaper,
                              valueColor: AlwaysStoppedAnimation<Color>(
                                course.isCompleted
                                    ? KijijiTokens.statusPositive
                                    : KijijiTokens.accentBitcoin,
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(width: 7),
                        Text(
                          progressLabel,
                          key: Key('course_progress_label_${course.id}'),
                          style: TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w800,
                            color: course.isCompleted
                                ? KijijiTokens.statusPositiveInk
                                : KijijiTokens.inkSecondary,
                            fontFeatures: KijijiTokens.tabularFigures,
                          ),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildCardCover(
    ClassroomCourseModel course,
    String? pinnedCoverUrl,
  ) {
    if (pinnedCoverUrl != null) {
      return KijijiBlossomImage(
        facade: facade,
        imageUrl: pinnedCoverUrl,
        allowedBlossomOriginUrl: allowedBlossomOriginUrl,
        fit: BoxFit.cover,
        alignment: Alignment.topCenter,
        fallbackBuilder: (_) => _buildVectorFallbackCover(course),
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
    return _buildVectorFallbackCover(course);
  }

  Widget _buildVectorFallbackCover(ClassroomCourseModel course) {
    return Container(
      decoration: const BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: <Color>[
            KijijiTokens.surfaceEspresso,
            KijijiTokens.surfaceEspressoElevated,
          ],
        ),
      ),
      alignment: Alignment.center,
      child: KijijiStiftIcon(
        course.isOpenToTourists
            ? StiftIconId.compass
            : StiftIconId.graduationCap,
        size: 38,
        color: KijijiTokens.surfaceSunGold,
      ),
    );
  }
}
