import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/classroom/lesson_markdown_parser.dart';
import 'package:project_communty_app/presentation/screens/classroom_course_detail_sheet.dart';
import 'package:project_communty_app/presentation/screens/classroom_lesson_sheet.dart';
import 'package:project_communty_app/presentation/screens/workshop_admin_login_sheet.dart';
import 'package:project_communty_app/presentation/tabs/classroom_tab.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

const String _kBlossomOrigin = 'https://blossom.kijiji.example';
const String _kBlossomHashA =
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const String _kBlossomHashB =
    'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';

Future<void> _scrollVisibleAndTap(WidgetTester tester, Finder finder) async {
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

void main() {
  group('FB3 Pure-Dart Markdown Pinned Image Parser (SEC-FB-04)', () {
    test(
      'accepts nested bracket alt text, angle-bracket destinations, and titles on pinned Blossom host; drops external & reference-style images',
      () {
        const String md = '''
# Hardware Setup

![Diagram [Step 1]]($_kBlossomOrigin/blossom/$_kBlossomHashA)

![Market Map](<$_kBlossomOrigin/blossom/$_kBlossomHashB> "Local Map")

![Tracker](https://evil.example/blossom/$_kBlossomHashA)

![Banner][ref_logo]

![Inline Ref][]

![shortcut_img]

[ref_logo]: https://evil.example/ref.png
[shortcut_img]: $_kBlossomOrigin/blossom/$_kBlossomHashA

Keep your seed phrase offline.
''';

        final ParsedLessonMarkdown parsed = parseLessonMarkdown(
          md,
          allowedBlossomOriginUrl: _kBlossomOrigin,
        );

        final List<LessonBlossomImageBlock> images =
            parsed.blocks.whereType<LessonBlossomImageBlock>().toList();
        expect(images, hasLength(2));
        expect(images[0].altText, equals('Diagram [Step 1]'));
        expect(
          images[0].imageUrl,
          equals('$_kBlossomOrigin/blossom/$_kBlossomHashA'),
        );
        expect(images[1].altText, equals('Market Map'));
        expect(
          images[1].imageUrl,
          equals('$_kBlossomOrigin/blossom/$_kBlossomHashB'),
        );
        expect(parsed.droppedUnpinnedExternalImages, greaterThanOrEqualTo(4));

        final String allParagraphText = parsed.blocks
            .whereType<LessonParagraphBlock>()
            .map((LessonParagraphBlock b) => b.plainText)
            .join('\n');
        expect(allParagraphText, contains('Keep your seed phrase offline.'));
        expect(allParagraphText, isNot(contains('evil.example')));
        expect(allParagraphText, isNot(contains('ref_logo')));
        expect(allParagraphText, isNot(contains('shortcut_img')));
        expect(allParagraphText, isNot(contains('Inline Ref')));
      },
    );
  });

  group('FB3 Phone Signer kind:5 Permanent Delete Danger UI (C-2.2)', () {
    testWidgets(
      'renders danger badge, warning copy, and solid danger CTA ("Sign & Delete Permanently") — NEVER "Sign & Publish"',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        const PendingAdminSignRequestModel deleteReq =
            PendingAdminSignRequestModel(
          reqId: 'srq_fb3d0123456789abcdef0123',
          kind: 5,
          dSlug: 'obsolete-course-1',
          summaryLabel: 'Delete Obsolete Course',
          content: 'Educator requested permanent Classroom deletion.',
          tags: <List<String>>[
            <String>['-'],
            <String>[
              'a',
              '30004:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:obsolete-course-1',
            ],
            <String>['k', '30004'],
          ],
          createdAtUnix: 1700000100,
          expiresAtUnix: 1700003600,
        );

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['educator'],
          initialPendingAdminSignRequests: const <PendingAdminSignRequestModel>[
            deleteReq,
          ],
        );

        int signedCallbackCount = 0;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WorkshopAdminLoginSheet(
                facade: facade,
                onClassroomEventSigned: () => signedCallbackCount += 1,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final Finder cardFinder = find.byKey(
          const Key('pending_sign_request_card_srq_fb3d0123456789abcdef0123'),
        );
        await tester.scrollUntilVisible(
          cardFinder,
          200,
          scrollable: find.byType(Scrollable).first,
        );
        await tester.pumpAndSettle();
        expect(cardFinder, findsOneWidget);

        // Danger badge with trash icon + "Permanent Delete"
        final Finder badgeFinder = find.byKey(
          const Key('pending_sign_kind_srq_fb3d0123456789abcdef0123'),
        );
        expect(badgeFinder, findsOneWidget);
        final Container badgeContainer = tester.widget<Container>(badgeFinder);
        final BoxDecoration badgeDecoration =
            badgeContainer.decoration! as BoxDecoration;
        expect(badgeDecoration.color, equals(KijijiTokens.statusDangerTint));
        expect(
          find.descendant(
            of: badgeFinder,
            matching: find.text('Permanent Delete'),
          ),
          findsOneWidget,
        );
        final KijijiStiftIcon badgeIcon = tester.widget<KijijiStiftIcon>(
          find.descendant(
            of: badgeFinder,
            matching: find.byType(KijijiStiftIcon),
          ),
        );
        expect(badgeIcon.icon, equals(StiftIconId.trash));

        // Solid danger CTA with white ink and "Sign & Delete Permanently" (NEVER "Sign & Publish")
        final Finder ctaFinder = find.byKey(
          const Key('sign_publish_admin_req_srq_fb3d0123456789abcdef0123'),
        );
        expect(ctaFinder, findsOneWidget);
        expect(
          find.descendant(
            of: cardFinder,
            matching: find.text('Sign & Delete Permanently'),
          ),
          findsOneWidget,
        );
        expect(
          find.descendant(
            of: cardFinder,
            matching: find.text('Sign & Publish'),
          ),
          findsNothing,
        );
        final ButtonStyleButton ctaBtn =
            tester.widget<ButtonStyleButton>(ctaFinder);
        expect(
          ctaBtn.style?.backgroundColor?.resolve(<WidgetState>{}),
          equals(KijijiTokens.statusDanger),
        );
        expect(
          ctaBtn.style?.foregroundColor?.resolve(<WidgetState>{}),
          equals(const Color(0xFFFFFFFF)),
        );

        // Tap Sign & Delete Permanently -> completes cleanly & clears request
        await _scrollVisibleAndTap(tester, ctaFinder);
        expect(signedCallbackCount, greaterThanOrEqualTo(1));
        expect(
          find.textContaining('Permanently deleted from Classroom.'),
          findsOneWidget,
        );
        expect(cardFinder, findsNothing);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('FB3 Classroom Tab Continue Learning & Course Detail Gating (C-4.1..C-4.3)', () {
    testWidgets(
      'Continue Learning strictly ignores locked lessons and only picks unlocked next lessons',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        const ClassroomCourseModel lockedNextCourse = ClassroomCourseModel(
          id: 'course_locked_next',
          title: 'Cohort Basics',
          description: 'Only lesson 1 done; lesson 2 is locked.',
          allowedRoles: <String>['neighbor'],
          originCommunity: 'Local Hub',
          lessons: <ClassroomLessonModel>[
            ClassroomLessonModel(
              id: 'cl_1',
              courseId: 'course_locked_next',
              title: 'Lesson 1',
              summary: 'Done',
              durationLabel: '3 min',
              formatLabel: 'Reading',
              markdownBody: 'Done body.',
              isCompleted: true,
              lockState: 'unlocked',
            ),
            ClassroomLessonModel(
              id: 'cl_2',
              courseId: 'course_locked_next',
              title: 'Lesson 2',
              summary: 'Locked until Friday',
              durationLabel: '4 min',
              formatLabel: 'Drip',
              markdownBody: 'Locked body.',
              isCompleted: false,
              lockState: 'locked',
              lockReason: 'awaiting_educator_unlock',
            ),
          ],
        );

        expect(lockedNextCourse.nextActiveLesson, isNull);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ClassroomTabBody(
                courses: const <ClassroomCourseModel>[lockedNextCourse],
                certificatesCount: 0,
                onOpenCourse: (_) {},
                onContinueLesson: (_, __) {},
                onOpenCertificates: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('classroom_continue_learning_card')),
          findsNothing,
        );

        // Now add an unlocked lesson 3 -> Continue Learning MUST select unlocked lesson 3
        const ClassroomCourseModel withUnlockedLesson = ClassroomCourseModel(
          id: 'course_mixed_next',
          title: 'Mixed Access Course',
          description: 'Lesson 2 is locked, lesson 3 is unlocked.',
          allowedRoles: <String>['neighbor'],
          originCommunity: 'Local Hub',
          lessons: <ClassroomLessonModel>[
            ClassroomLessonModel(
              id: 'cm_1',
              courseId: 'course_mixed_next',
              title: 'Lesson 1',
              summary: 'Done',
              durationLabel: '3 min',
              formatLabel: 'Reading',
              markdownBody: 'Done body.',
              isCompleted: true,
              lockState: 'unlocked',
            ),
            ClassroomLessonModel(
              id: 'cm_2',
              courseId: 'course_mixed_next',
              title: 'Lesson 2 Locked',
              summary: 'Locked',
              durationLabel: '4 min',
              formatLabel: 'Drip',
              markdownBody: 'Locked body.',
              isCompleted: false,
              lockState: 'locked',
              lockReason: 'relative_drip_days',
              unlockInDays: 3,
            ),
            ClassroomLessonModel(
              id: 'cm_3',
              courseId: 'course_mixed_next',
              title: 'Lesson 3 Open',
              summary: 'Ready',
              durationLabel: '4 min',
              formatLabel: 'Reading',
              markdownBody: 'Open body.',
              isCompleted: false,
              lockState: 'unlocked',
            ),
          ],
        );

        expect(withUnlockedLesson.nextActiveLesson?.id, equals('cm_3'));
      },
    );

    testWidgets(
      'Course Detail triggers recordClassroomCourseOpened, groups ordered modules + Additional Lessons, renders all 6 lock reasons + Video/Homework pills + truthful privacy footer',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 2026-01-15T00:00:00Z = 1768435200
        const int jan15Unix = 1768435200;

        const ClassroomQuizModel sampleQuiz = ClassroomQuizModel(
          quizId: 'quiz_m1_l2',
          passThresholdPct: 80,
          questions: <ClassroomQuizQuestionModel>[
            ClassroomQuizQuestionModel(
              id: 'q1',
              prompt: 'What is 1 BTC?',
              choices: <ClassroomQuizChoiceModel>[
                ClassroomQuizChoiceModel(id: 'a', text: '100,000,000 sats'),
                ClassroomQuizChoiceModel(id: 'b', text: '1,000 sats'),
              ],
              correctChoiceId: 'a',
            ),
          ],
        );

        const ClassroomCourseModel modularCourse = ClassroomCourseModel(
          id: 'course_modular_gating',
          title: 'Modular Lightning Academy',
          description: 'Structured modules and all gating reasons.',
          allowedRoles: <String>['neighbor'],
          originCommunity: 'Local Hub',
          pacingMode: 'sequential',
          requireSequentialOrder: true,
          requireQuizPass: true,
          modules: <ClassroomModuleModel>[
            ClassroomModuleModel(
              id: 'mod_1',
              title: 'Module 1: Foundations',
              order: 0,
            ),
            ClassroomModuleModel(
              id: 'mod_2',
              title: 'Module 2: Drip & Mastery',
              order: 1,
            ),
          ],
          lessons: <ClassroomLessonModel>[
            ClassroomLessonModel(
              id: 'l1',
              courseId: 'course_modular_gating',
              moduleId: 'mod_1',
              title: 'Intro',
              summary: 'Video + homework lesson.',
              durationLabel: '5 min',
              formatLabel: 'Video',
              markdownBody: 'Intro lesson body.',
              isCompleted: true,
              lockState: 'unlocked',
              videoUrl: 'https://youtu.be/Gc2en3nHxA4',
              hasAssignment: true,
            ),
            ClassroomLessonModel(
              id: 'l2',
              courseId: 'course_modular_gating',
              moduleId: 'mod_1',
              title: 'Quiz Basics',
              summary: 'Contains 80% mastery quiz.',
              durationLabel: '6 min',
              formatLabel: 'Quiz',
              markdownBody: 'Quiz lesson body.',
              isCompleted: false,
              lockState: 'unlocked',
              quiz: sampleQuiz,
              quizRequiredToAdvance: true,
            ),
            ClassroomLessonModel(
              id: 'l3',
              courseId: 'course_modular_gating',
              moduleId: 'mod_2',
              title: 'Step 3 Prereq',
              summary: 'Needs Intro first.',
              durationLabel: '4 min',
              formatLabel: 'Reading',
              markdownBody: 'Prereq lesson body.',
              lockState: 'locked',
              lockReason: 'prerequisite_incomplete',
              prerequisiteLessonId: 'l1',
              prerequisiteTitle: 'Intro',
            ),
            ClassroomLessonModel(
              id: 'l4',
              courseId: 'course_modular_gating',
              moduleId: 'mod_2',
              title: 'Step 4 Quiz Gate',
              summary: 'Needs Quiz Basics pass.',
              durationLabel: '4 min',
              formatLabel: 'Reading',
              markdownBody: 'Quiz gate body.',
              lockState: 'locked',
              lockReason: 'quiz_pass_required',
              prerequisiteLessonId: 'l2',
              prerequisiteTitle: 'Quiz Basics',
            ),
            ClassroomLessonModel(
              id: 'l5',
              courseId: 'course_modular_gating',
              moduleId: 'mod_2',
              title: 'Step 5 Scheduled Date',
              summary: 'Date gated.',
              durationLabel: '4 min',
              formatLabel: 'Drip',
              markdownBody: 'Date gated body.',
              lockState: 'locked',
              lockReason: 'scheduled_date',
              unlockAtUnix: jan15Unix,
            ),
            ClassroomLessonModel(
              id: 'l6',
              courseId: 'course_modular_gating',
              moduleId: 'mod_2',
              title: 'Step 6 Tomorrow Drip',
              summary: '1 day remaining.',
              durationLabel: '4 min',
              formatLabel: 'Drip',
              markdownBody: 'Tomorrow drip body.',
              lockState: 'locked',
              lockReason: 'relative_drip_days',
              unlockInDays: 1,
            ),
            ClassroomLessonModel(
              id: 'l7',
              courseId: 'course_modular_gating',
              moduleId: 'mod_2',
              title: 'Step 7 Educator Unlock',
              summary: 'Manual educator gate.',
              durationLabel: '4 min',
              formatLabel: 'Cohort',
              markdownBody: 'Manual cohort body.',
              lockState: 'locked',
              lockReason: 'awaiting_educator_unlock',
            ),
            ClassroomLessonModel(
              id: 'l8',
              courseId: 'course_modular_gating',
              title: 'Bonus Unsectioned Draft',
              summary: 'Falls into Additional Lessons.',
              durationLabel: '3 min',
              formatLabel: 'Draft',
              markdownBody: 'Unsectioned body.',
              lockState: 'locked',
              lockReason: 'draft_or_scheduled',
            ),
          ],
        );

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['neighbor'],
          initialCourses: const <ClassroomCourseModel>[modularCourse],
        );
        expect(facade.loadClassroomCourses().first.enrolledAtUnix, isNull);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ClassroomCourseDetailSheet(
                initialCourse: modularCourse,
                loadLatestCourse: (String id) => facade
                    .loadClassroomCourses()
                    .firstWhere((ClassroomCourseModel c) => c.id == id),
                facade: facade,
                allowedBlossomOriginUrl: _kBlossomOrigin,
                onToggleSaveOffline: (_, __) => true,
                onOpenLesson: (_, __) async {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // 1. Enrollment anchored via recordClassroomCourseOpened on sheet open
        expect(
          facade.loadClassroomCourses().first.enrolledAtUnix,
          equals(facade.nowUnix),
        );

        // 2. Pacing chip & truthful privacy footer
        expect(
          find.byKey(const Key('course_detail_pacing_chip')),
          findsOneWidget,
        );
        expect(
          find.text('Your lesson progress stays private on your device'),
          findsOneWidget,
        );

        // 3. Ordered module headers with done/total counters & Additional Lessons fallback
        final Finder mod1Header = find.byKey(
          const Key('course_module_header_mod_1'),
        );
        await tester.scrollUntilVisible(
          mod1Header,
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(mod1Header, findsOneWidget);
        expect(
          find.descendant(
            of: mod1Header,
            matching: find.text('Module 1: Foundations'),
          ),
          findsOneWidget,
        );
        expect(
          find.descendant(of: mod1Header, matching: find.text('1/2')),
          findsOneWidget,
        );

        // Verify Video & Homework outline pills on Lesson 1
        final Finder l1Row = find.byKey(const Key('course_lesson_row_l1'));
        await tester.scrollUntilVisible(
          l1Row,
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(
          find.descendant(of: l1Row, matching: find.text('Video')),
          findsOneWidget,
        );
        expect(
          find.descendant(of: l1Row, matching: find.text('Homework')),
          findsOneWidget,
        );
        expect(
          find.descendant(of: l1Row, matching: find.text('#1 · 5 min')),
          findsOneWidget,
        );

        // Scroll through Module 2 and verify all 6 lock reasons + continuous numbering + trailing padlock
        final Finder mod2Header = find.byKey(
          const Key('course_module_header_mod_2'),
        );
        await tester.scrollUntilVisible(
          mod2Header,
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(
          find.descendant(
            of: mod2Header,
            matching: find.text('Module 2: Drip & Mastery'),
          ),
          findsOneWidget,
        );
        expect(
          find.descendant(of: mod2Header, matching: find.text('0/5')),
          findsOneWidget,
        );

        await tester.scrollUntilVisible(
          find.byKey(const Key('course_lesson_row_l3')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(find.text('Locked · Complete "Intro" first'), findsOneWidget);
        expect(find.text('#3 · 4 min'), findsOneWidget);
        expect(
          find.byKey(const Key('course_lesson_lock_trailing_l3')),
          findsOneWidget,
        );

        await tester.scrollUntilVisible(
          find.byKey(const Key('course_lesson_row_l4')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(
          find.text('Locked · Pass "Quiz Basics" quiz (80%+) first'),
          findsOneWidget,
        );

        await tester.scrollUntilVisible(
          find.byKey(const Key('course_lesson_row_l5')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(find.text('Locked · Available Jan 15'), findsOneWidget);

        await tester.scrollUntilVisible(
          find.byKey(const Key('course_lesson_row_l6')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(find.text('Locked · Available tomorrow'), findsOneWidget);

        await tester.scrollUntilVisible(
          find.byKey(const Key('course_lesson_row_l7')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(
          find.text('Locked · Waiting for educator unlock'),
          findsOneWidget,
        );

        await tester.scrollUntilVisible(
          find.byKey(const Key('course_module_header_additional')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(find.text('Additional Lessons'), findsOneWidget);
        await tester.scrollUntilVisible(
          find.byKey(const Key('course_lesson_row_l8')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(find.text('Coming soon'), findsOneWidget);
        expect(find.text('#8 · 3 min'), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('FB3 Classroom Lesson Sheet Gating, Accessibility & Media Polish (C-4.1..C-4.3)', () {
    testWidgets(
      'Locked lesson view shows recovery CTA ("Take Quiz in ...") and navigates to unlocked prerequisite',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        const ClassroomLessonModel prereq = ClassroomLessonModel(
          id: 'l_prereq',
          courseId: 'c_recover',
          title: 'Seed Safety',
          summary: 'Complete the quiz.',
          durationLabel: '5 min',
          formatLabel: 'Quiz',
          markdownBody: 'Keep your recovery phrase offline.',
          lockState: 'unlocked',
          quiz: ClassroomQuizModel(
            quizId: 'q_seed',
            passThresholdPct: 80,
            questions: <ClassroomQuizQuestionModel>[
              ClassroomQuizQuestionModel(
                id: 'q1',
                prompt: 'Keep seeds offline?',
                choices: <ClassroomQuizChoiceModel>[
                  ClassroomQuizChoiceModel(id: 'a', text: 'Yes'),
                  ClassroomQuizChoiceModel(id: 'b', text: 'No'),
                ],
                correctChoiceId: 'a',
              ),
            ],
          ),
        );

        const ClassroomLessonModel lockedTarget = ClassroomLessonModel(
          id: 'l_locked',
          courseId: 'c_recover',
          title: 'Multi-Sig Recovery',
          summary: 'Locked until Seed Safety quiz is passed.',
          durationLabel: '6 min',
          formatLabel: 'Reading',
          markdownBody: 'Locked lesson.',
          lockState: 'locked',
          lockReason: 'quiz_pass_required',
          prerequisiteLessonId: 'l_prereq',
          prerequisiteTitle: 'Seed Safety',
        );

        const ClassroomCourseModel course = ClassroomCourseModel(
          id: 'c_recover',
          title: 'Recovery Course',
          description: 'Test recovery CTA.',
          allowedRoles: <String>['neighbor'],
          originCommunity: 'Local Hub',
          lessons: <ClassroomLessonModel>[prereq, lockedTarget],
        );

        ClassroomLessonModel? navigatedTo;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ClassroomLessonSheet(
                course: course,
                lesson: lockedTarget,
                onOpenNextLesson: (ClassroomLessonModel target) {
                  navigatedTo = target;
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('classroom_drip_locked_banner')),
          findsOneWidget,
        );
        expect(
          find.text('Locked · Pass "Seed Safety" quiz (80%+) first'),
          findsOneWidget,
        );
        final Finder recoveryBtn = find.byKey(
          const Key('classroom_locked_recovery_cta'),
        );
        expect(recoveryBtn, findsOneWidget);
        expect(find.text('Take Quiz in Seed Safety'), findsOneWidget);

        await tester.tap(recoveryBtn);
        await tester.pumpAndSettle();
        expect(navigatedTo?.id, equals('l_prereq'));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Quiz gate shows "Jump to Quiz" -> "Retake Quiz", live refreshes via loadLatestCourse on pass, never skips locked idx+1, handles CLASSROOM_DRIP_LOCKED cleanly, and renders AA heading, audio duration/semantics, videoUrl, bounded Markdown image & homework card',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        const ClassroomQuizModel quiz = ClassroomQuizModel(
          quizId: 'quiz_l1',
          passThresholdPct: 100,
          questions: <ClassroomQuizQuestionModel>[
            ClassroomQuizQuestionModel(
              id: 'q1',
              prompt: 'Are keys kept on your phone?',
              choices: <ClassroomQuizChoiceModel>[
                ClassroomQuizChoiceModel(id: 'a', text: 'Yes, non-custodial'),
                ClassroomQuizChoiceModel(id: 'b', text: 'No, on a cloud server'),
              ],
              correctChoiceId: 'a',
            ),
          ],
        );

        ClassroomCourseModel buildLiveCourse({required bool l1Passed}) {
          return ClassroomCourseModel(
            id: 'c_live_gate',
            title: 'Live Progression Course',
            description: 'Verifies live quiz progression and strict idx+1.',
            allowedRoles: const <String>['neighbor'],
            originCommunity: 'Local Hub',
            lessons: <ClassroomLessonModel>[
              ClassroomLessonModel(
                id: 'lg_1',
                courseId: 'c_live_gate',
                title: 'Lesson 1 · Sovereign Keys',
                summary: 'Rich media & quiz.',
                durationLabel: '4 min audio',
                formatLabel: 'Audio + Video',
                isCompleted: l1Passed,
                lockState: 'unlocked',
                audioUrl: '$_kBlossomOrigin/blossom/$_kBlossomHashA',
                audioDurationSecs: 270, // 04:30
                videoUrl: 'https://youtu.be/Gc2en3nHxA4',
                hasAssignment: true,
                markdownBody: '''
## Local Sovereignty

![Wallet Diagram]($_kBlossomOrigin/blossom/$_kBlossomHashB)

Review the audio and pass the quiz.
''',
                quiz: quiz,
                quizRequiredToAdvance: true,
                quizPassed: l1Passed,
              ),
              const ClassroomLessonModel(
                id: 'lg_2',
                courseId: 'c_live_gate',
                title: 'Lesson 2 · Educator Cohort Gate',
                summary: 'Always locked by educator.',
                durationLabel: '5 min',
                formatLabel: 'Cohort',
                markdownBody: 'Locked cohort lesson.',
                lockState: 'locked',
                lockReason: 'awaiting_educator_unlock',
              ),
              const ClassroomLessonModel(
                id: 'lg_3',
                courseId: 'c_live_gate',
                title: 'Lesson 3 · Bonus Open',
                summary: 'Unlocked, but MUST NOT be skipped to past locked lg_2!',
                durationLabel: '3 min',
                formatLabel: 'Reading',
                markdownBody: 'Bonus unlocked lesson.',
                lockState: 'unlocked',
              ),
            ],
          );
        }

        ClassroomCourseModel currentCourse = buildLiveCourse(l1Passed: false);

        await tester.pumpWidget(
          MediaQuery(
            data: const MediaQueryData(
              size: Size(390, 900),
              disableAnimations: true,
            ),
            child: MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: ClassroomLessonSheet(
                  course: currentCourse,
                  loadLatestCourse: (_) => currentCourse,
                  lesson: currentCourse.lessons.first,
                  allowedBlossomOriginUrl: _kBlossomOrigin,
                  onOpenNextLesson: (_) {},
                  onCompleteLesson: (
                    String courseId,
                    String lessonId,
                    Map<String, String> answers,
                  ) {
                    if (answers['q1'] == 'a') {
                      currentCourse = buildLiveCourse(l1Passed: true);
                      return ClassroomLessonCompletionResult(
                        courseId: courseId,
                        lessonId: lessonId,
                        completed: true,
                        passed: true,
                        scorePct: 100,
                        progressReceiptEncrypted: true,
                        progressRecipientCount: 1,
                        courseCompletedNow: false,
                        message: 'Passed!',
                      );
                    }
                    return ClassroomLessonCompletionResult(
                      courseId: courseId,
                      lessonId: lessonId,
                      completed: false,
                      passed: false,
                      scorePct: 0,
                      progressReceiptEncrypted: false,
                      progressRecipientCount: 0,
                      courseCompletedNow: false,
                      message: 'Try again.',
                    );
                  },
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // 1. Audio player uses audioDurationSecs (270s -> 04:30) and Slider formats mm:ss
        expect(find.byKey(const Key('classroom_audio_player')), findsOneWidget);
        expect(find.text('04:30'), findsOneWidget);
        final Slider slider = tester.widget<Slider>(
          find.byKey(const Key('classroom_audio_slider')),
        );
        expect(slider.semanticFormatterCallback, isNotNull);
        expect(slider.semanticFormatterCallback!(95000), equals('01:35'));

        // 2. lesson.videoUrl mounts ClassroomVideoCard (zero-egress preview)
        expect(
          find.byKey(const Key('classroom_tag_video_card_Gc2en3nHxA4')),
          findsOneWidget,
        );

        // 3. Inline Blossom Markdown image is bounded to maxHeight: 320
        final Finder constrainedBoxes = find.descendant(
          of: find.byKey(const Key('classroom_lesson_body')),
          matching: find.byWidgetPredicate(
            (Widget w) =>
                w is ConstrainedBox && w.constraints.maxHeight == 320.0,
          ),
        );
        expect(constrainedBoxes, findsOneWidget);

        // 4. OFFLINE MASTERY CHECK heading uses WCAG AA accentBitcoinInk
        await tester.scrollUntilVisible(
          find.text('OFFLINE MASTERY CHECK'),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        final Text masteryHeading = tester.widget<Text>(
          find.text('OFFLINE MASTERY CHECK'),
        );
        expect(
          masteryHeading.style?.color,
          equals(KijijiTokens.accentBitcoinInk),
        );

        // 5. Homework card renders when hasAssignment == true
        await tester.scrollUntilVisible(
          find.byKey(const Key('classroom_homework_card')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(find.byKey(const Key('classroom_homework_card')), findsOneWidget);

        // 6. Quiz gate shows "Jump to Quiz" (and zero Next Lesson button)
        await tester.scrollUntilVisible(
          find.byKey(const Key('classroom_quiz_gate_notice')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(find.text('Jump to Quiz'), findsOneWidget);
        expect(find.byKey(const Key('classroom_next_lesson_btn')), findsNothing);

        // Tap Jump to Quiz (instant under disableAnimations: true)
        await _scrollVisibleAndTap(
          tester,
          find.byKey(const Key('classroom_jump_to_quiz_btn')),
        );

        // Fail quiz once -> CTA becomes "Retake Quiz"
        await _scrollVisibleAndTap(
          tester,
          find.byKey(const Key('classroom_choice_1')),
        );
        await _scrollVisibleAndTap(
          tester,
          find.byKey(const Key('classroom_submit_answer_btn')),
        );
        await tester.scrollUntilVisible(
          find.byKey(const Key('classroom_jump_to_quiz_btn')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(find.text('Retake Quiz'), findsOneWidget);

        // Pass quiz -> refreshes liveCourse -> inspects STRICTLY idx + 1 (lg_2 locked!), NEVER skips to lg_3!
        await _scrollVisibleAndTap(
          tester,
          find.byKey(const Key('classroom_choice_0')),
        );
        await _scrollVisibleAndTap(
          tester,
          find.byKey(const Key('classroom_submit_answer_btn')),
        );
        await tester.scrollUntilVisible(
          find.byKey(const Key('classroom_next_lesson_locked_notice')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(
          find.text(
            "Up next: 'Lesson 2 · Educator Cohort Gate' · Locked · Waiting for educator unlock",
          ),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('classroom_back_to_course_btn')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('classroom_next_lesson_btn')), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'CLASSROOM_DRIP_LOCKED completion error renders human caution banner and never exposes raw error code',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        const ClassroomLessonModel lesson = ClassroomLessonModel(
          id: 'l_race',
          courseId: 'c_race',
          title: 'Race Condition Lesson',
          summary: 'Becomes locked server-side during completion.',
          durationLabel: '3 min',
          formatLabel: 'Reading',
          markdownBody: 'Lesson body.',
          lockState: 'unlocked',
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ClassroomLessonSheet(
                lesson: lesson,
                onCompleteLesson: (
                  String courseId,
                  String lessonId,
                  Map<String, String> _,
                ) =>
                    ClassroomLessonCompletionResult(
                  courseId: courseId,
                  lessonId: lessonId,
                  completed: false,
                  passed: false,
                  scorePct: 0,
                  progressReceiptEncrypted: false,
                  progressRecipientCount: 0,
                  courseCompletedNow: false,
                  message: 'CLASSROOM_DRIP_LOCKED',
                  errorCode: 'CLASSROOM_DRIP_LOCKED',
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await _scrollVisibleAndTap(
          tester,
          find.byKey(const Key('classroom_mark_complete_btn')),
        );

        await tester.ensureVisible(
          find.byKey(const Key('classroom_completion_locked_banner')),
        );
        expect(
          find.byKey(const Key('classroom_completion_locked_banner')),
          findsOneWidget,
        );
        expect(find.textContaining('This lesson is still locked.'), findsOneWidget);
        expect(find.textContaining('CLASSROOM_DRIP_LOCKED'), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Passing a gating quiz refreshes liveCourse via loadLatestCourse and immediately unlocks Next Lesson -> for idx+1',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        const ClassroomQuizModel gateQuiz = ClassroomQuizModel(
          quizId: 'quiz_unlock_next',
          passThresholdPct: 100,
          questions: <ClassroomQuizQuestionModel>[
            ClassroomQuizQuestionModel(
              id: 'q1',
              prompt: 'Verify Lightning invoices before paying?',
              choices: <ClassroomQuizChoiceModel>[
                ClassroomQuizChoiceModel(id: 'a', text: 'Always verify'),
                ClassroomQuizChoiceModel(id: 'b', text: 'Never verify'),
              ],
              correctChoiceId: 'a',
            ),
          ],
        );

        ClassroomCourseModel buildDynamicCourse({required bool unlocked}) {
          return ClassroomCourseModel(
            id: 'c_dyn_unlock',
            title: 'Dynamic Unlock Course',
            description: 'Live refresh unlocks lesson 2.',
            allowedRoles: const <String>['neighbor'],
            originCommunity: 'Local Hub',
            lessons: <ClassroomLessonModel>[
              ClassroomLessonModel(
                id: 'du_1',
                courseId: 'c_dyn_unlock',
                title: 'Lesson 1 · Invoice Safety',
                summary: 'Pass quiz to unlock lesson 2.',
                durationLabel: '3 min',
                formatLabel: 'Quiz',
                markdownBody: 'Always double-check invoice amounts.',
                isCompleted: unlocked,
                lockState: 'unlocked',
                quiz: gateQuiz,
                quizRequiredToAdvance: true,
                quizPassed: unlocked,
              ),
              ClassroomLessonModel(
                id: 'du_2',
                courseId: 'c_dyn_unlock',
                title: 'Lesson 2 · First Payment',
                summary: 'Unlocks as soon as lesson 1 quiz passes.',
                durationLabel: '4 min',
                formatLabel: 'Reading',
                markdownBody: 'Now send a small test payment.',
                lockState: unlocked ? 'unlocked' : 'locked',
                lockReason: unlocked ? null : 'quiz_pass_required',
                prerequisiteLessonId: 'du_1',
                prerequisiteTitle: 'Lesson 1 · Invoice Safety',
              ),
            ],
          );
        }

        ClassroomCourseModel live = buildDynamicCourse(unlocked: false);
        ClassroomLessonModel? openedNext;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ClassroomLessonSheet(
                course: live,
                loadLatestCourse: (_) => live,
                lesson: live.lessons.first,
                onOpenNextLesson: (ClassroomLessonModel next) {
                  openedNext = next;
                },
                onCompleteLesson: (
                  String courseId,
                  String lessonId,
                  Map<String, String> answers,
                ) {
                  if (answers['q1'] == 'a') {
                    live = buildDynamicCourse(unlocked: true);
                    return ClassroomLessonCompletionResult(
                      courseId: courseId,
                      lessonId: lessonId,
                      completed: true,
                      passed: true,
                      scorePct: 100,
                      progressReceiptEncrypted: true,
                      progressRecipientCount: 1,
                      courseCompletedNow: false,
                      message: 'Passed!',
                    );
                  }
                  return ClassroomLessonCompletionResult(
                    courseId: courseId,
                    lessonId: lessonId,
                    completed: false,
                    passed: false,
                    scorePct: 0,
                    progressReceiptEncrypted: false,
                    progressRecipientCount: 0,
                    courseCompletedNow: false,
                    message: 'Retry.',
                  );
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('classroom_next_lesson_btn')), findsNothing);

        await _scrollVisibleAndTap(
          tester,
          find.byKey(const Key('classroom_choice_0')),
        );
        await _scrollVisibleAndTap(
          tester,
          find.byKey(const Key('classroom_submit_answer_btn')),
        );

        final Finder nextBtn = find.byKey(
          const Key('classroom_next_lesson_btn'),
        );
        await tester.scrollUntilVisible(
          nextBtn,
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(nextBtn, findsOneWidget);
        await tester.tap(nextBtn);
        await tester.pumpAndSettle();
        expect(openedNext?.id, equals('du_2'));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'M-01: ClassroomCourseDetailSheet immediately refreshes progress and unlocks Lesson 2 when ClassroomLessonSheet closes',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        ClassroomCourseModel buildState({required bool l1Done}) {
          return ClassroomCourseModel(
            id: 'c_m01_refresh',
            title: 'Live Refresh Course',
            description: 'Course detail refreshes on lesson sheet return.',
            allowedRoles: const <String>['neighbor'],
            originCommunity: 'Local Hub',
            pacingMode: 'sequential',
            requireSequentialOrder: true,
            modules: const <ClassroomModuleModel>[
              ClassroomModuleModel(id: 'm1', title: 'Core Track', order: 0),
            ],
            lessons: <ClassroomLessonModel>[
              ClassroomLessonModel(
                id: 'm01_l1',
                courseId: 'c_m01_refresh',
                moduleId: 'm1',
                title: 'Step 1 · Wallet Setup',
                summary: 'Complete me first.',
                durationLabel: '3 min',
                formatLabel: 'Reading',
                markdownBody: 'Set up your self-custodial wallet.',
                isCompleted: l1Done,
                lockState: 'unlocked',
              ),
              ClassroomLessonModel(
                id: 'm01_l2',
                courseId: 'c_m01_refresh',
                moduleId: 'm1',
                title: 'Step 2 · First Payment',
                summary: 'Unlocks right after Step 1.',
                durationLabel: '4 min',
                formatLabel: 'Reading',
                markdownBody: 'Pay a merchant invoice.',
                isCompleted: false,
                lockState: l1Done ? 'unlocked' : 'locked',
                lockReason: l1Done ? null : 'prerequisite_incomplete',
                prerequisiteLessonId: 'm01_l1',
                prerequisiteTitle: 'Step 1 · Wallet Setup',
              ),
            ],
          );
        }

        ClassroomCourseModel liveCourse = buildState(l1Done: false);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Builder(
              builder: (BuildContext hostCtx) => Scaffold(
                body: ClassroomCourseDetailSheet(
                  initialCourse: liveCourse,
                  loadLatestCourse: (_) => liveCourse,
                  allowedBlossomOriginUrl: _kBlossomOrigin,
                  onToggleSaveOffline: (_, __) => true,
                  onOpenLesson: (
                    ClassroomCourseModel currentCourse,
                    ClassroomLessonModel tappedLesson,
                  ) {
                    return showClassroomLessonSheet(
                      context: hostCtx,
                      course: currentCourse,
                      loadLatestCourse: (_) => liveCourse,
                      richLesson: tappedLesson,
                      onCompleteLesson: (
                        String courseId,
                        String lessonId,
                        Map<String, String> _,
                      ) {
                        liveCourse = buildState(l1Done: true);
                        return ClassroomLessonCompletionResult(
                          courseId: courseId,
                          lessonId: lessonId,
                          completed: true,
                          passed: true,
                          scorePct: 100,
                          progressReceiptEncrypted: true,
                          progressRecipientCount: 1,
                          courseCompletedNow: false,
                          message: 'Completed!',
                        );
                      },
                    );
                  },
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Initially 0/2 and Lesson 2 shows prerequisite lock badge
        await tester.scrollUntilVisible(
          find.byKey(const Key('course_module_header_m1')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(find.text('0/2'), findsOneWidget);
        expect(
          find.byKey(const Key('course_lesson_drip_m01_l2')),
          findsOneWidget,
        );

        // Tap Lesson 1 -> complete -> close Lesson Sheet -> Course Detail immediately shows 1/2 & unlocked Lesson 2!
        await _scrollVisibleAndTap(
          tester,
          find.byKey(const Key('course_lesson_row_m01_l1')),
        );
        expect(find.byKey(const Key('classroom_lesson_sheet')), findsOneWidget);

        await _scrollVisibleAndTap(
          tester,
          find.byKey(const Key('classroom_mark_complete_btn')),
        );
        await tester.tap(find.byKey(const Key('classroom_lesson_close_btn')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('classroom_lesson_sheet')), findsNothing);
        expect(find.text('1/2'), findsOneWidget);
        expect(
          find.byKey(const Key('course_lesson_drip_m01_l2')),
          findsNothing,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'M-02 Part 2: Retroactive quiz on an already-completed lesson (quizPassed: false) stays submittable and unlocks Lesson 2 upon passing',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        const ClassroomQuizModel retroactiveQuiz = ClassroomQuizModel(
          quizId: 'quiz_retro_1',
          passThresholdPct: 100,
          questions: <ClassroomQuizQuestionModel>[
            ClassroomQuizQuestionModel(
              id: 'q1',
              prompt: 'Should you ever share your 12-word recovery phrase?',
              choices: <ClassroomQuizChoiceModel>[
                ClassroomQuizChoiceModel(id: 'a', text: 'Never'),
                ClassroomQuizChoiceModel(id: 'b', text: 'In public chat'),
              ],
              correctChoiceId: 'a',
            ),
          ],
        );

        ClassroomCourseModel buildRetroCourse({required bool quizPassed}) {
          return ClassroomCourseModel(
            id: 'c_retro_quiz',
            title: 'Retroactive Quiz Course',
            description: 'Educator added a quiz after learner finished L1.',
            allowedRoles: const <String>['neighbor'],
            originCommunity: 'Local Hub',
            requireQuizPass: true,
            lessons: <ClassroomLessonModel>[
              ClassroomLessonModel(
                id: 'rq_1',
                courseId: 'c_retro_quiz',
                title: 'Lesson 1 · Backup Hygiene',
                summary: 'Already completed before quiz was added.',
                durationLabel: '3 min',
                formatLabel: 'Quiz',
                markdownBody: 'Write down your 12 words offline.',
                isCompleted: true,
                lockState: 'unlocked',
                quiz: retroactiveQuiz,
                quizRequiredToAdvance: true,
                quizPassed: quizPassed,
              ),
              ClassroomLessonModel(
                id: 'rq_2',
                courseId: 'c_retro_quiz',
                title: 'Lesson 2 · Lightning Channels',
                summary: 'Locked until retroactive quiz is passed.',
                durationLabel: '4 min',
                formatLabel: 'Reading',
                markdownBody: 'Understand Lightning liquidity.',
                lockState: quizPassed ? 'unlocked' : 'locked',
                lockReason: quizPassed ? null : 'quiz_pass_required',
                prerequisiteLessonId: 'rq_1',
                prerequisiteTitle: 'Lesson 1 · Backup Hygiene',
              ),
            ],
          );
        }

        ClassroomCourseModel live = buildRetroCourse(quizPassed: false);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ClassroomLessonSheet(
                course: live,
                loadLatestCourse: (_) => live,
                lesson: live.lessons.first,
                onOpenNextLesson: (_) {},
                onCompleteLesson: (
                  String courseId,
                  String lessonId,
                  Map<String, String> answers,
                ) {
                  if (answers['q1'] == 'a') {
                    live = buildRetroCourse(quizPassed: true);
                    return ClassroomLessonCompletionResult(
                      courseId: courseId,
                      lessonId: lessonId,
                      completed: true,
                      passed: true,
                      scorePct: 100,
                      progressReceiptEncrypted: true,
                      progressRecipientCount: 1,
                      courseCompletedNow: false,
                      message: 'Quiz passed!',
                    );
                  }
                  return ClassroomLessonCompletionResult(
                    courseId: courseId,
                    lessonId: lessonId,
                    completed: false,
                    passed: false,
                    scorePct: 0,
                    progressReceiptEncrypted: false,
                    progressRecipientCount: 0,
                    courseCompletedNow: false,
                    message: 'Try again.',
                  );
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Even though isCompleted == true, quizPassed == false -> submit button MUST be shown & Next Lesson blocked!
        await tester.scrollUntilVisible(
          find.byKey(const Key('classroom_submit_answer_btn')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(
          find.byKey(const Key('classroom_submit_answer_btn')),
          findsOneWidget,
        );
        expect(find.text('Check Answer & Pass Quiz'), findsOneWidget);
        expect(
          find.byKey(const Key('classroom_quiz_passed_banner')),
          findsNothing,
        );
        expect(find.byKey(const Key('classroom_next_lesson_btn')), findsNothing);

        // Select correct choice & submit -> quiz passes and Next Lesson -> unlocks immediately!
        await _scrollVisibleAndTap(
          tester,
          find.byKey(const Key('classroom_choice_0')),
        );
        await _scrollVisibleAndTap(
          tester,
          find.byKey(const Key('classroom_submit_answer_btn')),
        );

        await tester.scrollUntilVisible(
          find.byKey(const Key('classroom_quiz_passed_banner')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(
          find.byKey(const Key('classroom_quiz_passed_banner')),
          findsOneWidget,
        );
        await tester.scrollUntilVisible(
          find.byKey(const Key('classroom_next_lesson_btn')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(
          find.byKey(const Key('classroom_next_lesson_btn')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });
}
