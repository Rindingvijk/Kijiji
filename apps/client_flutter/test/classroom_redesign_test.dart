/// Comprehensive Offline Verification Suite for Redesigned Classroom (`ADR-0006` §9).
///
/// Covers:
/// - Zero hardcoded `'Weekly Sats Savings'` or pilot strings (`NEG-19`), clean empty live mode.
/// - Responsive 2-column Course grid, conditional `Continue Learning` card, `My Certificates`
///   entry, zero overflow at `320x640` and `390x844`.
/// - Fail-closed per-course role access (`Tourist`, `Neighbor`, `ProgramMember`, empty roles).
/// - Course Detail sheet: provenance badges, `Save Course Offline`, calm educator privacy note,
///   drip countdowns.
/// - Lesson Reader: safe pure-Dart Markdown + `NEG-04A` raw `<script>`/`<iframe>` rejection,
///   Click-to-Play `youtube-nocookie.com` video (zero pre-click mount -> inline -> fullscreen),
///   zero-dep Audio player (Play/Pause, ±15s, `1.0x -> 1.25x`), sanitized PDF card,
///   multi-question `quiz_schema_v1` pass/fail + automatic E2EE progress receipt sync,
///   encrypted `Ask Educator / Submit Homework`, `Next Lesson ->`.
/// - Celebratory Kijiji Sun-Gold (`#F9C53D` + dark Espresso `#1E1512` WCAG AAA) completion sheet,
///   Learn & Earn statuses (`pendingEducatorApproval`, `paid`, `spotsFilled`), `Show badge on my profile`
///   toggle reflected on `PublicProfileSheet`, and `Share in Townsquare`.
/// - Pure-Dart `extractYoutubeVideoId` positive & malicious rejection tests + static `DAG-03` / `NEG-19` checks.

import 'dart:io' show Directory, File, FileSystemEntity;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/classroom/lesson_markdown_parser.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/classroom_certificate_sheet.dart';
import 'package:project_communty_app/presentation/screens/classroom_lesson_sheet.dart';
import 'package:project_communty_app/presentation/screens/public_profile_sheet.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/classroom_video_card.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

Future<void> _scrollAndTap(WidgetTester tester, Key key) async {
  final Finder finder = find.byKey(key);
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

void main() {
  group('Pure-Dart Classroom Security & Parser Invariants (ADR-0006 §9)', () {
    test('extractYoutubeVideoId accepts strictly 4 allowlisted HTTPS forms and rejects malicious inputs', () {
      expect(
        extractYoutubeVideoId('https://youtu.be/s4g1XFU8Gto'),
        equals('s4g1XFU8Gto'),
      );
      expect(
        extractYoutubeVideoId('https://www.youtube.com/watch?v=Gc2en3nHxA4'),
        equals('Gc2en3nHxA4'),
      );
      expect(
        extractYoutubeVideoId('https://m.youtube.com/watch?v=AbC_123-xyz&t=42'),
        equals('AbC_123-xyz'),
      );
      expect(
        extractYoutubeVideoId(
          'https://www.youtube-nocookie.com/embed/s4g1XFU8Gto?rel=0',
        ),
        equals('s4g1XFU8Gto'),
      );
      expect(
        canonicalYoutubeNoCookieEmbedUrl('s4g1XFU8Gto'),
        equals('https://www.youtube-nocookie.com/embed/s4g1XFU8Gto?rel=0&modestbranding=1'),
      );

      // Malicious / invalid rejections (fail-closed)
      const List<String> badUrls = <String>[
        '',
        'http://youtu.be/s4g1XFU8Gto', // plaintext HTTP blocked
        'https://youtu.be/short10chr', // 10 chars
        'https://youtu.be/toolong12chr', // 12 chars
        'https://youtu.be/s4g1XFU8Gto/extra', // extra path segment
        'https://youtu.be.evil.example/s4g1XFU8Gto', // lookalike host
        'https://www.youtube.com.evil.org/watch?v=s4g1XFU8Gto',
        'https://evil.example/watch?v=s4g1XFU8Gto',
        'https://www.youtube.com/watch?v=s4g1XFU8Gto&v=Gc2en3nHxA4', // duplicate v
        'https://www.youtube-nocookie.com/embed/s4g1XFU8Gto#frag', // fragment
        'https://user@youtu.be/s4g1XFU8Gto', // userinfo
        'https://youtu.be:8443/s4g1XFU8Gto', // non-443 port
        'javascript:alert(1)',
        '<iframe src="https://www.youtube-nocookie.com/embed/s4g1XFU8Gto"></iframe>',
        'https://www.youtube.com/watch?v=bad%20chars',
        'https://youtube.com/watch?v=s4g1XFU8Gto', // bare youtube.com host rejected (`CR-TAB3-NB-04`)
      ];
      for (final String bad in badUrls) {
        expect(
          extractYoutubeVideoId(bad),
          isNull,
          reason: 'Expected null for malicious/invalid YouTube URL: "$bad"',
        );
      }

      expect(
        () => canonicalYoutubeNoCookieEmbedUrl('../badid'),
        throwsArgumentError,
      );
    });

    test('parseLessonMarkdown neutralizes raw HTML/iframe/script (NEG-04A) and drops unpinned external images', () {
      final String validBlossomHash = 'a' * 64;
      final ParsedLessonMarkdown parsed = parseLessonMarkdown(
        '''
## Lesson Heading

Regular **bold** and *italic* copy.

- First bullet item
> Key Takeaway: Keep your words offline.

<script>alert('xss')</script>
<iframe src="https://www.youtube-nocookie.com/embed/s4g1XFU8Gto"></iframe>
<img src="https://tracker.evil.example/pixel.png" onerror="alert(1)">

![External tracker](https://tracker.evil.example/logo.png)
![Pinned diagram](https://media.kijiji.example/blossom/$validBlossomHash)

https://youtu.be/s4g1XFU8Gto
''',
        allowedBlossomOriginUrl: 'https://media.kijiji.example',
      );

      expect(parsed.containedBlockedRawHtml, isTrue);
      expect(parsed.droppedUnpinnedExternalImages, equals(1));

      // Exactly 1 YouTube block (from clean standalone URL, NEVER from <iframe>!)
      final List<LessonYoutubeVideoBlock> videos =
          parsed.blocks.whereType<LessonYoutubeVideoBlock>().toList();
      expect(videos.length, equals(1));
      expect(videos.first.videoId, equals('s4g1XFU8Gto'));

      // Exactly 1 Blossom image block (external tracker dropped!)
      final List<LessonBlossomImageBlock> images =
          parsed.blocks.whereType<LessonBlossomImageBlock>().toList();
      expect(images.length, equals(1));
      expect(
        images.first.imageUrl,
        equals('https://media.kijiji.example/blossom/$validBlossomHash'),
      );

      // No raw unescaped '<script>' or '<iframe' in any rendered text span
      for (final LessonParagraphBlock p
          in parsed.blocks.whereType<LessonParagraphBlock>()) {
        expect(p.plainText.toLowerCase(), isNot(contains('<script')));
        expect(p.plainText.toLowerCase(), isNot(contains('<iframe')));
        expect(p.plainText.toLowerCase(), isNot(contains('<img')));
      }

      // SEC-T3-06 parity vectors: vbscript:, data:image/svg+xml, onclick=, <style>, <form>, <meta>, <link>, <base>, <math>, <a >
      const List<String> secT306Payloads = <String>[
        'vbscript:msgbox(1)',
        'data:image/svg+xml,<svg/>',
        'data: text/html;base64,PHNjcmlwdD4=',
        'data:application/javascript,alert(1)',
        'click here onclick=alert(1)',
        'hover onmouseover = alert(1)',
        '<style>body{display:none}</style>',
        '<form action="https://evil.example">',
        '<meta http-equiv="refresh" content="0">',
        '<link rel="stylesheet" href="https://evil.example/a.css">',
        '<base href="https://evil.example/">',
        '<math><mtext></mtext></math>',
        '<a href="https://evil.example">phish</a>',
      ];
      for (final String payload in secT306Payloads) {
        expect(
          containsRawHtmlOrScriptPayload(payload),
          isTrue,
          reason: 'Expected SEC-T3-06 rejection for payload: "$payload"',
        );
        final ParsedLessonMarkdown pRes = parseLessonMarkdown(payload);
        expect(pRes.containedBlockedRawHtml, isTrue);
        expect(pRes.blocks.whereType<LessonYoutubeVideoBlock>(), isEmpty);
        expect(pRes.blocks.whereType<LessonBlossomImageBlock>(), isEmpty);
      }
    });

    test('canLearnerAccessCourse enforces fail-closed role intersection', () {
      expect(canLearnerAccessCourse(const <String>[], const <String>['neighbor']), isFalse);
      expect(canLearnerAccessCourse(const <String>['neighbor'], const <String>[]), isFalse);
      expect(canLearnerAccessCourse(const <String>[], const <String>[]), isFalse);
      expect(
        canLearnerAccessCourse(
          const <String>['neighbor', 'educator'],
          const <String>['tourist'],
        ),
        isFalse,
      );
      expect(
        canLearnerAccessCourse(
          const <String>['tourist', 'neighbor'],
          const <String>['TOURIST'],
        ),
        isTrue,
      );
    });

    test('Static guard: zero "Bitcoin Babies" (NEG-19) in lib/** and zero DAG-03 leaks in lib/presentation/**', () {
      final Directory libDir = Directory('lib');
      expect(libDir.existsSync(), isTrue);
      final List<String> neg19Violations = <String>[];
      final List<String> dag03Violations = <String>[];
      final RegExp dag03Forbidden = RegExp(
        r"import\s+'dart:(ffi|io|js_interop|ui_web|html)'|core/security/",
      );

      for (final FileSystemEntity entity in libDir.listSync(recursive: true)) {
        if (entity is! File || !entity.path.endsWith('.dart')) continue;
        final String normPath = entity.path.replaceAll('\\', '/');
        final List<String> lines = entity.readAsLinesSync();
        for (int i = 0; i < lines.length; i++) {
          final String line = lines[i];
          if (line.toLowerCase().contains('bitcoin babies')) {
            neg19Violations.add('$normPath:${i + 1}: ${line.trim()}');
          }
          if (normPath.contains('lib/presentation/') &&
              !line.trimLeft().startsWith('//') &&
              dag03Forbidden.hasMatch(line)) {
            dag03Violations.add('$normPath:${i + 1}: ${line.trim()}');
          }
        }
      }
      expect(neg19Violations, isEmpty, reason: 'NEG-19 violations: $neg19Violations');
      expect(dag03Violations, isEmpty, reason: 'DAG-03 violations: $dag03Violations');
    });
  });

  group('Classroom Tab Grid, Empty Live State & Role Access', () {
    testWidgets(
      'Classroom tab renders 2-column grid, conditional Continue Learning, My Certificates, zero "Weekly Sats Savings", and zero overflow at 320x640 & 390x844',
      (WidgetTester tester) async {
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        for (final Size viewport in const <Size>[Size(320, 640), Size(390, 844)]) {
          tester.view.physicalSize = viewport;
          final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
            walletBackupState: WalletBackupState.active,
            isMerchantOrStaff: true,
          );
          await tester.pumpWidget(SovereignCommunityApp(facade: facade));
          await tester.pumpAndSettle();

          await tester.tap(find.byKey(const Key('dock_tab_classroom')));
          await tester.pumpAndSettle();

          expect(find.textContaining('Weekly Sats Savings'), findsNothing);
          expect(find.byKey(const Key('classroom_continue_learning_card')), findsOneWidget);
          expect(find.byKey(const Key('classroom_certificates_entry')), findsOneWidget);
          expect(find.byKey(const Key('classroom_courses_grid')), findsOneWidget);

          // Verify 2-column layout: course 1 left of course 2
          final Rect c1 = tester.getRect(
            find.byKey(const Key('classroom_course_card_course_bitcoin_basics')),
          );
          final Rect c2 = tester.getRect(
            find.byKey(const Key('classroom_course_card_course_community_tour')),
          );
          expect(c1.right, lessThanOrEqualTo(c2.left));

          expect(
            tester.takeException(),
            isNull,
            reason: 'Zero overflow on Classroom at ${viewport.width}x${viewport.height}',
          );
        }
      },
    );

    testWidgets(
      'Empty live mode renders classroom_live_empty_state with zero mockup courses',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          isLiveCommunityMode: true,
          walletBackupState: WalletBackupState.active,
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_classroom')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('classroom_live_empty_state')), findsOneWidget);
        expect(find.byKey(const Key('classroom_courses_grid')), findsNothing);
        expect(find.byKey(const Key('classroom_continue_learning_card')), findsNothing);
        expect(find.textContaining('Weekly Sats Savings'), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Per-course role access isolates Tourist, Neighbor, and ProgramMember courses accurately',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. Tourist: sees ONLY Community Tour (+ Visitors Welcome badge); Continue Learning hidden (0 progress)
        final FakeAppRuntimeFacade touristFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: false,
          activeMemberRoles: const <String>['tourist'],
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: touristFacade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_classroom')));
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('classroom_course_card_course_community_tour')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('course_visitors_badge_course_community_tour')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('classroom_course_card_course_bitcoin_basics')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('classroom_course_card_course_merchant_pos')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('classroom_course_card_course_program_savings')),
          findsNothing,
        );
        expect(find.byKey(const Key('classroom_continue_learning_card')), findsNothing);

        // 2. Neighbor: sees Bitcoin Basics + Community Tour; CANNOT see Merchant POS or Program Mothers
        final FakeAppRuntimeFacade neighborFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: false,
          activeMemberRoles: const <String>['neighbor'],
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: neighborFacade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_classroom')));
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('classroom_course_card_course_bitcoin_basics')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('classroom_course_card_course_community_tour')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('classroom_course_card_course_merchant_pos')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('classroom_course_card_course_program_savings')),
          findsNothing,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Course Detail, Media Players, Multi-Question Quiz, Homework & Completion Celebration', () {
    testWidgets(
      'Course Detail displays provenance, offline save toggle, privacy note & drip countdown; Lesson Reader verifies Click-to-Play video, fullscreen, audio controls, PDF, multi-question quiz, homework, celebration & profile badge',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: true,
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_classroom')));
        await tester.pumpAndSettle();

        // 1. Open Bitcoin & Lightning Basics -> verify provenance, privacy note & Lesson 5 drip countdown
        await tester.tap(
          find.byKey(const Key('classroom_course_card_course_bitcoin_basics')),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('classroom_course_detail_sheet')), findsOneWidget);
        expect(find.byKey(const Key('course_detail_provenance_badge')), findsOneWidget);
        expect(find.text('Course by Local Hub'), findsOneWidget);
        expect(find.byKey(const Key('course_progress_privacy_note')), findsOneWidget);
        expect(
          find.text('Your lesson progress stays private on your device'),
          findsOneWidget,
        );

        await tester.ensureVisible(find.byKey(const Key('course_lesson_drip_lesson_5')));
        expect(find.text('Locked · Available in 5 days'), findsOneWidget);

        await tester.tap(find.byKey(const Key('course_detail_close_btn')));
        await tester.pumpAndSettle();

        // 2. Open Merchant POS -> verify Adapted provenance + spotsFilled banner
        await _scrollAndTap(
          tester,
          const Key('classroom_course_card_course_merchant_pos'),
        );
        expect(
          find.text('Adapted from Kijiji Open Curriculum · Edited by Local Hub'),
          findsOneWidget,
        );
        expect(
          find.text('All reward spots filled — certificate still available'),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('course_detail_close_btn')));
        await tester.pumpAndSettle();

        // 3. Open Community Tour -> toggle Save Course Offline -> enter Lesson 1
        await _scrollAndTap(
          tester,
          const Key('classroom_course_card_course_community_tour'),
        );
        expect(find.byKey(const Key('course_detail_tourist_pill')), findsOneWidget);
        await _scrollAndTap(tester, const Key('course_save_offline_btn'));
        expect(
          facade
              .loadClassroomCourses()
              .firstWhere((ClassroomCourseModel c) => c.id == 'course_community_tour')
              .savedOffline,
          isTrue,
        );

        await _scrollAndTap(tester, const Key('course_lesson_row_tour_lesson_1'));
        expect(find.byKey(const Key('classroom_lesson_sheet')), findsOneWidget);

        // 4. Audio player controls: Play/Pause, +15s, -15s, 1.0x -> 1.25x
        expect(find.byKey(const Key('classroom_audio_player')), findsOneWidget);
        expect(find.text('1.0x'), findsOneWidget);
        await _scrollAndTap(tester, const Key('classroom_audio_play_btn'));
        await _scrollAndTap(tester, const Key('classroom_audio_forward_btn'));
        expect(find.text('00:15'), findsOneWidget);
        await _scrollAndTap(tester, const Key('classroom_audio_rewind_btn'));
        expect(find.text('00:00'), findsOneWidget);
        await _scrollAndTap(tester, const Key('classroom_audio_speed_btn'));
        expect(find.text('1.25x'), findsOneWidget);

        // 5. Click-to-Play YouTube Video: ZERO player mounted before Play tap -> tap Play -> Fullscreen overlay
        expect(
          find.byKey(const Key('classroom_video_preview_Gc2en3nHxA4')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('classroom_video_player_Gc2en3nHxA4')),
          findsNothing,
        );
        await _scrollAndTap(tester, const Key('classroom_video_preview_Gc2en3nHxA4'));
        expect(
          find.byKey(const Key('classroom_video_player_Gc2en3nHxA4')),
          findsOneWidget,
        );
        expect(
          find.textContaining('https://www.youtube-nocookie.com/embed/Gc2en3nHxA4'),
          findsOneWidget,
        );
        await _scrollAndTap(
          tester,
          const Key('classroom_video_fullscreen_btn_Gc2en3nHxA4'),
        );
        expect(find.byKey(const Key('classroom_video_fullscreen_overlay')), findsOneWidget);
        await tester.tap(find.byKey(const Key('classroom_video_fullscreen_close_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('classroom_video_fullscreen_overlay')), findsNothing);

        // 6. Sanitized PDF card
        await _scrollAndTap(tester, const Key('classroom_pdf_open_btn'));
        expect(find.byKey(const Key('classroom_pdf_notice')), findsOneWidget);

        // 7. Multi-question quiz_schema_v1: fail first -> retry & pass -> automatic encrypted sync!
        expect(facade.queuedProgressReceiptsCountForTest, equals(0));
        await _scrollAndTap(tester, const Key('classroom_q_0_choice_1')); // wrong
        await _scrollAndTap(tester, const Key('classroom_q_1_choice_0')); // right
        await _scrollAndTap(tester, const Key('classroom_submit_answer_btn'));
        expect(find.byKey(const Key('classroom_quiz_retry_banner')), findsOneWidget);
        expect(facade.queuedProgressReceiptsCountForTest, equals(0));

        await _scrollAndTap(tester, const Key('classroom_q_0_choice_0')); // right
        await _scrollAndTap(tester, const Key('classroom_submit_answer_btn'));
        expect(find.byKey(const Key('classroom_quiz_passed_banner')), findsOneWidget);
        expect(find.byKey(const Key('classroom_educator_sync_note')), findsOneWidget);
        expect(facade.queuedProgressReceiptsCountForTest, equals(1));

        // 8. Encrypted Ask Educator / Submit Homework modal
        await _scrollAndTap(tester, const Key('classroom_homework_btn'));
        expect(find.byKey(const Key('classroom_homework_sheet')), findsOneWidget);
        await tester.enterText(
          find.byKey(const Key('classroom_homework_input')),
          '<script>bad()</script>',
        );
        await tester.tap(find.byKey(const Key('classroom_homework_send_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('classroom_homework_error_banner')), findsOneWidget);
        expect(facade.submittedHomeworkCountForTest, equals(0));

        await tester.enterText(
          find.byKey(const Key('classroom_homework_input')),
          'Which day is the evening music gathering held at Town Square?',
        );
        await tester.tap(find.byKey(const Key('classroom_homework_send_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('classroom_homework_success_banner')), findsOneWidget);
        expect(facade.submittedHomeworkCountForTest, equals(1));

        // Close homework sheet
        Navigator.of(
          tester.element(find.byKey(const Key('classroom_homework_sheet'))),
        ).pop();
        await tester.pumpAndSettle();

        // 9. Tap Next Lesson -> opens Lesson 2 -> pass quiz -> Next Lesson -> Lesson 3 -> Complete Course!
        await _scrollAndTap(tester, const Key('classroom_next_lesson_btn'));
        expect(
          find.descendant(
            of: find.byKey(const Key('classroom_lesson_sheet')),
            matching: find.text('Popular Bitcoin Merchants & Local Food'),
          ),
          findsOneWidget,
        );
        await _scrollAndTap(tester, const Key('classroom_choice_0'));
        await _scrollAndTap(tester, const Key('classroom_submit_answer_btn'));
        expect(find.byKey(const Key('classroom_quiz_passed_banner')), findsOneWidget);

        await _scrollAndTap(tester, const Key('classroom_next_lesson_btn'));
        expect(
          find.descendant(
            of: find.byKey(const Key('classroom_lesson_sheet')),
            matching: find.text('Community Feast Days & Events'),
          ),
          findsOneWidget,
        );
        await _scrollAndTap(tester, const Key('classroom_mark_complete_btn'));
        expect(find.byKey(const Key('classroom_view_certificate_btn')), findsOneWidget);
        expect(facade.queuedProgressReceiptsCountForTest, equals(3));

        // 10. Open Sun-Gold Completion Celebration Sheet (WCAG AAA #1E1512 on #F9C53D!)
        await _scrollAndTap(tester, const Key('classroom_view_certificate_btn'));
        expect(
          find.byKey(const Key('classroom_completion_celebration_sheet')),
          findsOneWidget,
        );
        final Text unlockedHeadline =
            tester.widget<Text>(find.text('Certificate Unlocked!'));
        expect(unlockedHeadline.style?.color, equals(KijijiTokens.surfaceEspresso));
        expect(unlockedHeadline.style?.color, isNot(equals(Colors.white)));

        expect(find.byKey(const Key('classroom_reward_status_pill')), findsOneWidget);
        expect(
          find.descendant(
            of: find.byKey(const Key('classroom_reward_status_pill')),
            matching: find.text('Pending educator approval · +500 sats'),
          ),
          findsOneWidget,
        );

        // Toggle "Show badge on my profile" ON
        await _scrollAndTap(tester, const Key('certificate_profile_badge_toggle'));
        expect(
          facade
              .loadProfileVisibleCertificates(
                FakeAppRuntimeFacade.defaultPersonalPubkey,
              )
              .length,
          equals(1),
        );

        // Share in Townsquare -> posts cleanly to local Townsquare feed
        final int beforePosts =
            facade.loadTownsquareFeed(scope: TownsquareScope.community).length;
        await _scrollAndTap(tester, const Key('certificate_share_townsquare_btn'));
        expect(
          facade.loadTownsquareFeed(scope: TownsquareScope.community).length,
          equals(beforePosts + 1),
        );
        expect(
          facade.loadTownsquareFeed(scope: TownsquareScope.community).first.body,
          contains('Community Tour: Explore Local Spots'),
        );

        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'PublicProfileSheet renders NIP-58 Course Badge chips when showOnProfile is enabled',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          initialCertificates: const <ClassroomCertificateModel>[
            ClassroomCertificateModel(
              certificateId: 'cert_tour_visible_1',
              courseId: 'course_community_tour',
              courseTitle: 'Community Tour: Explore Local Spots',
              communityName: 'Kijiji Community',
              educatorName: 'Coach John',
              issuedAtUnix: 1700000300,
              showOnProfile: true,
              rewardSats: 500,
              rewardStatus: ClassroomRewardStatus.paid,
            ),
          ],
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: PublicProfileSheet(
                facade: facade,
                initialPubkey: FakeAppRuntimeFacade.defaultPersonalPubkey,
                onMessageProfile: (_) {},
                onReportProfile: (_) {},
                onFollowChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('public_profile_course_badges')), findsOneWidget);
        expect(
          find.byKey(const Key('public_profile_badge_cert_tour_visible_1')),
          findsOneWidget,
        );
        expect(find.text('Community Tour: Explore Local Spots'), findsOneWidget);
        expect(
          find.descendant(
            of: find.byKey(const Key('public_profile_course_badges')),
            matching: find.byWidgetPredicate(
              (Widget w) =>
                  w is KijijiStiftIcon && w.icon == StiftIconId.certificate,
            ),
          ),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Celebration sheet renders paid and spotsFilled Learn & Earn statuses accurately & Lesson Reader neutralizes raw HTML payload',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. Paid status
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ClassroomCompletionCelebrationSheet(
                certificate: const ClassroomCertificateModel(
                  certificateId: 'cert_paid',
                  courseId: 'course_bitcoin_basics',
                  courseTitle: 'Bitcoin & Lightning Basics',
                  communityName: 'Kijiji Community',
                  educatorName: 'Educator Faith',
                  issuedAtUnix: 1700000300,
                  rewardSats: 500,
                  rewardStatus: ClassroomRewardStatus.paid,
                ),
                onToggleShowOnProfile: (_, __) => true,
                onShareToTownsquare: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.text('Reward paid (+500 sats)'), findsOneWidget);

        // 2. Spots filled status
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ClassroomCompletionCelebrationSheet(
                certificate: const ClassroomCertificateModel(
                  certificateId: 'cert_filled',
                  courseId: 'course_merchant_pos',
                  courseTitle: 'Merchant POS & Countertop Mastery',
                  communityName: 'Kijiji Community',
                  educatorName: 'Educator Faith',
                  issuedAtUnix: 1700000300,
                  rewardSats: 500,
                  rewardStatus: ClassroomRewardStatus.spotsFilled,
                ),
                onToggleShowOnProfile: (_, __) => true,
                onShareToTownsquare: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.text('All reward spots filled — certificate still available'),
          findsOneWidget,
        );

        // 3. NEG-04A in ClassroomLessonSheet widget: raw <script> & <iframe> never mount video player
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: const Scaffold(
              body: ClassroomLessonSheet(
                lesson: ClassroomLessonModel(
                  id: 'xss_lesson',
                  courseId: 'course_x',
                  title: 'Security Check Lesson',
                  summary: 'Safe plain text rendering.',
                  durationLabel: '2 min',
                  formatLabel: 'Guide',
                  markdownBody:
                      '<script>alert(1)</script>\n<iframe src="https://www.youtube-nocookie.com/embed/s4g1XFU8Gto"></iframe>',
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('classroom_lesson_body')), findsOneWidget);
        expect(
          find.byKey(const Key('classroom_video_preview_s4g1XFU8Gto')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('classroom_video_player_s4g1XFU8Gto')),
          findsNothing,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'CR-TAB3-01: ClassroomVideoCard resets to zero-egress preview when videoId changes and mounts strictly ONE embed across fullscreen open/close',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final ValueNotifier<String> videoIdNotifier =
            ValueNotifier<String>('s4g1XFU8Gto');
        addTearDown(videoIdNotifier.dispose);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: Padding(
                padding: const EdgeInsets.all(16),
                child: ValueListenableBuilder<String>(
                  valueListenable: videoIdNotifier,
                  builder: (BuildContext _, String vid, Widget? __) {
                    return ClassroomVideoCard(
                      videoId: vid,
                      title: 'Lesson Video',
                    );
                  },
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // 1. Tap Play -> inline embed mounted
        await tester.tap(find.byKey(const Key('classroom_video_preview_s4g1XFU8Gto')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('classroom_video_embed_s4g1XFU8Gto')),
          findsOneWidget,
        );

        // 2. Tap Fullscreen -> inline embed unmounts into placeholder; strictly ONE embed (fullscreen) is mounted!
        await tester.tap(
          find.byKey(const Key('classroom_video_fullscreen_btn_s4g1XFU8Gto')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('classroom_video_fullscreen_overlay')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('classroom_video_fullscreen_embed_s4g1XFU8Gto')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('classroom_video_embed_s4g1XFU8Gto')),
          findsNothing,
        );
        expect(
          find.byKey(
            const Key('classroom_video_fullscreen_placeholder_s4g1XFU8Gto'),
          ),
          findsOneWidget,
        );

        // 3. Close fullscreen -> restores inline embed cleanly
        await tester.tap(
          find.byKey(const Key('classroom_video_fullscreen_close_btn')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('classroom_video_fullscreen_overlay')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('classroom_video_embed_s4g1XFU8Gto')),
          findsOneWidget,
        );
        expect(
          find.byKey(
            const Key('classroom_video_fullscreen_placeholder_s4g1XFU8Gto'),
          ),
          findsNothing,
        );

        // 4. Re-open fullscreen, then swap videoId -> dismisses overlay & resets to zero-egress preview for new videoId!
        await tester.tap(
          find.byKey(const Key('classroom_video_fullscreen_btn_s4g1XFU8Gto')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('classroom_video_fullscreen_overlay')),
          findsOneWidget,
        );

        videoIdNotifier.value = 'Gc2en3nHxA4';
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('classroom_video_fullscreen_overlay')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('classroom_video_preview_Gc2en3nHxA4')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('classroom_video_player_Gc2en3nHxA4')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('classroom_video_embed_Gc2en3nHxA4')),
          findsNothing,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'CR-TAB3-NB-01 & CR-TAB3-NB-06: Disabled Share button preserves WCAG AAA contrast on Sun-Gold and ClassroomLessonSheet resets quiz & audio on lesson swap',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. CR-TAB3-NB-01: Share button disabled state keeps EspressoElevated bg + SunGold fg
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ClassroomCompletionCelebrationSheet(
                certificate: const ClassroomCertificateModel(
                  certificateId: 'cert_wcag',
                  courseId: 'course_tour',
                  courseTitle: 'Community Tour',
                  communityName: 'Kijiji Community',
                  educatorName: 'Coach John',
                  issuedAtUnix: 1700000300,
                ),
                onToggleShowOnProfile: (_, __) => true,
                onShareToTownsquare: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final Finder shareBtnFinder =
            find.byKey(const Key('certificate_share_townsquare_btn'));
        await tester.tap(shareBtnFinder);
        await tester.pumpAndSettle();
        final FilledButton shareBtn = tester.widget<FilledButton>(shareBtnFinder);
        expect(shareBtn.onPressed, isNull);
        expect(
          shareBtn.style?.backgroundColor?.resolve(<WidgetState>{
            WidgetState.disabled,
          }),
          equals(KijijiTokens.surfaceEspressoElevated),
        );
        expect(
          shareBtn.style?.foregroundColor?.resolve(<WidgetState>{
            WidgetState.disabled,
          }),
          equals(KijijiTokens.surfaceSunGold),
        );

        // 2. CR-TAB3-NB-06 & CR-TAB3-NB-02: ClassroomLessonSheet resets quiz & audio player on lesson swap and shows audio statusNote
        const ClassroomLessonModel lessonA = ClassroomLessonModel(
          id: 'swap_a',
          courseId: 'c1',
          title: 'Lesson A',
          summary: 'Summary A',
          durationLabel: '4 min audio',
          formatLabel: 'Audio + Quiz',
          markdownBody: 'Body A',
          audioDurationLabel: '4 min audio',
          quiz: ClassroomQuizModel(
            quizId: 'q_a',
            passThresholdPct: 100,
            questions: <ClassroomQuizQuestionModel>[
              ClassroomQuizQuestionModel(
                id: 'q1',
                prompt: 'Prompt A?',
                choices: <ClassroomQuizChoiceModel>[
                  ClassroomQuizChoiceModel(id: 'a', text: 'Choice A1'),
                  ClassroomQuizChoiceModel(id: 'b', text: 'Choice A2'),
                ],
                correctChoiceId: 'a',
              ),
            ],
          ),
        );
        const ClassroomLessonModel lessonB = ClassroomLessonModel(
          id: 'swap_b',
          courseId: 'c1',
          title: 'Lesson B',
          summary: 'Summary B',
          durationLabel: '3 min read',
          formatLabel: 'Quiz',
          markdownBody: 'Body B',
          quiz: ClassroomQuizModel(
            quizId: 'q_b',
            passThresholdPct: 100,
            questions: <ClassroomQuizQuestionModel>[
              ClassroomQuizQuestionModel(
                id: 'q1',
                prompt: 'Prompt B?',
                choices: <ClassroomQuizChoiceModel>[
                  ClassroomQuizChoiceModel(id: 'a', text: 'Choice B1'),
                  ClassroomQuizChoiceModel(id: 'b', text: 'Choice B2'),
                ],
                correctChoiceId: 'b',
              ),
            ],
          ),
        );
        final ValueNotifier<ClassroomLessonModel> lessonNotifier =
            ValueNotifier<ClassroomLessonModel>(lessonA);
        addTearDown(lessonNotifier.dispose);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ValueListenableBuilder<ClassroomLessonModel>(
                valueListenable: lessonNotifier,
                builder: (BuildContext _, ClassroomLessonModel l, Widget? __) {
                  return ClassroomLessonSheet(lesson: l);
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('classroom_audio_status_note')), findsOneWidget);
        await _scrollAndTap(tester, const Key('classroom_choice_0'));
        final FilledButton submitBeforeSwap = tester.widget<FilledButton>(
          find.byKey(const Key('classroom_submit_answer_btn')),
        );
        expect(submitBeforeSwap.onPressed, isNotNull);

        lessonNotifier.value = lessonB;
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('classroom_audio_player')), findsNothing);
        final FilledButton submitAfterSwap = tester.widget<FilledButton>(
          find.byKey(const Key('classroom_submit_answer_btn')),
        );
        expect(
          submitAfterSwap.onPressed,
          isNull,
          reason: 'Quiz selections MUST reset when lesson.id changes',
        );
        expect(tester.takeException(), isNull);
      },
    );
  });
}
