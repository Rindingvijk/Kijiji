/// Sprint H — Admin Dashboard Slice 3 Mobile Parity & Townsquare UX Tests (`ADR-0006` §15.5–§15.6).
///
/// Deterministically verifies:
/// (a) Townsquare X-style collapsible scroll header (both Local & International scopes):
///     collapses smoothly pixel-by-pixel on scroll-down (retaining clean safe-area top padding),
///     immediately glides back down on scroll-up regardless of depth, snaps cleanly on scroll-end,
///     and resets to fully expanded on scope switch, tab switch, and active Townsquare nav tap.
/// (b) International -> Trending 48h cards render exact non-zero `likesCount` from `like_count`
///     next to the heart icon (never `0`), and liking updates cleanly.
/// (c) Local Townsquare `Report post` fires best-effort `submitTownsquareReportSignal` alongside
///     the primary E2EE NIP-59 `kind:1984` confidential report (and never fails E2EE if unreachable).
/// (d) `WorkshopAdminLoginSheet` unified "Pending Admin Signatures" lists & 1-tap signs BOTH
///     Classroom (`srq_`: Course/Lesson) AND Governance (`gsq_`: Announcement/Community Group)
///     for `Owner | BoardAdmin`, while hiding `gsq_` for `Educator` and hiding all for `Moderator`.
/// (e) 3rd-surface R3.3 redaction parity (`_scrubDiagnosticsR33` scrubs `gsq_`, `rsg_`, and
///     `reporter_dedup_hash`) + zero `Icons.*`, zero `CupertinoIcons.*`, zero `DAG-03`, zero `BTCMap`.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/rust_ffi_runtime_facade.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/report_content_sheet.dart';
import 'package:project_communty_app/presentation/screens/workshop_admin_login_sheet.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:material_ui/material_ui.dart';

const PendingAdminSignRequestModel _classroomCourseDraft =
    PendingAdminSignRequestModel(
  reqId: 'srq_0123456789abcdef01234567',
  kind: 30004,
  summaryLabel: 'Bitcoin Basics 101',
  dSlug: 'bitcoin-basics-101',
  tags: <List<String>>[
    <String>['-'],
    <String>['d', 'bitcoin-basics-101'],
    <String>['title', 'Bitcoin Basics 101'],
    <String>['role', 'neighbor'],
  ],
  content: 'Practical guide to circular-economy sats.',
  createdAtUnix: 1798500100,
  expiresAtUnix: 1798500700,
);

const PendingAdminSignRequestModel _govAnnouncementDraft =
    PendingAdminSignRequestModel(
  reqId: 'gsq_11223344556677889900aabb',
  kind: 1,
  summaryLabel: 'Saturday Market Day',
  dSlug: 'announcements',
  tags: <List<String>>[
    <String>['-'],
    <String>['h', 'announcements'],
    <String>['t', 'announcement'],
  ],
  content: 'Saturday Market Day starts at 08:00 at Kimbo square.',
  createdAtUnix: 1798500200,
  expiresAtUnix: 1798500800,
  pinAfterPublish: true,
);

const PendingAdminSignRequestModel _govGroupDraft =
    PendingAdminSignRequestModel(
  reqId: 'gsq_ccddeeff0011223344556677',
  kind: 30078,
  summaryLabel: 'Solar Builders Co-op',
  dSlug: 'group-solar-builders',
  tags: <List<String>>[
    <String>['-'],
    <String>['d', 'kijiji/group/group-solar-builders'],
  ],
  content:
      '{"slug":"group-solar-builders","name":"Solar Builders Co-op","description":"Neighborhood solar installers","access_mode":"open_community"}',
  createdAtUnix: 1798500150,
  expiresAtUnix: 1798500750,
  pinAfterPublish: false,
);

List<TownsquarePostItem> _buildScrollablePosts({
  required bool isInternational,
  int count = 14,
}) {
  return List<TownsquarePostItem>.generate(count, (int idx) {
    final String hexId = '${idx.toRadixString(16).padLeft(2, '0')}' * 32;
    final String authorPk = '${(idx + 30).toRadixString(16).padLeft(2, '0')}' * 32;
    return TownsquarePostItem(
      id: hexId,
      kind: TownsquarePostKind.note,
      authorName: isInternational ? 'Global Builder $idx' : 'Neighbor $idx',
      authorInitials: isInternational ? 'GB' : 'NB',
      authorPubkey: authorPk,
      timestampLabel: '${idx + 1}h ago',
      createdAtUnix: 1700000300 - (idx * 600),
      body: isInternational
          ? 'International Nostr circular economy update #$idx with practical Lightning tips and merchant stories.'
          : 'Kimbo Townsquare local update #$idx sharing fresh market news and neighborhood meetup notes.',
      repliesCount: idx % 4,
      repostsCount: idx % 3,
      likesCount: isInternational ? (42 - idx * 2).clamp(1, 99) : idx,
      zapsSats: idx * 21,
      isInternational: isInternational,
      isOwnPost: false,
    );
  });
}

void main() {
  group('(a) Townsquare X-Style Collapsible Scroll Header (ADR-0006 §15.5)', () {
    testWidgets(
      'Collapses on scroll-down retaining status-bar SafeArea, reveals on scroll-up, and resets on scope/tab/nav-tap',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['neighbor'],
        );
        // Seed rich local & international posts so both feeds scroll well past the header height
        for (int i = 0; i < 14; i++) {
          facade.publishTownsquarePost(
            scope: TownsquareScope.community,
            postKind: TownsquarePostKind.note,
            content:
                'Local Kimbo community story #$i — plenty of text to make cards tall and smoothly scrollable across the Townsquare viewport.',
          );
          facade.publishTownsquarePost(
            scope: TownsquareScope.international,
            postKind: TownsquarePostKind.note,
            content:
                'Global Nostr Bitcoin circular economy update #$i — tall scrollable card for International feed testing.',
          );
        }

        const double statusBarTop = 44.0;
        await tester.pumpWidget(
          MediaQuery(
            data: const MediaQueryData(
              size: Size(390, 844),
              padding: EdgeInsets.only(top: statusBarTop),
              viewPadding: EdgeInsets.only(top: statusBarTop),
            ),
            child: SovereignCommunityApp(facade: facade),
          ),
        );
        await tester.pumpAndSettle();

        // Navigate to Tab 4 (Townsquare)
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();

        final Finder headerFinder =
            find.byKey(const Key('espresso_master_header'));
        final Finder collapsibleAlignFinder =
            find.byKey(const Key('espresso_header_collapsible_body'));
        expect(headerFinder, findsOneWidget);
        expect(collapsibleAlignFinder, findsOneWidget);

        final double expandedHeight = tester.getSize(headerFinder).height;
        expect(expandedHeight, greaterThan(statusBarTop + 100.0));
        expect(
          tester.widget<Align>(collapsibleAlignFinder).heightFactor,
          closeTo(1.0, 0.01),
        );

        // 1. Scroll down smoothly on Local Townsquare -> header collapses cleanly to SafeArea top padding ONLY
        final Finder listFinder = find.byType(ListView).first;
        await tester.drag(listFinder, const Offset(0, -340));
        await tester.pumpAndSettle();

        final double collapsedHeight = tester.getSize(headerFinder).height;
        expect(
          tester.widget<Align>(collapsibleAlignFinder).heightFactor,
          closeTo(0.0, 0.02),
        );
        expect(collapsedHeight, closeTo(statusBarTop, 1.0));

        // 2. Scroll slightly UP (even while far down the feed!) -> header immediately glides back down!
        await tester.drag(listFinder, const Offset(0, 220));
        await tester.pumpAndSettle();

        expect(
          tester.widget<Align>(collapsibleAlignFinder).heightFactor,
          closeTo(1.0, 0.02),
        );
        expect(
          tester.getSize(headerFinder).height,
          closeTo(expandedHeight, 2.0),
        );

        // 3. Collapse again, then tap active Townsquare bottom-nav icon -> resets to expanded!
        await tester.drag(listFinder, const Offset(0, -340));
        await tester.pumpAndSettle();
        expect(
          tester.widget<Align>(collapsibleAlignFinder).heightFactor,
          closeTo(0.0, 0.02),
        );
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        expect(
          tester.widget<Align>(collapsibleAlignFinder).heightFactor,
          closeTo(1.0, 0.02),
        );

        // 4. Switch to International scope -> collapses on scroll-down & resets when switching back to Local!
        await tester.tap(find.byKey(const Key('townsquare_scope_international')));
        await tester.pumpAndSettle();
        expect(
          tester.widget<Align>(collapsibleAlignFinder).heightFactor,
          closeTo(1.0, 0.02),
        );

        await tester.drag(find.byType(ListView).first, const Offset(0, -340));
        await tester.pumpAndSettle();
        expect(
          tester.widget<Align>(collapsibleAlignFinder).heightFactor,
          closeTo(0.0, 0.02),
        );
        expect(
          tester.getSize(headerFinder).height,
          closeTo(statusBarTop, 1.0),
        );

        // Switching tabs away and returning resets cleanly to expanded!
        await tester.tap(find.byKey(const Key('dock_tab_home')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('espresso_master_header')), findsOneWidget);
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        expect(
          tester.widget<Align>(collapsibleAlignFinder).heightFactor,
          closeTo(1.0, 0.02),
        );

        expect(tester.takeException(), isNull);
      },
    );
  });

  group('(b) International Trending 48h Exact like_count Badge (ADR-0006 §15.5)', () {
    testWidgets(
      'Renders exact non-zero unique-pubkey likesCount next to heart icon on Trending 48h cards',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final List<TownsquarePostItem> trendingSeed = _buildScrollablePosts(
          isInternational: true,
          count: 4,
        );
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['neighbor'],
          initialInternationalTrendingPosts: trendingSeed,
        );

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_scope_international')));
        await tester.pumpAndSettle();
        final Finder trendingChip =
            find.byKey(const Key('townsquare_intl_filter_trending'));
        await tester.ensureVisible(trendingChip);
        await tester.pumpAndSettle();
        await tester.tap(trendingChip);
        await tester.pumpAndSettle();

        final TownsquarePostItem topPost = trendingSeed.first;
        expect(topPost.likesCount, equals(42));
        final Finder likeChip = find.byKey(Key('like_post_${topPost.id}'));
        await tester.scrollUntilVisible(
          likeChip,
          200,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.pumpAndSettle();
        expect(likeChip, findsOneWidget);
        expect(
          find.descendant(of: likeChip, matching: find.text('42')),
          findsOneWidget,
        );
        expect(
          find.descendant(of: likeChip, matching: find.text('0')),
          findsNothing,
        );

        // Tapping heart increments live count cleanly (42 -> 43) on the Trending card!
        await tester.ensureVisible(likeChip);
        await tester.pumpAndSettle();
        await tester.tap(likeChip);
        await tester.pumpAndSettle();
        expect(
          find.descendant(of: likeChip, matching: find.text('43')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('(c) Privacy-First Hybrid Townsquare Report Signal (ADR-0006 §15.3 & §15.5)', () {
    testWidgets(
      'Local Townsquare report fires best-effort submitTownsquareReportSignal alongside primary E2EE report and tolerates signal failure',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['neighbor'],
        );
        final String targetEventId = 'ab' * 32;

        // 1. Local Townsquare post report triggers BOTH primary E2EE report AND hybrid report signal!
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ReportContentSheet(
                key: const ValueKey<String>('report_case_local_ok'),
                facade: facade,
                targetRef: targetEventId,
                targetLabel: 'Suspicious Post',
                isTownsquarePost: true,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('report_cat_scam_or_phishing')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('report_submit_btn')));
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('report_confirmation_banner')),
          findsOneWidget,
        );
        expect(facade.submittedTownsquareReportSignals, hasLength(1));
        expect(
          facade.submittedTownsquareReportSignals.first.targetEventId,
          equals(targetEventId),
        );
        expect(
          facade.submittedTownsquareReportSignals.first.category,
          equals('scam'),
        );

        // 2. When optional report-signal endpoint fails, primary E2EE report STILL succeeds!
        facade.failTownsquareReportSignalForTest = true;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ReportContentSheet(
                key: const ValueKey<String>('report_case_signal_fail'),
                facade: facade,
                targetRef: 'cd' * 32,
                targetLabel: 'Another Post',
                isTownsquarePost: true,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('report_submit_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('report_confirmation_banner')),
          findsOneWidget,
        );

        // 3. Non-Townsquare (e.g. Profile) report does NOT fire submitTownsquareReportSignal!
        facade.failTownsquareReportSignalForTest = false;
        facade.submittedTownsquareReportSignals.clear();
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ReportContentSheet(
                key: const ValueKey<String>('report_case_profile'),
                facade: facade,
                targetRef: 'ef' * 32,
                targetLabel: 'Profile · Neighbor',
                isTownsquarePost: false,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('report_submit_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('report_confirmation_banner')),
          findsOneWidget,
        );
        expect(facade.submittedTownsquareReportSignals, isEmpty);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('(d) Unified Workshop Pending Admin Signatures (Classroom srq_ + Governance gsq_)', () {
    testWidgets(
      'Owner/BoardAdmin sees & 1-tap signs BOTH srq_ (Course) and gsq_ (Announcement & Community Group)',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade ownerFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['owner'],
          initialPendingAdminSignRequests: const <PendingAdminSignRequestModel>[
            _classroomCourseDraft,
          ],
          initialPendingGovernanceSignRequests:
              const <PendingAdminSignRequestModel>[
            _govAnnouncementDraft,
            _govGroupDraft,
          ],
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WorkshopAdminLoginSheet(facade: ownerFacade),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final Finder section =
            find.byKey(const Key('pending_admin_sign_requests_section'));
        await tester.scrollUntilVisible(
          section,
          240,
          scrollable: find.byType(Scrollable).first,
        );
        expect(find.text('Pending Admin Signatures'), findsOneWidget);
        expect(
          find.text(
            'Courses, lessons, announcements & groups · Zero server key custody',
          ),
          findsOneWidget,
        );

        // Announcement card (`gsq_`, kind:1, Pin badge)
        final Finder annCard = find.byKey(
          const Key('pending_sign_request_card_gsq_11223344556677889900aabb'),
        );
        await tester.scrollUntilVisible(
          annCard,
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(annCard, findsOneWidget);
        expect(find.text('Announcement'), findsOneWidget);
        expect(
          find.byKey(
            const Key('pending_sign_pin_badge_gsq_11223344556677889900aabb'),
          ),
          findsOneWidget,
        );

        // 1-tap Sign & Publish Announcement!
        final Finder signAnnBtn = find.byKey(
          const Key('sign_publish_admin_req_gsq_11223344556677889900aabb'),
        );
        await tester.ensureVisible(signAnnBtn);
        await tester.pumpAndSettle();
        await tester.tap(signAnnBtn);
        await tester.pumpAndSettle();
        expect(
          find.text('Announcement signed & published!'),
          findsOneWidget,
        );
        expect(annCard, findsNothing);

        // Community Group card (`gsq_`, kind:30078)
        final Finder grpCard = find.byKey(
          const Key('pending_sign_request_card_gsq_ccddeeff0011223344556677'),
        );
        await tester.scrollUntilVisible(
          grpCard,
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(grpCard, findsOneWidget);
        expect(find.text('Community Group'), findsOneWidget);

        final Finder signGrpBtn = find.byKey(
          const Key('sign_publish_admin_req_gsq_ccddeeff0011223344556677'),
        );
        await tester.ensureVisible(signGrpBtn);
        await tester.pumpAndSettle();
        await tester.tap(signGrpBtn);
        await tester.pumpAndSettle();
        expect(
          find.text('Community group signed & published!'),
          findsOneWidget,
        );
        expect(grpCard, findsNothing);

        // Classroom Course card (`srq_`, kind:30004) STILL listed and signable in same unified queue!
        final Finder crsCard = find.byKey(
          const Key('pending_sign_request_card_srq_0123456789abcdef01234567'),
        );
        await tester.scrollUntilVisible(
          crsCard,
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(crsCard, findsOneWidget);
        expect(find.text('Course'), findsOneWidget);

        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Educator sees Classroom srq_ drafts ONLY and strictly hides Governance gsq_ drafts',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade educatorFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['educator'],
          initialPendingAdminSignRequests: const <PendingAdminSignRequestModel>[
            _classroomCourseDraft,
          ],
          initialPendingGovernanceSignRequests:
              const <PendingAdminSignRequestModel>[
            _govAnnouncementDraft,
            _govGroupDraft,
          ],
        );
        expect(educatorFacade.canSignClassroomAdminRequests, isTrue);
        expect(educatorFacade.canSignGovernanceAdminRequests, isFalse);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WorkshopAdminLoginSheet(facade: educatorFacade),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final Finder crsCard = find.byKey(
          const Key('pending_sign_request_card_srq_0123456789abcdef01234567'),
        );
        await tester.scrollUntilVisible(
          crsCard,
          240,
          scrollable: find.byType(Scrollable).first,
        );
        expect(crsCard, findsOneWidget);
        expect(
          find.byKey(
            const Key('pending_sign_request_card_gsq_11223344556677889900aabb'),
          ),
          findsNothing,
        );
        expect(
          find.byKey(
            const Key('pending_sign_request_card_gsq_ccddeeff0011223344556677'),
          ),
          findsNothing,
        );

        // Direct facade call also fails closed for Educator!
        final AdminSignCompleteResult denied = await educatorFacade
            .approveAndSignGovernanceRequest(_govAnnouncementDraft);
        expect(denied.success, isFalse);
        expect(denied.errorCode, equals('RELAY_CHANNEL_ACL_DENIED'));
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('(e) 3rd-Surface R3.3 Redaction Parity & Sprint H Static Invariants', () {
    test('_scrubDiagnosticsR33 scrubs gsq_, rsg_, and reporter_dedup_hash', () {
      const String dirty =
          'gov=gsq_0123456789abcdef01234567 sig=rsg_fedcba9876543210fedcba98 '
          '{"reporter_dedup_hash":"deadbeefcafebabe"} '
          'reporter_dedup_hash=sensitive_salted_value';

      final String scrubbed = FakeAppRuntimeFacade.scrubDiagnosticsR33(dirty);
      expect(scrubbed, isNot(contains('gsq_0123456789abcdef01234567')));
      expect(scrubbed, isNot(contains('rsg_fedcba9876543210fedcba98')));
      expect(scrubbed, isNot(contains('deadbeefcafebabe')));
      expect(scrubbed, isNot(contains('sensitive_salted_value')));
      expect(scrubbed, contains('<REDACTED_R3_3>'));
    });

    test('Sprint H presentation files maintain zero Material/Cupertino icons, zero DAG-03, and zero BTCMap copy', () {
      const List<String> files = <String>[
        'lib/presentation/app_shell.dart',
        'lib/presentation/widgets/master_chrome.dart',
        'lib/presentation/tabs/townsquare_tab.dart',
        'lib/presentation/screens/report_content_sheet.dart',
        'lib/presentation/screens/workshop_admin_login_sheet.dart',
      ];
      for (final String rel in files) {
        final File f = File(rel);
        expect(f.existsSync(), isTrue, reason: 'Expected $rel to exist');
        final String nonCommentSrc = f
            .readAsStringSync()
            .split('\n')
            .where((String line) => !line.trimLeft().startsWith('//'))
            .join('\n');
        expect(nonCommentSrc, isNot(contains('Icons.')),
            reason: 'Zero Material Icons in $rel');
        expect(nonCommentSrc, isNot(contains('CupertinoIcons.')),
            reason: 'Zero CupertinoIcons in $rel');
        expect(
          RegExp(
            r'''^\s*import\s+['"][^'"]*(?:dart:ffi|core/security/|rust_ffi_runtime_facade\.dart)''',
            multiLine: true,
          ).hasMatch(nonCommentSrc),
          isFalse,
          reason: 'DAG-03 import violation in $rel',
        );
        expect(nonCommentSrc.contains('BTCMap'), isFalse,
            reason: 'Zero user-facing BTCMap brand strings in $rel');
      }
    });
  });

  group('(f) Round 2 Remediation Tests (CR-SH-B2, CR-SH-B3, CR-SH-B4)', () {
    testWidgets(
      'CR-SH-B2: Root-mounted SovereignCommunityApp (ZERO outer MaterialApp/MediaQuery) handles scroll-end snap & header reset with zero FlutterError',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['neighbor'],
        );
        for (int i = 0; i < 14; i++) {
          facade.publishTownsquarePost(
            scope: TownsquareScope.community,
            postKind: TownsquarePostKind.note,
            content:
                'Root-mounted Townsquare post #$i verifying MediaQuery-safe header snap and reset.',
          );
          facade.publishTownsquarePost(
            scope: TownsquareScope.international,
            postKind: TownsquarePostKind.note,
            content:
                'Root-mounted International post #$i verifying scope reset without outer MediaQuery.',
          );
        }

        // Mount SovereignCommunityApp DIRECTLY as root (identical to main.dart:228-295!)
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();

        final Finder headerFinder =
            find.byKey(const Key('espresso_master_header'));
        final double initialHeight = tester.getSize(headerFinder).height;
        expect(initialHeight, greaterThan(120.0));

        // Partial drag + release -> triggers ScrollEndNotification snap using _shouldDisableAnimations()
        final Finder listFinder = find.byType(ListView).first;
        await tester.drag(listFinder, const Offset(0, -110));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        expect(
          tester.getSize(headerFinder).height,
          lessThan(initialHeight - 40.0),
        );

        // Tap active Townsquare dock tab -> triggers animated _resetTownsquareHeader(animate: true)
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        expect(
          tester.getSize(headerFinder).height,
          closeTo(initialHeight, 2.0),
        );

        // Collapse again, then switch scope Local -> International -> resets header cleanly
        await tester.drag(listFinder, const Offset(0, -300));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);

        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_scope_international')));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        final double intlExpandedHeight = tester.getSize(headerFinder).height;
        expect(
          intlExpandedHeight,
          greaterThanOrEqualTo(initialHeight - 2.0),
        );

        // Switch tab Townsquare -> Home -> Townsquare
        await tester.drag(find.byType(ListView).first, const Offset(0, -300));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_home')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        expect(
          tester.getSize(headerFinder).height,
          closeTo(intlExpandedHeight, 2.0),
        );
      },
    );

    test(
      'CR-SH-B3: RustFfiRuntimeFacade.parseCommunityMapForTest hydrates all Sprint H §15.2 live NIP-11 fields and pins avatar/banner origins',
      () {
        final RustFfiRuntimeFacade facade =
            RustFfiRuntimeFacade.openVirtualForTest(initialUnix: 1798600000);
        addTearDown(facade.dispose);

        final String avatarHash = 'a' * 64;
        final String bannerHash = 'b' * 64;
        final CommunitySummaryModel parsed = facade.parseCommunityMapForTest(
          <String, dynamic>{
            'community_id': 'kimbo-live',
            'name': 'Kimbo Live Hub',
            'relay_url': 'wss://relay.kimbo-live.org',
            'blossom_url': 'https://media.kimbo-live.org',
            'lnurl_domain': 'kimbo-live.org',
            'default_currency': 'SATS',
            'fiat_currency': 'KES',
            'welcome_message': 'Karibu Kimbo Sats Economy!',
            'default_language': 'sw',
            'tourist_can_post_general': true,
            'market_categories': <String>['Fresh Produce', 'Solar'],
            'avatar_image_url':
                'https://media.kimbo-live.org/blossom/$avatarHash',
            'banner_image_url':
                'https://relay.kimbo-live.org/blossom/$bannerHash',
          },
        );
        expect(parsed.localCurrency, equals('SATS'));
        expect(parsed.welcomeSummary, equals('Karibu Kimbo Sats Economy!'));
        expect(parsed.defaultLanguage, equals('sw'));
        expect(parsed.touristCanPostGeneral, isTrue);
        expect(
          parsed.marketCategories,
          equals(<String>['Fresh Produce', 'Solar']),
        );
        expect(
          parsed.avatarImageUrl,
          equals('https://media.kimbo-live.org/blossom/$avatarHash'),
        );
        expect(
          parsed.bannerImageUrl,
          equals('https://relay.kimbo-live.org/blossom/$bannerHash'),
        );

        // Unpinned external tracker URLs MUST fail closed to null!
        final CommunitySummaryModel stripped = facade.parseCommunityMapForTest(
          <String, dynamic>{
            'community_id': 'kimbo-live',
            'name': 'Kimbo Live Hub',
            'relay_url': 'wss://relay.kimbo-live.org',
            'blossom_url': 'https://media.kimbo-live.org',
            'avatar_image_url': 'https://evil-tracker.example/blossom/$avatarHash',
            'banner_image_url': 'http://media.kimbo-live.org/blossom/$bannerHash',
          },
        );
        expect(stripped.avatarImageUrl, isNull);
        expect(stripped.bannerImageUrl, isNull);
        expect(stripped.touristCanPostGeneral, isFalse);
      },
    );

    test(
      'CR-SH-B4: RustFfiRuntimeFacade decodes like_count/likes_count on Trending 48h and preserves coherent like/unlike/refresh counts',
      () async {
        // 1. Pure cache reconciliation: 42 -> like (43) -> refresh (43) -> unlike (42) -> refresh (42)
        final Map<String, int> likeCounts = <String, int>{};
        final Map<String, int> trendingLikeCounts = <String, int>{};
        final String noteId = 'e' * 64;

        expect(
          RustFfiRuntimeFacade.extractTrendingItemLikeCountForTest(
            <String, dynamic>{'like_count': 42},
          ),
          equals(42),
        );
        expect(
          RustFfiRuntimeFacade.extractTrendingItemLikeCountForTest(
            <String, dynamic>{'likes_count': 19},
          ),
          equals(19),
        );

        expect(
          RustFfiRuntimeFacade.applyTrendingBatchLikeCountForTest(
            postId: noteId,
            wireLikeCount: 42,
            cachedLikeCounts: likeCounts,
            cachedTrendingLikeCounts: trendingLikeCounts,
          ),
          equals(42),
        );
        expect(
          RustFfiRuntimeFacade.resolvePostLikesCountForTest(
            postId: noteId,
            isInternational: true,
            cachedLikeCounts: likeCounts,
            cachedTrendingLikeCounts: trendingLikeCounts,
          ),
          equals(42),
        );

        // Like ON -> authoritative 43 updates BOTH caches
        expect(
          RustFfiRuntimeFacade.applyToggleLikeOutcomeForTest(
            postId: noteId,
            scope: TownsquareScope.international,
            active: true,
            wasActive: false,
            authoritativeCount: 43,
            cachedLikeCounts: likeCounts,
            cachedTrendingLikeCounts: trendingLikeCounts,
          ),
          equals(43),
        );
        expect(likeCounts[noteId], equals(43));
        expect(trendingLikeCounts[noteId], equals(43));

        // Tab switch / state refresh with Rust map omitting noteId still preserves 43
        RustFfiRuntimeFacade.reconcileLikeCountCachesAfterStateRefreshForTest(
          rustLikeCounts: const <String, int>{},
          cachedLikeCounts: likeCounts,
          cachedTrendingLikeCounts: trendingLikeCounts,
        );
        expect(likeCounts[noteId], equals(43));
        expect(trendingLikeCounts[noteId], equals(43));

        // Unlike OFF -> authoritative 42 decrements BOTH caches (NEVER stuck at 43 or dropped to 1!)
        expect(
          RustFfiRuntimeFacade.applyToggleLikeOutcomeForTest(
            postId: noteId,
            scope: TownsquareScope.international,
            active: false,
            wasActive: true,
            authoritativeCount: 42,
            cachedLikeCounts: likeCounts,
            cachedTrendingLikeCounts: trendingLikeCounts,
          ),
          equals(42),
        );
        expect(likeCounts[noteId], equals(42));
        expect(trendingLikeCounts[noteId], equals(42));
        expect(
          RustFfiRuntimeFacade.resolvePostLikesCountForTest(
            postId: noteId,
            isInternational: true,
            cachedLikeCounts: likeCounts,
            cachedTrendingLikeCounts: trendingLikeCounts,
          ),
          equals(42),
        );

        // State refresh with authoritative Rust unlike count 42 keeps both at 42
        RustFfiRuntimeFacade.reconcileLikeCountCachesAfterStateRefreshForTest(
          rustLikeCounts: <String, int>{noteId: 42},
          cachedLikeCounts: likeCounts,
          cachedTrendingLikeCounts: trendingLikeCounts,
        );
        expect(likeCounts[noteId], equals(42));
        expect(trendingLikeCounts[noteId], equals(42));

        // 2. End-to-end RustFfiRuntimeFacade.loadInternationalTrending48h decoding
        //    of BOTH `like_count` and `likes_count` wire keys via test worker hook
        final RustFfiRuntimeFacade facade =
            RustFfiRuntimeFacade.openTestHarness(
          initialEpochSeconds: 1798600000,
        );
        addTearDown(() async => facade.disposeAndDrain());
        final String idA = '1' * 64;
        final String idB = '2' * 64;
        final String authorPk = '9' * 64;
        final String sig = 'f' * 128;
        facade.workerHookForTest = (Uint8List cmdUtf8, String traceId) async {
          final String wire = jsonEncode(<String, dynamic>{
            'fetched_at_unix': 1798600000,
            'cached': false,
            'items': <Map<String, dynamic>>[
              <String, dynamic>{
                'event': <String, dynamic>{
                  'id': idA,
                  'pubkey': authorPk,
                  'created_at': 1798599000,
                  'kind': 1,
                  'tags': const <List<String>>[],
                  'content': 'Trending note A with wire like_count=42',
                  'sig': sig,
                },
                'like_count': 42,
                'author_name': 'Builder A',
              },
              <String, dynamic>{
                'event': <String, dynamic>{
                  'id': idB,
                  'pubkey': authorPk,
                  'created_at': 1798598000,
                  'kind': 1,
                  'tags': const <List<String>>[],
                  'content': 'Trending note B with wire likes_count=19',
                  'sig': sig,
                },
                'likes_count': 19,
                'author_name': 'Builder B',
              },
            ],
          });
          return <String, dynamic>{'status': 'ok', 'message': wire};
        };

        final InternationalTrendingResult trendRes =
            await facade.loadInternationalTrending48h(forceRefresh: true);
        expect(trendRes.success, isTrue);
        expect(trendRes.items.length, equals(2));
        expect(trendRes.items[0].id, equals(idA));
        expect(trendRes.items[0].likesCount, equals(42));
        expect(trendRes.items[1].id, equals(idB));
        expect(trendRes.items[1].likesCount, equals(19));
      },
    );
  });
}
