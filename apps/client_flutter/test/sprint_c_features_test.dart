/// Sprint C2 Deterministic Regression Test Suite.
///
/// Covers:
/// 1. `ExternalLinkLauncher.sanitizeExternalHttpsUrl` & `openHttpsUrl`: accepts
///    valid public HTTPS URLs and fails closed on `http://`, `javascript:`,
///    `file://`, `content://`, `intent:`, `tel:`, `sms:`, IPv4/IPv6/loopback/private
///    hosts, userinfo `@`, non-443 ports, control chars, and `> 2048` chars;
///    wires Workshop external link confirmation + Classroom PDF & Click-to-Play videos.
/// 2. Honest Wallet Backend Mode Pill (`Key('wallet_backend_mode_pill')`):
///    displays `'Preview Mode · Not Real Bitcoin'` for `'offline_pilot_preview'`,
///    `'Testnet Mode · Regtest'` for `'live_spark_regtest'`, and hides it completely
///    for `'live_spark_mainnet'`; verifies `HomeTilesSnapshot.fromJson` parses
///    optional `completed_lessons_count` & `total_lessons_count`.
/// 3. Urdu RTL (`AppLanguage.ur`, `TextDirection.rtl`): renders `AppShell` across
///    core tabs and `NotificationsScreen` cleanly with zero layout overflow.
/// 4. Expanded `AppStrings` (`en`/`fr`/`sw`/`ur`) & honest `(Beta)` language picker
///    labels in Settings -> App & About.
/// 5. Complete `buildKijijiTheme()` `TextTheme` with Kijiji inks (`P1-7`),
///    Connections borderless globe emblem (`P1-8`), Settings profile subtitle &
///    human-friendly header (`P1-5`), and `>= 44dp` touch targets (`P1-11`).
/// 6. Static governance guards: ZERO `Icons.*` / `CupertinoIcons.*`, ZERO `DAG-03`
///    violations across all presentation files (`lib/presentation/**`).

import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/classroom/lesson_audio_service.dart';
import 'package:project_communty_app/application/rust_ffi_runtime_facade.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/classroom_lesson_sheet.dart';
import 'package:project_communty_app/presentation/screens/communities_relays_sheet.dart';
import 'package:project_communty_app/presentation/screens/notifications_screen.dart';
import 'package:project_communty_app/presentation/theme.dart';

void main() {
  group('Sprint C2 — Safe External HTTPS Link Bridge & UI Wiring', () {
    tearDown(() {
      ExternalLinkLauncher.testLauncherOverride = null;
    });

    test(
      'ExternalLinkLauncher.sanitizeExternalHttpsUrl accepts valid public HTTPS and rejects unsafe schemes/hosts',
      () {
        expect(
          ExternalLinkLauncher.sanitizeExternalHttpsUrl(
            'https://bitcoin.org/en/',
          ),
          equals('https://bitcoin.org/en/'),
        );
        expect(
          ExternalLinkLauncher.sanitizeExternalHttpsUrl(
            'HTTPS://PeachBitcoin.com:443/how-it-works?ref=kijiji',
          ),
          equals('https://peachbitcoin.com/how-it-works?ref=kijiji'),
        );
        expect(
          ExternalLinkLauncher.sanitizeExternalHttpsUrl(
            'https://www.youtube-nocookie.com/embed/Gc2en3nHxA4?rel=0',
          ),
          equals('https://www.youtube-nocookie.com/embed/Gc2en3nHxA4?rel=0'),
        );

        final List<String?> rejectedInputs = <String?>[
          null,
          '',
          '   ',
          'http://bitcoin.org/en/',
          'javascript:alert(1)',
          'JAVASCRIPT:alert(1)',
          'file:///etc/passwd',
          'content://media/external/images/1',
          'intent://scan/#Intent;scheme=zxing;end',
          'tel:+254700000000',
          'sms:+254700000000',
          'data:text/html,<script>alert(1)</script>',
          'https://127.0.0.1/',
          'https://192.168.1.1/',
          'https://10.0.0.1/admin',
          'https://[::1]/',
          'https://localhost/',
          'https://relay.localhost/',
          'https://printer.local/',
          'https://service.internal/',
          'https://user@example.com/',
          'https://user:secret@example.com/path',
          'https://example.com:8443/custom-port',
          'https://example.com/bad\nheader',
          'https://example.com/bad space',
          'https://example.com/\\backslash',
          'https://example.com/${'a' * 2048}',
        ];

        for (final String? bad in rejectedInputs) {
          expect(
            ExternalLinkLauncher.sanitizeExternalHttpsUrl(bad),
            isNull,
            reason: 'Expected fail-closed rejection for: $bad',
          );
        }

        // Blocked private community hosts are rejected fail-closed.
        expect(
          ExternalLinkLauncher.sanitizeExternalHttpsUrl(
            'https://relay.kijiji.example/secret',
            blockedHosts: const <String>{'relay.kijiji.example'},
          ),
          isNull,
        );
      },
    );

    test(
      'ExternalLinkLauncher.openHttpsUrl invokes override ONLY for sanitized HTTPS URLs',
      () async {
        final List<String> launched = <String>[];
        ExternalLinkLauncher.testLauncherOverride = (String url) async {
          launched.add(url);
          return true;
        };

        final bool okValid = await ExternalLinkLauncher.openHttpsUrl(
          'https://bitcoin.org/en/',
        );
        expect(okValid, isTrue);
        expect(launched, equals(<String>['https://bitcoin.org/en/']));

        final bool okBad = await ExternalLinkLauncher.openHttpsUrl(
          'javascript:alert(1)',
        );
        expect(okBad, isFalse);
        expect(launched.length, equals(1));
      },
    );

    testWidgets(
      'Workshop external link confirmation displays host prompt and calls facade.openExternalHttpsUrl',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final List<String> openedUrls = <String>[];
        ExternalLinkLauncher.testLauncherOverride = (String url) async {
          openedUrls.add(url);
          return true;
        };

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_workshop')));
        await tester.pumpAndSettle();

        await tester.scrollUntilVisible(
          find.byKey(const Key('workshop_tool_tile_ext_bitcoin_exchange')),
          180,
          scrollable: find.byType(Scrollable).first,
        );
        await tester.tap(
          find.byKey(const Key('workshop_tool_tile_ext_bitcoin_exchange')),
        );
        await tester.pumpAndSettle();

        expect(
          find.text('Open peachbitcoin.com in your browser?'),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('workshop_external_open_btn')));
        await tester.pumpAndSettle();

        expect(openedUrls, isNotEmpty);
        expect(openedUrls.first, startsWith('https://peachbitcoin.com'));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Classroom PDF & Click-to-Play video wire validated HTTPS URLs through facade.openExternalHttpsUrl',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final List<String> openedUrls = <String>[];
        ExternalLinkLauncher.testLauncherOverride = (String url) async {
          openedUrls.add(url);
          return true;
        };

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        final String validSha = List<String>.filled(64, 'a').join();
        final ClassroomLessonModel lesson = ClassroomLessonModel(
          id: 'lesson_c2_media',
          courseId: 'course_c2',
          title: 'Bitcoin Media & Handout',
          summary: 'Learn offline with safe links.',
          durationLabel: '5 min',
          formatLabel: 'Guide + Video',
          markdownBody:
              '# Lesson Intro\n\nhttps://youtu.be/Gc2en3nHxA4\n\nPractice daily.',
          pdfUrl: 'https://media.kijiji.example/blossom/$validSha',
          pdfTitle: 'Starter Guide.pdf',
          pdfSizeLabel: '180 KB',
          isCompleted: false,
          isDripLocked: false,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: ClassroomLessonSheet(
                facade: facade,
                lesson: lesson,
                allowedBlossomOriginUrl: 'https://media.kijiji.example',
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(
          find.byKey(const Key('classroom_video_preview_Gc2en3nHxA4')),
        );
        await tester.pumpAndSettle();
        expect(
          openedUrls,
          contains(
            'https://www.youtube-nocookie.com/embed/Gc2en3nHxA4?rel=0&modestbranding=1',
          ),
        );

        await tester.scrollUntilVisible(
          find.byKey(const Key('classroom_pdf_open_btn')),
          160,
          scrollable: find.byType(Scrollable).first,
        );
        await tester.tap(find.byKey(const Key('classroom_pdf_open_btn')));
        await tester.pumpAndSettle();
        expect(
          openedUrls,
          contains('https://media.kijiji.example/blossom/$validSha'),
        );
        expect(
          find.byKey(const Key('classroom_pdf_notice')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Sprint C2 / Fase C — Honest Wallet Network Badges & HomeTiles Contract', () {
    testWidgets(
      'WalletTab displays all 3 unmistakable SparkNetworkBadge states (offline_pilot_preview, live_spark_regtest, live_spark_mainnet)',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. offline_pilot_preview -> visible preview badge
        final FakeAppRuntimeFacade previewFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          walletBackendMode: 'offline_pilot_preview',
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: previewFacade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('wallet_backend_mode_pill')),
          findsOneWidget,
        );
        expect(find.text('Preview Wallet (Offline)'), findsOneWidget);

        // 2. live_spark_regtest -> visible regtest badge
        final FakeAppRuntimeFacade regtestFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          walletBackendMode: 'live_spark_regtest',
          bitcoinNetwork: 'regtest',
        );
        await tester.pumpWidget(
          SovereignCommunityApp(
            key: const ValueKey<String>('regtest_app'),
            facade: regtestFacade,
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('wallet_backend_mode_pill')),
          findsOneWidget,
        );
        expect(
          find.text('Spark Regtest — Test Sats (No Value)'),
          findsOneWidget,
        );

        // 3. live_spark_mainnet -> hides network pill on Mainnet for clean UX (`Sprint M` M3)
        final FakeAppRuntimeFacade mainnetFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          walletBackendMode: 'live_spark_mainnet',
          bitcoinNetwork: 'mainnet',
        );
        await tester.pumpWidget(
          SovereignCommunityApp(
            key: const ValueKey<String>('mainnet_app'),
            facade: mainnetFacade,
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('wallet_backend_mode_pill')),
          findsNothing,
        );
        expect(find.text('Bitcoin Mainnet'), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );

    test(
      'HomeTilesSnapshot.fromJson parses optional completed_lessons_count & total_lessons_count',
      () {
        final HomeTilesSnapshot withCounts = HomeTilesSnapshot.fromJson(
          <String, dynamic>{
            'now_unix': 1700000300,
            'completed_lessons_count': 4,
            'total_lessons_count': 7,
            'tiles': const <dynamic>[],
          },
        );
        expect(withCounts.completedLessonsCount, equals(4));
        expect(withCounts.totalLessonsCount, equals(7));

        final HomeTilesSnapshot legacy = HomeTilesSnapshot.fromJson(
          <String, dynamic>{
            'now_unix': 1700000300,
            'tiles': const <dynamic>[],
          },
        );
        expect(legacy.completedLessonsCount, isNull);
        expect(legacy.totalLessonsCount, isNull);
      },
    );
  });

  group('Sprint C2 — Urdu RTL Layout, Multilingual AppStrings & Beta Labels', () {
    test(
      'AppStrings covers all 4 languages (en/fr/sw/ur) with non-empty translations',
      () {
        final List<String> allKeys = AppStrings.keys.toList();
        expect(allKeys.length, greaterThanOrEqualTo(35));
        for (final String key in allKeys) {
          for (final AppLanguage lang in AppLanguage.values) {
            final String value = AppStrings.t(lang, key);
            expect(
              value.trim(),
              isNotEmpty,
              reason: 'Missing translation for ($lang, $key)',
            );
          }
        }
        expect(AppStrings.languagePickerLabel(AppLanguage.en), equals('English'));
        expect(
          AppStrings.languagePickerLabel(AppLanguage.fr),
          equals('Français (Beta)'),
        );
        expect(
          AppStrings.languagePickerLabel(AppLanguage.sw),
          equals('Kiswahili (Beta)'),
        );
        expect(
          AppStrings.languagePickerLabel(AppLanguage.ur),
          equals('اردو (Beta)'),
        );
      },
    );

    testWidgets(
      'Urdu RTL renders AppShell across core tabs and NotificationsScreen with zero layout overflow',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(360, 740);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          initialSettingsPreferences: SettingsPreferencesModel.defaults.copyWith(
            languageCode: 'ur',
          ),
        );

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        final Directionality rootDir = tester.widget<Directionality>(
          find.byKey(const Key('app_root_directionality')),
        );
        expect(rootDir.textDirection, equals(TextDirection.rtl));
        expect(tester.takeException(), isNull);

        for (final String tab in <String>[
          'wallet',
          'townsquare',
          'settings',
          'home',
        ]) {
          await tester.tap(find.byKey(Key('dock_tab_$tab')));
          await tester.pumpAndSettle();
          expect(
            tester.takeException(),
            isNull,
            reason: 'Unexpected overflow on Urdu RTL tab: $tab',
          );
        }

        // Open Settings -> App & About and verify honest (Beta) picker labels!
        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();
        await tester.drag(find.byType(ListView).first, const Offset(0, -400));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_app_about_tile')));
        await tester.pumpAndSettle();

        expect(find.text('English'), findsOneWidget);
        expect(find.text('Français (Beta)'), findsOneWidget);
        expect(find.text('Kiswahili (Beta)'), findsOneWidget);
        expect(find.text('اردو (Beta)'), findsOneWidget);
        expect(tester.takeException(), isNull);

        // Render NotificationsScreen directly under Urdu RTL (both empty & populated)
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: NotificationsScreen(
              language: AppLanguage.ur,
              communityShortName: 'Kilifi',
              notifications: const <AppNotificationItem>[],
              onExploreTownsquare: () {},
              onSelectNotification: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.text(AppStrings.t(AppLanguage.ur, 'all_caught_up')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Sprint C2 — Design P1/P2 Polish (TextTheme, Connections, Copy, Touch Targets)', () {
    test('buildKijijiTheme populates explicit TextTheme with Kijiji inks', () {
      final ThemeData theme = buildKijijiTheme();
      final TextTheme tt = theme.textTheme;
      expect(tt.headlineMedium?.color, equals(KijijiTokens.inkPrimary));
      expect(tt.titleLarge?.color, equals(KijijiTokens.inkPrimary));
      expect(tt.titleMedium?.color, equals(KijijiTokens.inkPrimary));
      expect(tt.bodyLarge?.color, equals(KijijiTokens.inkPrimary));
      expect(tt.bodyMedium?.color, equals(KijijiTokens.inkSecondary));
      expect(tt.bodySmall?.color, equals(KijijiTokens.inkMuted));
      expect(tt.labelLarge?.color, equals(KijijiTokens.inkPrimary));
      expect(tt.labelSmall?.color, equals(KijijiTokens.inkMuted));
      expect(tt.bodyLarge?.height, inInclusiveRange(1.25, 1.45));
      expect(tt.bodyMedium?.height, inInclusiveRange(1.25, 1.45));
    });

    testWidgets(
      'Connections uses borderless globe emblem, Settings shows tight profile subtitle & human header hint',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.lockedUnbacked,
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();

        // Human-friendly Settings header hint instead of raw npub1...
        expect(find.text('Tap to view ID'), findsOneWidget);
        expect(find.textContaining('npub1'), findsNothing);

        // Tightened 1-line Profile subtitle
        expect(find.text('Name, bio, photo & shop profile'), findsOneWidget);

        // Primary backup button satisfies >= 44dp touch target
        final Size quizBtnSize = tester.getSize(
          find.byKey(const Key('open_backup_quiz_btn')),
        );
        expect(quizBtnSize.height, greaterThanOrEqualTo(44.0));

        // Connections sheet uses borderless StiftIconId.globe emblem (no duplicate welcome_village sticker!)
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: CommunityRelaysPage(
              facade: facade,
              onCommunityChanged: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('connections_community_emblem')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Sprint C2 — Static Governance (Zero Icons.* / Zero DAG-03 Violations)', () {
    test(
      'All lib/presentation/** files have ZERO Icons.*/CupertinoIcons.* and ZERO DAG-03 forbidden imports',
      () {
        final Directory presDir = Directory('lib/presentation');
        expect(presDir.existsSync(), isTrue);

        final RegExp forbiddenIcons = RegExp(r'\b(Icons|CupertinoIcons)\.');
        final RegExp forbiddenDag03 = RegExp(
          r'''import\s+['"](dart:ffi|dart:io|\.\./\.\./core/security/|\.\./core/security/|[^'"]*rust_ffi_runtime_facade\.dart)''',
        );

        final List<File> dartFiles = presDir
            .listSync(recursive: true)
            .whereType<File>()
            .where((File f) => f.path.endsWith('.dart'))
            .toList();
        expect(dartFiles, isNotEmpty);

        for (final File file in dartFiles) {
          final List<String> lines = file.readAsLinesSync();
          for (int i = 0; i < lines.length; i++) {
            final String trimmed = lines[i].trimLeft();
            if (trimmed.startsWith('//')) continue;
            expect(
              forbiddenIcons.hasMatch(trimmed),
              isFalse,
              reason: 'Forbidden Material/Cupertino icon in ${file.path}:${i + 1}',
            );
            expect(
              forbiddenDag03.hasMatch(trimmed),
              isFalse,
              reason: 'DAG-03 forbidden import in ${file.path}:${i + 1}',
            );
          }
        }
      },
    );
  });

  group('Sprint C Remediation — CR-SC-01, SEC-SC-02, CR-SC-02 & SEC-SC-04', () {
    const MethodChannel classroomMediaChannel =
        MethodChannel('org.kijiji.community/classroom_media');
    const String origin = 'https://media.kijiji.example';
    final String sha64 = List<String>.filled(64, 'c').join();
    final String pinnedAudioUrl = '$origin/blossom/$sha64';

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(classroomMediaChannel, null);
    });

    testWidgets(
      'CR-SC-01 + SEC-SC-02: pause-during-prepare returning playing:false keeps isPlaying false and play passes allowedOrigin + pinned /blossom/<64hex> URL',
      (WidgetTester tester) async {
        final List<MethodCall> calls = <MethodCall>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(classroomMediaChannel, (
          MethodCall call,
        ) async {
          calls.add(call);
          if (call.method == 'play') {
            return <String, Object>{
              'playing': false,
              'durationMs': 60000,
              'positionMs': 0,
            };
          }
          if (call.method == 'stop') {
            return true;
          }
          return null;
        });

        final LessonAudioPlayer player = LessonAudioPlayer(
          audioUrl: pinnedAudioUrl,
          allowedBlossomOriginUrl: origin,
          durationLabel: '01:00',
        );
        addTearDown(player.dispose);

        await player.play();
        await tester.pump(const Duration(milliseconds: 600));

        expect(player.isPlaying.value, isFalse);
        expect(player.duration.value, equals(const Duration(milliseconds: 60000)));
        final MethodCall playCall = calls.firstWhere(
          (MethodCall c) => c.method == 'play',
        );
        final Map<Object?, Object?> args =
            playCall.arguments as Map<Object?, Object?>;
        expect(args['url'], equals(pinnedAudioUrl));
        expect(args['allowedOrigin'], equals(origin));
        expect(
          calls.where((MethodCall c) => c.method == 'getPositionMs'),
          isEmpty,
        );
      },
    );

    testWidgets(
      'CR-SC-01: superseded play (PLAY_SUPERSEDED) on rapid double-tap never clobbers active playback or emits onError',
      (WidgetTester tester) async {
        int playCount = 0;
        final Completer<Object?> firstPlayCompleter = Completer<Object?>();

        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(classroomMediaChannel, (
          MethodCall call,
        ) async {
          if (call.method == 'play') {
            playCount++;
            if (playCount == 1) {
              return firstPlayCompleter.future;
            }
            return <String, Object>{
              'playing': true,
              'durationMs': 60000,
              'positionMs': 0,
            };
          }
          if (call.method == 'getPositionMs') {
            return 250;
          }
          if (call.method == 'stop' || call.method == 'pause') {
            return true;
          }
          return null;
        });

        final LessonAudioPlayer player = LessonAudioPlayer(
          audioUrl: pinnedAudioUrl,
          allowedBlossomOriginUrl: origin,
          durationLabel: '01:00',
        );
        addTearDown(player.dispose);

        // Rapid double-tap: 1st play still preparing, 2nd play succeeds immediately.
        final Future<void> firstFuture = player.play();
        final Future<void> secondFuture = player.play();
        await secondFuture;

        expect(player.isPlaying.value, isTrue);
        expect(player.statusNote.value, equals('Pinned community audio'));

        // Stale 1st play now fails with PLAY_SUPERSEDED -> MUST be ignored cleanly.
        firstPlayCompleter.completeError(
          PlatformException(
            code: 'PLAY_SUPERSEDED',
            message: 'Replaced by a newer playback request.',
          ),
        );
        await firstFuture;
        await tester.pump();

        expect(player.isPlaying.value, isTrue);
        expect(player.statusNote.value, equals('Pinned community audio'));
      },
    );

    testWidgets(
      'CR-SC-01: track completion stops position polling and sets isPlaying false',
      (WidgetTester tester) async {
        int pollCount = 0;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(classroomMediaChannel, (
          MethodCall call,
        ) async {
          if (call.method == 'play') {
            return <String, Object>{
              'playing': true,
              'durationMs': 1000,
              'positionMs': 0,
            };
          }
          if (call.method == 'getPositionMs') {
            pollCount++;
            return pollCount == 1 ? 500 : 1000;
          }
          if (call.method == 'stop') {
            return true;
          }
          return null;
        });

        final LessonAudioPlayer player = LessonAudioPlayer(
          audioUrl: pinnedAudioUrl,
          allowedBlossomOriginUrl: origin,
          durationLabel: '00:01',
        );
        addTearDown(player.dispose);

        await player.play();
        expect(player.isPlaying.value, isTrue);

        // First poll -> 500ms (still playing)
        await tester.pump(const Duration(milliseconds: 550));
        expect(pollCount, equals(1));
        expect(player.isPlaying.value, isTrue);
        expect(player.position.value, equals(const Duration(milliseconds: 500)));

        // Second poll -> 1000ms == duration -> completes & stops timer
        await tester.pump(const Duration(milliseconds: 550));
        expect(pollCount, equals(2));
        expect(player.isPlaying.value, isFalse);
        expect(
          player.position.value,
          equals(const Duration(milliseconds: 1000)),
        );

        // Further time elapses -> zero additional polls!
        await tester.pump(const Duration(milliseconds: 1500));
        expect(pollCount, equals(2));
      },
    );

    test(
      'CR-SC-02: switching to Community B with 0 courses clears cached home lesson counts (4/7 -> 0/0)',
      () {
        // 1. FakeAppRuntimeFacade community switch clears community-scoped courses (4/7 -> 0/0)
        final List<ClassroomLessonModel> sevenLessons =
            List<ClassroomLessonModel>.generate(
          7,
          (int i) => ClassroomLessonModel(
            id: 'comm_a_lesson_$i',
            courseId: 'comm_a_course',
            title: 'Lesson ${i + 1}',
            summary: 'Summary ${i + 1}',
            durationLabel: '3 min',
            formatLabel: 'Guide',
            markdownBody: 'Body ${i + 1}',
            isCompleted: i < 4,
            isDripLocked: false,
          ),
          growable: false,
        );
        final FakeAppRuntimeFacade fakeFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          initialCourses: <ClassroomCourseModel>[
            ClassroomCourseModel(
              id: 'comm_a_course',
              title: 'Community A Course',
              description: 'Course in Community A',
              allowedRoles: const <String>['neighbor', 'verified_merchant'],
              lessons: sevenLessons,
            ),
          ],
        );
        final HomeSnapshot beforeSwitch = fakeFacade.loadHomeSnapshot();
        expect(beforeSwitch.completedLessons, equals(4));
        expect(beforeSwitch.totalLessons, equals(7));

        final CommunityOperationResult joinB =
            fakeFacade.joinCommunityWithInvite(
          relayUrl: 'wss://kilifi.circular.example',
          inviteCode: 'KIJIJI-KILIFI-2026',
        );
        expect(joinB.success, isTrue, reason: joinB.message);
        final CommunityOperationResult switchB =
            fakeFacade.switchActiveCommunity(joinB.community!.id);
        expect(switchB.success, isTrue, reason: switchB.message);

        final HomeSnapshot afterSwitch = fakeFacade.loadHomeSnapshot();
        expect(afterSwitch.completedLessons, equals(0));
        expect(afterSwitch.totalLessons, equals(0));
        final HomeTilesSnapshot tilesAfter = fakeFacade.loadHomeTiles();
        expect(tilesAfter.completedLessonsCount, equals(0));
        expect(tilesAfter.totalLessonsCount, equals(0));

        // 2. RustFfiRuntimeFacade: clearCommunityScopedCaches clears cached home counts
        //    and live loadHomeSnapshot() with 0 Rust courses returns 0/0 (never stale 4/7).
        final RustFfiRuntimeFacade rustFacade =
            RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700502000,
        );
        addTearDown(rustFacade.dispose);
        rustFacade.setLiveNetworkEnabledForTest(true);

        rustFacade.seedCachedHomeLessonCountsForTest(completed: 4, total: 7);
        expect(
          rustFacade.cachedHomeLessonCountsForTest,
          equals((completed: 4, total: 7)),
        );

        // Even before cache reset, empty live overview returns explicit 0/0!
        final HomeSnapshot liveEmptySnap = rustFacade.loadHomeSnapshot();
        expect(liveEmptySnap.completedLessons, equals(0));
        expect(liveEmptySnap.totalLessons, equals(0));

        // clearCommunityScopedCaches explicitly nulls cached counts (`CR-SC-02`)
        rustFacade.clearCommunityScopedCachesForTest();
        expect(
          rustFacade.cachedHomeLessonCountsForTest,
          equals((completed: null, total: null)),
        );
      },
    );
  });
}
