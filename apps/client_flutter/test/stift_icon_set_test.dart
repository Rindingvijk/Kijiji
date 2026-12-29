/// Verification suite for Step 1 — Canonical Kijiji Hand-Drawn Stift Icon Set
/// (`docs/design/DESIGN.md` §1.B + `design/icons/svg-stift/*.svg`).

import 'dart:io' show Directory, File, FileSystemEntity;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/master_chrome.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

void main() {
  group('Canonical Kijiji Stift Icon Set (Zero-Dependency Registry)', () {
    test('All 220 canonical stift icons decode cleanly inside 48x48 bounds and round-trip by svgName', () {
      expect(StiftIconId.values.length, greaterThanOrEqualTo(220));
      expect(StiftIconId.fromSvgName('kijiji-k'), StiftIconId.kijijiK);
      expect(StiftIconId.fromSvgName('ostrich'), StiftIconId.ostrich);
      expect(StiftIconId.fromSvgName('ostrich-head'), StiftIconId.ostrichHead);
      expect(
        StiftIconId.fromSvgName('ostrich-running'),
        StiftIconId.ostrichRunning,
      );

      final Set<String> seenSvgNames = <String>{};
      for (final StiftIconId id in StiftIconId.values) {
        expect(
          seenSvgNames.add(id.svgName),
          isTrue,
          reason: 'Duplicate svgName "${id.svgName}" in StiftIconId',
        );
        expect(StiftIconId.fromSvgName(id.svgName), equals(id));

        final Path path = KijijiStiftIcon.resolvePath(id);
        final Rect bounds = path.getBounds();
        expect(
          bounds.isEmpty,
          isFalse,
          reason: 'Decoded path for ${id.svgName} must not be empty',
        );
        expect(bounds.left, greaterThanOrEqualTo(-1.0));
        expect(bounds.top, greaterThanOrEqualTo(-1.0));
        expect(bounds.right, lessThanOrEqualTo(49.0));
        expect(bounds.bottom, lessThanOrEqualTo(49.0));

        final List<Path> layers = KijijiStiftIcon.resolveLayerPaths(id);
        expect(
          layers,
          isNotEmpty,
          reason: 'Decoded layer paths for ${id.svgName} must not be empty',
        );
      }

      // Regression guard: multi-<path> icons (like bolt with corner caps) stay separate layers
      // so PathFillType.nonZero never punches transparent holes at stroke intersections!
      final List<Path> boltLayers =
          KijijiStiftIcon.resolveLayerPaths(StiftIconId.bolt);
      expect(boltLayers.length, greaterThanOrEqualTo(2));
      for (final Path layer in boltLayers) {
        expect(layer.getBounds().isEmpty, isFalse);
      }
    });

    testWidgets(
      'Regression guard: tight Container/SizedBox never stretches KijijiStiftIcon CustomPaint past explicit size',
      (WidgetTester tester) async {
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: Column(
                children: <Widget>[
                  Container(
                    key: const Key('tight_bolt_box'),
                    width: 36,
                    height: 36,
                    color: KijijiTokens.surfacePaper,
                    child: const KijijiStiftIcon(
                      StiftIconId.bolt,
                      size: 19,
                      color: KijijiTokens.accentBitcoin,
                    ),
                  ),
                  const SizedBox(
                    key: Key('tight_swap_box'),
                    width: 44,
                    height: 44,
                    child: KijijiStiftIcon(
                      StiftIconId.swap,
                      size: 20,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                  ),
                ],
              ),
            ),
          ),
        );

        final Size boltPaintSize = tester.getSize(
          find.descendant(
            of: find.byKey(const Key('tight_bolt_box')),
            matching: find.byType(CustomPaint),
          ),
        );
        expect(boltPaintSize, equals(const Size(19, 19)));

        final Size swapPaintSize = tester.getSize(
          find.descendant(
            of: find.byKey(const Key('tight_swap_box')),
            matching: find.byType(CustomPaint),
          ),
        );
        expect(swapPaintSize, equals(const Size(20, 20)));
        expect(tester.takeException(), isNull);
      },
    );

    test('7-Tab Dock & 5 Weather conditions map strictly to DESIGN.md stift icons', () {
      expect(tabStiftIconFor(AppTab.home), StiftIconId.house);
      expect(tabStiftIconFor(AppTab.market), StiftIconId.marketStall);
      expect(tabStiftIconFor(AppTab.classroom), StiftIconId.graduationCap);
      expect(tabStiftIconFor(AppTab.townsquare), StiftIconId.kijijiK);
      expect(tabStiftIconFor(AppTab.workshop), kWorkshopTabStiftIcon);
      expect(kWorkshopTabStiftIcon, StiftIconId.wrench);
      expect(tabStiftIconFor(AppTab.wallet), StiftIconId.bitcoin);
      expect(tabStiftIconFor(AppTab.settings), StiftIconId.gear);

      expect(weatherStiftIconForCode('sunny'), StiftIconId.sun);
      expect(weatherStiftIconForCode('cloudy'), StiftIconId.cloud);
      expect(weatherStiftIconForCode('rainy'), StiftIconId.rain);
      expect(weatherStiftIconForCode('storm'), StiftIconId.storm);
      expect(weatherStiftIconForCode('clear_night'), StiftIconId.moon);
    });

    testWidgets('KijijiStiftIcon inherits IconTheme and honors explicit color/size/semantics', (WidgetTester tester) async {
      await tester.pumpWidget(
        const MaterialApp(
          home: Scaffold(
            body: Column(
              children: <Widget>[
                IconTheme(
                  data: IconThemeData(
                    color: KijijiTokens.accentBitcoin,
                    size: 28,
                  ),
                  child: KijijiStiftIcon(
                    StiftIconId.bitcoin,
                    key: Key('inherited_icon'),
                  ),
                ),
                KijijiStiftIcon(
                  StiftIconId.padlock,
                  key: Key('explicit_icon'),
                  size: 32,
                  color: KijijiTokens.surfaceEspresso,
                  semanticLabel: 'Locked vault',
                ),
              ],
            ),
          ),
        ),
      );

      final Size inheritedSize =
          tester.getSize(find.byKey(const Key('inherited_icon')));
      expect(inheritedSize, const Size(28, 28));

      final Size explicitSize =
          tester.getSize(find.byKey(const Key('explicit_icon')));
      expect(explicitSize, const Size(32, 32));

      expect(find.bySemanticsLabel('Locked vault'), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    testWidgets('Master Shell dock renders all 7 stift icons with #1E1512 on #F7931A active medallion (never white)', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        SovereignCommunityApp(facade: FakeAppRuntimeFacade()),
      );
      await tester.pumpAndSettle();

      for (final AppTab tab in AppTab.values) {
        await tester.tap(find.byKey(Key('dock_tab_${tab.name}')));
        await tester.pumpAndSettle();

        final Finder medallionFinder =
            find.byKey(Key('dock_active_medallion_${tab.name}'));
        expect(medallionFinder, findsOneWidget);
        final KijijiStiftIcon activeIcon = tester.widget<KijijiStiftIcon>(
          find.descendant(
            of: medallionFinder,
            matching: find.byType(KijijiStiftIcon),
          ),
        );
        expect(activeIcon.icon, tabStiftIconFor(tab));
        expect(activeIcon.color, KijijiTokens.surfaceEspresso);
        expect(activeIcon.color, isNot(Colors.white));
        // P1-6: On >=360dp, showDockLabels defaults true (22.0 active medallion icon; 26.0 when icon-only)
        expect(activeIcon.size, 22.0);
      }

      // Header bell uses canonical StiftIconId.bell
      final KijijiStiftIcon bellIcon = tester.widget<KijijiStiftIcon>(
        find.descendant(
          of: find.byKey(const Key('header_notifications_btn')),
          matching: find.byType(KijijiStiftIcon),
        ),
      );
      expect(bellIcon.icon, StiftIconId.bell);
    });

    test('Static presentation-layer guard: zero Material Icons.* or legacy HandsawIcon/RainCloudIcon remain in lib/presentation/**', () {
      final Directory presentationDir = Directory('lib/presentation');
      expect(presentationDir.existsSync(), isTrue);

      final RegExp legacyPattern = RegExp(
        r'\b(Icons\.[a-zA-Z0-9_]+|CupertinoIcons\.[a-zA-Z0-9_]+|HandsawIcon|RainCloudIcon)\b',
      );
      final List<String> violations = <String>[];

      for (final FileSystemEntity entity
          in presentationDir.listSync(recursive: true)) {
        if (entity is! File || !entity.path.endsWith('.dart')) {
          continue;
        }
        final List<String> lines = entity.readAsLinesSync();
        for (int i = 0; i < lines.length; i++) {
          final String trimmed = lines[i].trimLeft();
          if (trimmed.startsWith('//')) {
            continue;
          }
          final RegExpMatch? match = legacyPattern.firstMatch(lines[i]);
          if (match != null) {
            violations.add('${entity.path}:${i + 1}: ${match.group(0)}');
          }
        }
      }

      expect(
        violations,
        isEmpty,
        reason: 'Legacy icons found in lib/presentation/**: $violations',
      );
    });
  });
}
