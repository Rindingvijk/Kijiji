/// Sprint I-1C — Mobile Flutter Townsquare Flat Cream Collapsed Chrome Tests (`ADR-0006` §16.5).
///
/// Deterministically verifies:
/// 1. At `collapse == 0.0` (Townsquare Local & International): dark Espresso backdrop & header
///    (`KijijiTokens.surfaceEspresso`), `sheetTopRadius` (`28.0`) rounded corners, and light
///    status-bar icons (`Brightness.light` / iOS `Brightness.dark`).
/// 2. At `collapse == 1.0` (after scrolling down): outer chrome & status-bar backdrop smoothly
///    reach exact `KijijiTokens.surfacePaper` cream, content sheet `ClipRRect.borderRadius`
///    flattens completely to `BorderRadius.zero` (ZERO rounded corners!),
///    `AnnotatedRegion<SystemUiOverlayStyle>` flips to `statusBarColor: Colors.transparent`,
///    `statusBarIconBrightness: Brightness.dark`, `statusBarBrightness: Brightness.light`, and
///    `SafeArea(bottom: false)` preserves full top status-bar height so posts never clip under
///    the Android clock/battery icons.
/// 3. Scrolling back up restores full Espresso header, `sheetTopRadius` (`28.0`), and light
///    status-bar icons cleanly (both wrapped with MediaQuery top inset AND root-mounted
///    `SovereignCommunityApp` matching `main.dart`).
/// 4. Non-collapsible views (Townsquare Chats & Sun Gold Shop Wallet) remain unaffected,
///    preserving dark status-bar icons on Sun Gold Shop Wallet.

import 'package:flutter/services.dart' show SystemUiOverlayStyle;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/theme.dart';

FakeAppRuntimeFacade _buildTownsquareFacade({bool hasShopVault = false}) {
  final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
    walletBackupState: WalletBackupState.active,
    activeMemberRoles: const <String>['neighbor'],
    isMerchantOrStaff: hasShopVault,
    hasShopVault: hasShopVault,
  );
  for (int i = 0; i < 16; i++) {
    facade.publishTownsquarePost(
      scope: TownsquareScope.community,
      postKind: TownsquarePostKind.note,
      content:
          'Kimbo Townsquare local story #$i verifying smooth flat cream collapsed chrome and status-bar contrast.',
    );
    facade.publishTownsquarePost(
      scope: TownsquareScope.international,
      postKind: TownsquarePostKind.note,
      content:
          'International Nostr circular economy note #$i verifying flat cream collapsed chrome across both scopes.',
    );
  }
  return facade;
}

void main() {
  group('Sprint I-1C Townsquare Flat Cream Collapsed Chrome (ADR-0006 §16.5)', () {
    testWidgets(
      'Local & International collapse smoothly from Espresso+28px+light icons to Paper+0px+dark icons with SafeArea intact, and restore on scroll-up',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = _buildTownsquareFacade();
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

        // Navigate to Tab 4 (Townsquare — Local)
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();

        final Finder backdropFinder =
            find.byKey(const Key('app_shell_chrome_backdrop'));
        final Finder headerFinder =
            find.byKey(const Key('espresso_master_header'));
        final Finder slidingSurfaceFinder =
            find.byKey(const Key('espresso_header_sliding_surface'));
        final Finder sheetClipFinder =
            find.byKey(const Key('app_shell_content_sheet_clip'));
        final Finder overlayRegionFinder =
            find.byKey(const Key('app_shell_system_ui_overlay_region'));

        // 1. Expanded state (`collapse == 0.0`)
        expect(
          tester.widget<ColoredBox>(backdropFinder).color,
          equals(KijijiTokens.surfaceEspresso),
        );
        expect(
          tester.widget<ColoredBox>(headerFinder).color,
          equals(KijijiTokens.surfaceEspresso),
        );
        expect(
          tester.widget<ColoredBox>(slidingSurfaceFinder).color,
          equals(KijijiTokens.surfaceEspresso),
        );
        expect(
          tester.widget<ClipRRect>(sheetClipFinder).borderRadius,
          equals(
            const BorderRadius.vertical(
              top: Radius.circular(KijijiTokens.sheetTopRadius),
            ),
          ),
        );
        final SystemUiOverlayStyle expandedOverlay =
            tester.widget<AnnotatedRegion<SystemUiOverlayStyle>>(
              overlayRegionFinder,
            ).value;
        expect(expandedOverlay.statusBarColor, equals(Colors.transparent));
        expect(
          expandedOverlay.statusBarIconBrightness,
          equals(Brightness.light),
        );
        expect(expandedOverlay.statusBarBrightness, equals(Brightness.dark));

        final double expandedHeaderHeight = tester.getSize(headerFinder).height;
        expect(expandedHeaderHeight, greaterThan(statusBarTop + 100.0));

        // 1b. Mid-collapse gesture -> smoothly interpolates chrome color & sheet top radius
        //     while keeping sliding headerBody painted with base Espresso color!
        final Finder localListFinder = find.byType(ListView).first;
        final TestGesture midGesture = await tester.startGesture(
          tester.getCenter(localListFinder),
        );
        await midGesture.moveBy(const Offset(0, -85));
        await tester.pump();
        final BorderRadiusGeometry? midRadius =
            tester.widget<ClipRRect>(sheetClipFinder).borderRadius;
        expect(midRadius, isA<BorderRadius>());
        final double midTopLeft = (midRadius! as BorderRadius).topLeft.x;
        expect(midTopLeft, greaterThan(0.0));
        expect(midTopLeft, lessThan(KijijiTokens.sheetTopRadius));
        expect(
          tester.widget<ColoredBox>(backdropFinder).color,
          isNot(equals(KijijiTokens.surfaceEspresso)),
        );
        expect(
          tester.widget<ColoredBox>(backdropFinder).color,
          isNot(equals(KijijiTokens.surfacePaper)),
        );
        expect(
          tester.widget<ColoredBox>(slidingSurfaceFinder).color,
          equals(KijijiTokens.surfaceEspresso),
        );
        await midGesture.moveBy(const Offset(0, -280));
        await midGesture.up();
        await tester.pumpAndSettle();

        // 2. Fully collapsed (`collapse == 1.0`)
        expect(
          tester.widget<ColoredBox>(backdropFinder).color,
          equals(KijijiTokens.surfacePaper),
        );
        expect(
          tester.widget<ColoredBox>(headerFinder).color,
          equals(KijijiTokens.surfacePaper),
        );
        expect(
          tester.widget<ClipRRect>(sheetClipFinder).borderRadius,
          equals(BorderRadius.zero),
        );
        final SystemUiOverlayStyle collapsedOverlay =
            tester.widget<AnnotatedRegion<SystemUiOverlayStyle>>(
              overlayRegionFinder,
            ).value;
        expect(collapsedOverlay.statusBarColor, equals(Colors.transparent));
        expect(
          collapsedOverlay.statusBarIconBrightness,
          equals(Brightness.dark),
        );
        expect(collapsedOverlay.statusBarBrightness, equals(Brightness.light));

        // SafeArea top padding stays intact so posts NEVER clip under status bar icons!
        expect(
          tester.getSize(headerFinder).height,
          closeTo(statusBarTop, 1.0),
        );
        expect(
          tester.getTopLeft(sheetClipFinder).dy,
          closeTo(statusBarTop, 1.0),
        );

        // 3. Scroll back up -> restores Espresso header, 28px rounded corners, and light icons!
        await tester.drag(localListFinder, const Offset(0, 260));
        await tester.pumpAndSettle();

        expect(
          tester.widget<ColoredBox>(backdropFinder).color,
          equals(KijijiTokens.surfaceEspresso),
        );
        expect(
          tester.widget<ColoredBox>(headerFinder).color,
          equals(KijijiTokens.surfaceEspresso),
        );
        expect(
          tester.widget<ClipRRect>(sheetClipFinder).borderRadius,
          equals(
            const BorderRadius.vertical(
              top: Radius.circular(KijijiTokens.sheetTopRadius),
            ),
          ),
        );
        final SystemUiOverlayStyle restoredOverlay =
            tester.widget<AnnotatedRegion<SystemUiOverlayStyle>>(
              overlayRegionFinder,
            ).value;
        expect(
          restoredOverlay.statusBarIconBrightness,
          equals(Brightness.light),
        );
        expect(restoredOverlay.statusBarBrightness, equals(Brightness.dark));
        expect(
          tester.getSize(headerFinder).height,
          closeTo(expandedHeaderHeight, 2.0),
        );

        // 4. International scope collapses identically to flat cream + dark status-bar icons
        await tester.tap(find.byKey(const Key('townsquare_scope_international')));
        await tester.pumpAndSettle();
        await tester.drag(find.byType(ListView).first, const Offset(0, -360));
        await tester.pumpAndSettle();

        expect(
          tester.widget<ColoredBox>(backdropFinder).color,
          equals(KijijiTokens.surfacePaper),
        );
        expect(
          tester.widget<ColoredBox>(headerFinder).color,
          equals(KijijiTokens.surfacePaper),
        );
        expect(
          tester.widget<ClipRRect>(sheetClipFinder).borderRadius,
          equals(BorderRadius.zero),
        );
        expect(
          tester
              .widget<AnnotatedRegion<SystemUiOverlayStyle>>(
                overlayRegionFinder,
              )
              .value
              .statusBarIconBrightness,
          equals(Brightness.dark),
        );
        expect(
          tester.getSize(headerFinder).height,
          closeTo(statusBarTop, 1.0),
        );

        // 5. Townsquare Chats is NOT collapsible -> keeps Espresso + 28px rounded corners + light icons
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_dms_btn')));
        await tester.pumpAndSettle();
        expect(
          tester.widget<ColoredBox>(backdropFinder).color,
          equals(KijijiTokens.surfaceEspresso),
        );
        expect(
          tester.widget<ClipRRect>(sheetClipFinder).borderRadius,
          equals(
            const BorderRadius.vertical(
              top: Radius.circular(KijijiTokens.sheetTopRadius),
            ),
          ),
        );
        expect(
          tester
              .widget<AnnotatedRegion<SystemUiOverlayStyle>>(
                overlayRegionFinder,
              )
              .value
              .statusBarIconBrightness,
          equals(Brightness.light),
        );

        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Root-mounted SovereignCommunityApp (without outer MediaQuery) collapses cleanly & preserves Shop Wallet dark status-bar icons',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = _buildTownsquareFacade(
          hasShopVault: true,
        );
        facade.setActiveWalletSlot(ProfileSlot.shop);

        // Mount SovereignCommunityApp DIRECTLY as root (identical to main.dart)
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        final Finder backdropFinder =
            find.byKey(const Key('app_shell_chrome_backdrop'));
        final Finder headerFinder =
            find.byKey(const Key('espresso_master_header'));
        final Finder sheetClipFinder =
            find.byKey(const Key('app_shell_content_sheet_clip'));
        final Finder overlayRegionFinder =
            find.byKey(const Key('app_shell_system_ui_overlay_region'));

        // 1. Wallet tab with Sun Gold Shop Wallet keeps Sun Gold + 28px + dark status-bar icons
        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();
        expect(
          tester.widget<ColoredBox>(backdropFinder).color,
          equals(KijijiTokens.surfaceSunGold),
        );
        expect(
          tester.widget<ColoredBox>(headerFinder).color,
          equals(KijijiTokens.surfaceSunGold),
        );
        expect(
          tester.widget<ClipRRect>(sheetClipFinder).borderRadius,
          equals(
            const BorderRadius.vertical(
              top: Radius.circular(KijijiTokens.sheetTopRadius),
            ),
          ),
        );
        final SystemUiOverlayStyle shopOverlay =
            tester.widget<AnnotatedRegion<SystemUiOverlayStyle>>(
              overlayRegionFinder,
            ).value;
        expect(shopOverlay.statusBarColor, equals(Colors.transparent));
        expect(shopOverlay.statusBarIconBrightness, equals(Brightness.dark));
        expect(shopOverlay.statusBarBrightness, equals(Brightness.light));

        // 2. Townsquare on root-mounted app collapses to flat cream and restores smoothly
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        expect(
          tester.widget<ColoredBox>(backdropFinder).color,
          equals(KijijiTokens.surfaceEspresso),
        );
        expect(
          tester.widget<ClipRRect>(sheetClipFinder).borderRadius,
          equals(
            const BorderRadius.vertical(
              top: Radius.circular(KijijiTokens.sheetTopRadius),
            ),
          ),
        );

        final Finder listFinder = find.byType(ListView).first;
        await tester.drag(listFinder, const Offset(0, -360));
        await tester.pumpAndSettle();

        expect(
          tester.widget<ColoredBox>(backdropFinder).color,
          equals(KijijiTokens.surfacePaper),
        );
        expect(
          tester.widget<ColoredBox>(headerFinder).color,
          equals(KijijiTokens.surfacePaper),
        );
        expect(
          tester.widget<ClipRRect>(sheetClipFinder).borderRadius,
          equals(BorderRadius.zero),
        );
        expect(
          tester
              .widget<AnnotatedRegion<SystemUiOverlayStyle>>(
                overlayRegionFinder,
              )
              .value
              .statusBarIconBrightness,
          equals(Brightness.dark),
        );

        // Scroll back up -> restores Espresso + 28px + light status-bar icons
        await tester.drag(listFinder, const Offset(0, 260));
        await tester.pumpAndSettle();

        expect(
          tester.widget<ColoredBox>(backdropFinder).color,
          equals(KijijiTokens.surfaceEspresso),
        );
        expect(
          tester.widget<ClipRRect>(sheetClipFinder).borderRadius,
          equals(
            const BorderRadius.vertical(
              top: Radius.circular(KijijiTokens.sheetTopRadius),
            ),
          ),
        );
        expect(
          tester
              .widget<AnnotatedRegion<SystemUiOverlayStyle>>(
                overlayRegionFinder,
              )
              .value
              .statusBarIconBrightness,
          equals(Brightness.light),
        );

        expect(tester.takeException(), isNull);
      },
    );
  });
}
