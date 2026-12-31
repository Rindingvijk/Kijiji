import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/main.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/bitcoin_amount_sheet.dart';
import 'package:project_communty_app/presentation/screens/customer_pos_display_screen.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/master_chrome.dart';
import 'package:project_communty_app/presentation/widgets/rounded_sheet.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

Uint8List _u32Be(int v) {
  final Uint8List out = Uint8List(4);
  ByteData.sublistView(out).setUint32(0, v, Endian.big);
  return out;
}

Uint8List _u32Le(int v) {
  final Uint8List out = Uint8List(4);
  ByteData.sublistView(out).setUint32(0, v, Endian.little);
  return out;
}

Uint8List _jpegSeg(int marker, List<int> payload) {
  final int segLen = payload.length + 2;
  return Uint8List.fromList(<int>[
    0xFF,
    marker,
    (segLen >> 8) & 0xFF,
    segLen & 0xFF,
    ...payload,
  ]);
}

Uint8List _pngChunk(String type, List<int> data) {
  return Uint8List.fromList(<int>[
    ..._u32Be(data.length),
    ...type.codeUnits,
    ...data,
    0x00,
    0x00,
    0x00,
    0x00,
  ]);
}

Uint8List _webpChunk(String fourCc, List<int> data) {
  return Uint8List.fromList(<int>[
    ...fourCc.codeUnits,
    ..._u32Le(data.length),
    ...data,
    if (data.length.isOdd) 0x00,
  ]);
}

Uint8List _buildWebp(List<Uint8List> chunks, {List<int> trailing = const <int>[]}) {
  final BytesBuilder body = BytesBuilder(copy: true);
  for (final Uint8List c in chunks) {
    body.add(c);
  }
  final Uint8List chunkBytes = body.takeBytes();
  final int riffSize = 4 + chunkBytes.length;
  return Uint8List.fromList(<int>[
    ...'RIFF'.codeUnits,
    ..._u32Le(riffSize),
    ...'WEBP'.codeUnits,
    ...chunkBytes,
    ...trailing,
  ]);
}

/// Builds a valid 1×1 PNG byte payload with an injected `eXIf` metadata chunk
/// so tests prove real EXIF stripping + live `Image.memory` rendering offline.
Uint8List _buildValid1x1PngWithExif() {
  // Standard minimal valid 1×1 transparent PNG (67 bytes: Sig + IHDR + IDAT + IEND)
  final Uint8List basePng = Uint8List.fromList(<int>[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
    // IHDR (13 bytes)
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
    // Injected synthetic eXIf chunk (len=8: "GPS_FAKE", CRC dummy)
    0x00, 0x00, 0x00, 0x08, 0x65, 0x58, 0x49, 0x66,
    0x47, 0x50, 0x53, 0x5F, 0x46, 0x41, 0x4B, 0x45,
    0x00, 0x00, 0x00, 0x00,
    // IDAT (10 bytes)
    0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54,
    0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05,
    0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4,
    // IEND (0 bytes)
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
    0xAE, 0x42, 0x60, 0x82,
  ]);
  return basePng;
}

void main() {
  const List<String> allSevenTabs = <String>[
    'home',
    'market',
    'classroom',
    'townsquare',
    'workshop',
    'wallet',
    'settings',
  ];

  testWidgets(
      '1. Clean 3-element header across all 7 tabs (zero language menu or lock icon in header; both relocated to Settings)',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade webFacade = FakeAppRuntimeFacade(
      isWebSurface: true,
      walletBackupState: WalletBackupState.active,
    );
    webFacade.pairWebViaNip46(encryptionScheme: 'nip44_v2');

    await tester.pumpWidget(SovereignCommunityApp(facade: webFacade));
    await tester.pumpAndSettle();

    final Finder headerFinder = find.byKey(const Key('espresso_master_header'));

    for (final String tab in allSevenTabs) {
      await tester.tap(find.byKey(Key('dock_tab_$tab')));
      await tester.pumpAndSettle();

      // Strictly 3 elements in top row: weather slot, title, notification bell
      expect(
        find.descendant(
          of: headerFinder,
          matching: find.byKey(const Key('header_weather_slot')),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: headerFinder,
          matching: find.byKey(const Key('header_title')),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: headerFinder,
          matching: find.byKey(const Key('header_notifications_btn')),
        ),
        findsOneWidget,
      );
      // Zero language menu or web lock icon inside header
      expect(
        find.descendant(
          of: headerFinder,
          matching: find.byKey(const Key('language_switcher')),
        ),
        findsNothing,
      );
      expect(
        find.descendant(
          of: headerFinder,
          matching: find.byKey(const Key('lock_and_wipe_web_session')),
        ),
        findsNothing,
      );
    }

    // Both language_switcher (App & About) and lock_and_wipe_web_session (Privacy & Safety) live cleanly in Settings
    await tester.drag(find.byType(ListView).first, const Offset(0, -380));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_app_about_tile')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('language_switcher')), findsOneWidget);
    await tester.ensureVisible(find.byKey(const Key('lang_chip_ur')));
    await tester.tap(find.byKey(const Key('lang_chip_ur')));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<Directionality>(
            find.byKey(const Key('app_root_directionality')),
          )
          .textDirection,
      equals(TextDirection.rtl),
    );
    await tester.tap(find.byKey(const Key('lang_chip_en')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_app_about_close_btn')));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('lock_and_wipe_web_session')),
      180,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.ensureVisible(find.byKey(const Key('lock_and_wipe_web_session')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('lock_and_wipe_web_session')), findsOneWidget);
  });

  testWidgets(
      '2. All 5 weather stift icons (rainy uses StiftIconId.rain, never water_drop_outlined) + 5s temperature reveal & auto-revert',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    // Verify all 5 canonical weather vector widgets
    expect(
      (buildWeatherIconWidget('sunny') as KijijiStiftIcon).icon,
      StiftIconId.sun,
    );
    expect(
      (buildWeatherIconWidget('cloudy') as KijijiStiftIcon).icon,
      StiftIconId.cloud,
    );
    expect(
      (buildWeatherIconWidget('rainy') as KijijiStiftIcon).icon,
      StiftIconId.rain,
    );
    expect(
      (buildWeatherIconWidget('clear_night') as KijijiStiftIcon).icon,
      StiftIconId.moon,
    );
    expect(
      (buildWeatherIconWidget('storm') as KijijiStiftIcon).icon,
      StiftIconId.storm,
    );

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      cityWeatherCode: 'rainy',
      cityTemperatureCelsius: 23,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    // Default rainy shows StiftIconId.rain (never water_drop_outlined)
    expect(
      tester
          .widget<KijijiStiftIcon>(find.byKey(const Key('header_weather_icon')))
          .icon,
      StiftIconId.rain,
    );
    expect(find.byIcon(Icons.water_drop_outlined), findsNothing);
    expect(find.byKey(const Key('header_weather_temp')), findsNothing);

    // Tap weather slot -> reveals 23°C in LTR Directionality
    await tester.tap(find.byKey(const Key('header_weather_btn')));
    await tester.pumpAndSettle();
    final Finder tempFinder = find.byKey(const Key('header_weather_temp'));
    expect(tempFinder, findsOneWidget);
    expect(tester.widget<Text>(tempFinder).data, equals('23°C'));
    final Directionality tempDir = tester.widget<Directionality>(
      find.ancestor(of: tempFinder, matching: find.byType(Directionality)).first,
    );
    expect(tempDir.textDirection, TextDirection.ltr);

    // Automatically reverts to StiftIconId.rain after 5 seconds!
    await tester.pump(const Duration(seconds: 5));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('header_weather_temp')), findsNothing);
    expect(
      tester
          .widget<KijijiStiftIcon>(find.byKey(const Key('header_weather_icon')))
          .icon,
      StiftIconId.rain,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      '3. Full-screen EditProfilePage: zero 4 sticker chips, real EXIF-stripped PNG upload renders live, invalid SVG rejected fail-closed, keyboard-safe Bio & zero BYO jargon',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(() => ProfileImagePicker.testPickerOverride = null);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_profiles_tile')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('edit_profile_page')), findsOneWidget);
    // ZERO hardcoded 4 sticker avatar chips
    expect(find.byKey(const Key('profile_avatar_Portrait')), findsNothing);
    expect(find.byKey(const Key('profile_avatar_Market Stall')), findsNothing);
    expect(
      find.byKey(const Key('profile_avatar_Savings Circle')),
      findsNothing,
    );
    expect(find.byKey(const Key('profile_avatar_Village')), findsNothing);
    expect(find.textContaining('Set BYO'), findsNothing);
    expect(find.textContaining('BYO'), findsNothing);

    // Upload valid PNG with injected eXIf chunk -> strips EXIF & renders live Image.memory!
    final Uint8List pngWithExif = _buildValid1x1PngWithExif();
    expect(String.fromCharCodes(pngWithExif), contains('eXIf'));
    ProfileImagePicker.testPickerOverride = () async => pngWithExif;

    await tester.tap(find.byKey(const Key('profile_upload_avatar_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('profile_avatar_memory_image')), findsOneWidget);
    final Uint8List? storedAvatar =
        facade.loadOwnProfile(isShop: false).pictureBytes;
    expect(storedAvatar, isNotNull);
    expect(String.fromCharCodes(storedAvatar!), isNot(contains('eXIf')));
    expect(String.fromCharCodes(storedAvatar), isNot(contains('GPS_FAKE')));

    // Upload cover image -> renders live cover Image.memory!
    await tester.tap(find.byKey(const Key('profile_upload_cover_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('profile_cover_memory_image')), findsOneWidget);

    // Invalid SVG bytes -> fail-closed rejection with error banner + trace_id
    ProfileImagePicker.testPickerOverride = () async =>
        Uint8List.fromList('<svg><script>alert(1)</script></svg>'.codeUnits);
    await tester.tap(find.byKey(const Key('profile_upload_avatar_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('profile_error_banner')), findsOneWidget);
    expect(find.byKey(const Key('profile_error_trace_id')), findsOneWidget);
    // Prior valid avatar bytes remain intact
    expect(find.byKey(const Key('profile_avatar_memory_image')), findsOneWidget);

    // Bio field has generous bottom scrollPadding for keyboard safety
    final TextField bioField = tester.widget<TextField>(
      find.byKey(const Key('profile_about_input')),
    );
    expect(bioField.scrollPadding.bottom, greaterThanOrEqualTo(120));

    // External Lightning Address controls were cleanly relocated out of EditProfilePage
    // into Settings -> Advanced Wallet Settings (Round 2 UX Spec §5.B-C).
    expect(
      find.byKey(const Key('profile_toggle_own_address_btn')),
      findsNothing,
    );
    expect(find.byKey(const Key('profile_upload_avatar_btn')), findsOneWidget);
    expect(find.byKey(const Key('profile_upload_cover_btn')), findsOneWidget);

    // Returning to Settings shows uploaded profile photo in Settings header avatar
    await tester.tap(find.byKey(const Key('profiles_sheet_close_btn')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('settings_header_avatar_image')),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      '4. Full-screen CommunityRelaysPage (1 Active Community, no Joined list, plain Relays & Sync) + organic cross-community switch after paying Kilifi merchant',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    // 1. Inspect Settings -> Community & Relays full-screen page
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_communities_relays_tile')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('community_relays_page')), findsOneWidget);
    expect(find.byKey(const Key('my_community_active_card')), findsOneWidget);
    expect(find.byKey(const Key('switch_community_card')), findsOneWidget);
    expect(find.byKey(const Key('relays_sync_card')), findsOneWidget);
    // Zero multi-workspace "JOINED COMMUNITIES" clutter & zero NIP jargon
    expect(find.text('JOINED COMMUNITIES'), findsNothing);
    expect(find.textContaining('NIP-42'), findsNothing);
    expect(find.textContaining('NIP-70'), findsNothing);
    expect(find.text('Community Server (Private)'), findsOneWidget);
    expect(find.text('PUBLIC NOSTR RELAYS (INTERNATIONAL)'), findsOneWidget);

    await tester.tap(find.byKey(const Key('communities_sheet_close_btn')));
    await tester.pumpAndSettle();

    // 2. Pay a Kilifi merchant Lightning Address via Wallet Send -> organic "Switch to Kilifi Circular Economy?" prompt!
    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('wallet_action_send_btn')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('amount_sheet_recipient_input')),
      'mama.amina@kilifi.circular.example',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('send_step1_continue_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('keypad_digit_3')));
    await tester.tap(find.byKey(const Key('keypad_digit_5')));
    await tester.tap(find.byKey(const Key('keypad_digit_0')));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('amount_sheet_paid_view')), findsOneWidget);
    expect(
      find.byKey(const Key('organic_community_switch_card')),
      findsOneWidget,
    );
    expect(find.text('Switch to Kilifi Circular Economy?'), findsOneWidget);

    // Tap "Switch with Invite Code" -> opens CommunityRelaysPage pre-filled with KIJIJI-KILIFI-2026!
    await tester.ensureVisible(find.byKey(const Key('organic_switch_open_btn')));
    await tester.tap(find.byKey(const Key('organic_switch_open_btn')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('community_relays_page')), findsOneWidget);
    final TextField inviteField = tester.widget<TextField>(
      find.byKey(const Key('community_invite_code_input')),
    );
    expect(inviteField.controller?.text, equals('KIJIJI-KILIFI-2026'));

    // Tap Switch Community -> switches atomically to Kilifi Circular Economy!
    await tester.ensureVisible(find.byKey(const Key('community_join_btn')));
    await tester.tap(find.byKey(const Key('community_join_btn')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('active_community_badge_kilifi_circular')),
      findsOneWidget,
    );

    await tester.tap(find.byKey(const Key('communities_sheet_close_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('dock_tab_home')));
    await tester.pumpAndSettle();
    expect(
      tester.widget<Text>(find.byKey(const Key('header_title'))).data,
      equals('Kilifi Circular Economy'),
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      '5. MODAL-CLIP-01: remaining modals wrap cleanly in RoundedSheetFrame with 28px ClipRRect',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    void assertRoundedSheetClip(Key sheetKey) {
      final Finder frameFinder = find.byKey(sheetKey);
      expect(frameFinder, findsOneWidget);
      expect(tester.widget(frameFinder), isA<RoundedSheetFrame>());
      final ClipRRect clip = tester.widget<ClipRRect>(
        find.descendant(of: frameFinder, matching: find.byType(ClipRRect)).first,
      );
      expect(
        clip.borderRadius,
        equals(
          const BorderRadius.vertical(
            top: Radius.circular(KijijiTokens.sheetTopRadius),
          ),
        ),
      );
    }

    // BitcoinAmountSheet
    await tester.tap(find.byKey(const Key('home_header_send_btn')));
    await tester.pumpAndSettle();
    assertRoundedSheetClip(const Key('bitcoin_amount_sheet'));
    await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
    await tester.pumpAndSettle();

    // WalletContactsSheet
    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('wallet_open_contacts_btn')));
    await tester.pumpAndSettle();
    assertRoundedSheetClip(const Key('wallet_contacts_sheet'));
    await tester.tap(find.byKey(const Key('contacts_close_btn')));
    await tester.pumpAndSettle();

    // PublicProfileSheet & ReportContentSheet
    await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('post_author_tap_ts_note_1')),
      220,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('post_author_tap_ts_note_1')));
    await tester.pumpAndSettle();
    assertRoundedSheetClip(const Key('public_profile_sheet'));
    await tester.tap(find.byKey(const Key('public_profile_close_btn')));
    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(
      find.byKey(const Key('report_post_ts_note_1')),
      220,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('report_post_ts_note_1')));
    await tester.pumpAndSettle();
    assertRoundedSheetClip(const Key('report_content_sheet'));
    await tester.tap(find.byKey(const Key('report_close_btn')));
    await tester.pumpAndSettle();

    // TownsquareComposeSheet
    await tester.tap(find.byKey(const Key('primary_add_fab')));
    await tester.pumpAndSettle();
    assertRoundedSheetClip(const Key('townsquare_compose_sheet'));
    Navigator.of(tester.element(find.byKey(const Key('townsquare_compose_sheet'))))
        .pop();
    await tester.pumpAndSettle();

    // Shop Management & SovereignBackupSheet
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('settings_my_shop_tile')));
    await tester.tap(find.byKey(const Key('settings_my_shop_tile')));
    await tester.pumpAndSettle();
    assertRoundedSheetClip(const Key('merchant_pos_sheet'));
    await tester.tap(find.byKey(const Key('shop_mgmt_close_btn')));
    await tester.pumpAndSettle();

    // Verified backup card lives inside Privacy & Safety (`P1-6`)
    await tester.ensureVisible(
      find.byKey(const Key('settings_privacy_safety_tile')),
    );
    await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('open_backup_quiz_btn')));
    await tester.pumpAndSettle();
    assertRoundedSheetClip(const Key('sovereign_backup_sheet'));
    await tester.tap(find.byKey(const Key('backup_sheet_close_btn')));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      '6. Universal BitcoinAmountSheet: local currency KES default, keypad -> live sats conversion, swap to sats, Market Pay stays on Market tab with inline green Paid!',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      isMerchantOrStaff: false,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('dock_tab_market')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('market_search_field')), findsOneWidget);

    // Tap Fresh Produce Basket card -> opens MarketProductDetailSheet -> tap Pay Now (2,500 sats = 250 KES)
    await tester.tap(find.byKey(const Key('market_product_card_prod_1')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('product_detail_pay_btn')));
    await tester.tap(find.byKey(const Key('product_detail_pay_btn')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('bitcoin_amount_sheet')), findsOneWidget);
    // Defaults to local currency KES with live sats conversion
    expect(
      tester
          .widget<Text>(find.byKey(const Key('amount_sheet_primary_display')))
          .data,
      equals('250 KES'),
    );
    expect(
      tester
          .widget<Text>(find.byKey(const Key('amount_sheet_secondary_display')))
          .data,
      equals('≈ 2,500 sats'),
    );

    // Edit via built-in 3x4 keypad: backspace (25 KES), tap 0 (250 KES), tap 0 (2,500 KES = 25,000 sats), backspace back to 250 KES
    await tester.tap(find.byKey(const Key('keypad_backspace')));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<Text>(find.byKey(const Key('amount_sheet_primary_display')))
          .data,
      equals('25 KES'),
    );
    expect(
      tester
          .widget<Text>(find.byKey(const Key('amount_sheet_secondary_display')))
          .data,
      equals('≈ 250 sats'),
    );
    await tester.tap(find.byKey(const Key('keypad_digit_0')));
    await tester.pumpAndSettle();

    // Tap swap button -> flips cleanly to sats primary & back to KES
    await tester.tap(find.byKey(const Key('amount_currency_swap_btn')));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<Text>(find.byKey(const Key('amount_sheet_primary_display')))
          .data,
      equals('2,500 sats'),
    );
    expect(
      tester
          .widget<Text>(find.byKey(const Key('amount_sheet_secondary_display')))
          .data,
      equals('≈ 250 KES'),
    );
    await tester.tap(find.byKey(const Key('amount_currency_swap_btn')));
    await tester.pumpAndSettle();

    // Confirm Market Pay -> inline green Paid! view -> Done stays on Market tab!
    await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('amount_sheet_paid_view')), findsOneWidget);
    expect(find.text('Paid!'), findsOneWidget);

    await tester.tap(find.byKey(const Key('amount_sheet_done_btn')));
    await tester.pumpAndSettle();
    // CRITICAL (#8): Still on Market tab (did NOT jump to Wallet tab!)
    expect(find.byKey(const Key('market_search_field')), findsOneWidget);
    expect(find.byKey(const Key('wallet_lud16_card')), findsNothing);
    expect(facade.balanceSats, equals(122000));
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      '7. Shop POS opened from Wallet & Home (NOT Settings), publishes to 2nd-screen CustomerPosDisplayScreen (Idle -> QR -> green Paid -> 5s Idle) & ?pos_display= standalone route exposes zero keys/balance',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      hasShopVault: true,
      isMerchantOrStaff: true,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    // 1. Settings -> My Shop has Shop Management ONLY (Edit Profile, Display Link, Preview, Staff — ZERO POS keypad!)
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('settings_my_shop_tile')));
    await tester.tap(find.byKey(const Key('settings_my_shop_tile')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('shop_mgmt_edit_profile_btn')), findsOneWidget);
    expect(
      find.byKey(const Key('shop_mgmt_copy_display_link_btn')),
      findsOneWidget,
    );
    expect(
      find.byKey(const Key('shop_mgmt_preview_display_btn')),
      findsOneWidget,
    );
    expect(find.byKey(const Key('keypad_digit_1')), findsNothing);
    await tester.tap(find.byKey(const Key('shop_mgmt_close_btn')));
    await tester.pumpAndSettle();

    // 2. Wallet -> Shop tab -> Open POS opens BitcoinAmountSheet(mode: shopPos), charges 350 KES -> 2nd-screen CustomerPosDisplayScreen!
    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('wallet_slot_shop_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('wallet_open_shop_pos_btn')), findsOneWidget);
    await tester.tap(find.byKey(const Key('wallet_open_shop_pos_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('bitcoin_amount_sheet')), findsOneWidget);

    await tester.tap(find.byKey(const Key('keypad_digit_3')));
    await tester.tap(find.byKey(const Key('keypad_digit_5')));
    await tester.tap(find.byKey(const Key('keypad_digit_0')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('pos_invoice_qr_card')), findsOneWidget);

    // Open 2nd-screen CustomerPosDisplayScreen directly from Shop POS
    await tester.ensureVisible(
      find.byKey(const Key('pos_open_customer_display_btn')),
    );
    await tester.tap(find.byKey(const Key('pos_open_customer_display_btn')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('customer_pos_display_screen')), findsOneWidget);
    expect(find.byKey(const Key('pos_display_active_qr')), findsOneWidget);
    expect(find.text('350 KES'), findsOneWidget);
    expect(find.text('3,500 sats'), findsOneWidget);

    // Simulate payment received -> full-screen vibrant green #15803D celebration!
    await tester.ensureVisible(
      find.byKey(const Key('pos_display_simulate_paid_btn')),
    );
    await tester.tap(find.byKey(const Key('pos_display_simulate_paid_btn')));
    await tester.pumpAndSettle();

    final Finder paidScaffoldFinder =
        find.byKey(const Key('pos_display_paid_green'));
    expect(paidScaffoldFinder, findsOneWidget);
    expect(
      tester.widget<Scaffold>(paidScaffoldFinder).backgroundColor,
      equals(const Color(0xFF15803D)),
    );
    expect(find.text('Payment Received!'), findsOneWidget);

    // Auto-returns cleanly to Idle after 5 seconds!
    await tester.pump(const Duration(seconds: 5));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('pos_display_idle')), findsOneWidget);
    expect(find.text('Ready for Bitcoin payment'), findsOneWidget);

    // 3. Standalone token-only `?pos_display=pos_<32hex>` root route fetches via PosDisplaySessionClient
    // and exposes ZERO keys, balance, dock, or owner controls (`SEC-P4S6-SPEC-05`)
    const String validPosToken = 'pos_a1b2c3d4e5f60718293a4b5c6d7e8f90';
    final String valid3500Inv = encodeBech32(
      'lnbc35000n',
      const <int>[1, 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    );
    // Legacy `?inv=` URL query injection MUST be ignored fail-closed!
    final Uri legacyInjectedUri = Uri.parse(
      'https://pay.kijiji.example/?pos_display=$validPosToken&shop=Attacker&currency=KES&sats=3500&fiat=350&inv=$valid3500Inv',
    );
    final InMemoryPosDisplaySessionClient emptyClient =
        InMemoryPosDisplaySessionClient();
    await tester.pumpWidget(
      buildRootAppForUri(
        legacyInjectedUri,
        isWeb: true,
        posSessionClient: emptyClient,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byType(CustomerPosDisplayScreen), findsOneWidget);
    expect(find.byKey(const Key('pos_display_active_qr')), findsNothing);
    expect(find.byKey(const Key('pos_display_idle')), findsOneWidget);
    expect(find.text('Attacker'), findsNothing);

    // Token-only URL fetches active session cleanly from InMemoryPosDisplaySessionClient
    final InMemoryPosDisplaySessionClient activeClient =
        InMemoryPosDisplaySessionClient()
          ..putSession(
            PosDisplaySessionSnapshot(
              token: validPosToken,
              status: 'active',
              amountSats: 3500,
              fiatMajor: 350,
              fiatCurrency: 'KES',
              shopName: 'Mama Grace',
              invoice: valid3500Inv,
              expiresAtUnix: 1700000900,
            ),
          );
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pumpAndSettle();
    final Uri standaloneUri = Uri.parse(
      'https://pay.kijiji.example/?pos_display=$validPosToken',
    );
    await tester.pumpWidget(
      buildRootAppForUri(
        standaloneUri,
        isWeb: true,
        posSessionClient: activeClient,
      ),
    );
    await tester.pumpAndSettle();

    expect(find.byType(CustomerPosDisplayScreen), findsOneWidget);
    expect(find.byKey(const Key('pos_display_active_qr')), findsOneWidget);
    expect(find.byKey(const Key('pubky_mobile_dock')), findsNothing);
    expect(find.byKey(const Key('wallet_balance_ltr')), findsNothing);
    expect(find.byKey(const Key('pos_display_exit_preview_btn')), findsNothing);
    expect(find.text('124,500 sats'), findsNothing);

    // Paid transition clears QR immediately & renders green celebration -> Idle
    activeClient.markPaid(validPosToken);
    await tester.pump(const Duration(seconds: 3));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('pos_display_active_qr')), findsNothing);
    expect(find.byKey(const Key('pos_display_paid_green')), findsOneWidget);
    await tester.pump(const Duration(seconds: 5));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('pos_display_idle')), findsOneWidget);

    // Malformed `?pos_display=` token fails closed (fresh root app mount)
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pumpAndSettle();
    final Uri badTokenUri = Uri.parse(
      'https://pay.kijiji.example/?pos_display=bad!',
    );
    await tester.pumpWidget(
      buildRootAppForUri(
        badTokenUri,
        isWeb: true,
        posSessionClient: emptyClient,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('pos_display_invalid_token')), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      '8. Decluttered WalletTabBody (zero Chunked L1 preview on main body; lives cleanly inside Receive -> On-Chain) + Zero-Jargon sweep across all 7 rendered tabs',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    const List<String> forbiddenJargon = <String>[
      'Spark',
      'Set BYO',
      'BYO',
      'Chunked L1 Address Preview',
      'NIP-42',
      'NIP-70',
      'NIP-17',
      'NIP-49',
      'NIP-56',
      'NIP-59',
      'Decision A1',
      'Decision A2',
      'kind: 0',
      'kind 30023',
      '7-field',
      'LUD-16',
      'lud16',
      'EXIF-Stripped',
      'Zero-GPS',
      'Mockup fallback',
      '72h Anti-Swap Guard',
      'DAG-02',
      'R1.1 Sandbox',
    ];

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      hasShopVault: true,
      isMerchantOrStaff: true,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    // Sweep ALL 7 tabs for zero forbidden jargon!
    for (final String tab in allSevenTabs) {
      await tester.tap(find.byKey(Key('dock_tab_$tab')));
      await tester.pumpAndSettle();

      final Iterable<Text> renderedTexts = tester.widgetList<Text>(
        find.byType(Text),
      );
      for (final Text textWidget in renderedTexts) {
        final String content = textWidget.data ?? '';
        for (final String term in forbiddenJargon) {
          expect(
            content,
            isNot(contains(term)),
            reason: 'Tab "$tab" rendered forbidden jargon "$term" in "$content"',
          );
        }
      }
    }

    // Verify Wallet body has ZERO Chunked L1 preview card, and Receive -> On-Chain has Key('chunked_l1_address_ltr')
    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('chunked_l1_address_ltr')), findsNothing);
    expect(find.textContaining('Chunked L1 Address Preview'), findsNothing);

    await tester.tap(find.byKey(const Key('wallet_action_receive_btn')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(
      find.byKey(const Key('receive_other_ways_btn')),
    );
    await tester.tap(find.byKey(const Key('receive_other_ways_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('receive_mode_onchain_btn')));
    await tester.pumpAndSettle();
    expect(find.text('Bitcoin Address (On-Chain)'), findsWidgets);
    expect(find.byKey(const Key('chunked_l1_address_ltr')), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      '9. 320x640 narrow Android zero-overflow across all 7 tabs, toggle_dock_labels above fold, EditProfilePage, CommunityRelaysPage, BitcoinAmountSheet & CustomerPosDisplayScreen',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(320, 640);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      hasShopVault: true,
      isMerchantOrStaff: true,
    );
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    // 1. All 7 tabs zero overflow at 320x640
    for (final String tab in allSevenTabs) {
      await tester.tap(find.byKey(Key('dock_tab_$tab')));
      await tester.pumpAndSettle();
      expect(
        tester.takeException(),
        isNull,
        reason: 'Zero overflow on $tab at 320x640',
      );
    }

    // 2. Settings -> App & About: toggle_dock_labels works with 0 overflow at 320x640 (`P1-6`)
    await tester.drag(find.byType(ListView).first, const Offset(0, -320));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_app_about_tile')));
    await tester.pumpAndSettle();
    final Finder toggleFinder = find.byKey(const Key('toggle_dock_labels'));
    await tester.ensureVisible(toggleFinder);
    expect(toggleFinder, findsOneWidget);
    await tester.tap(toggleFinder);
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    await tester.tap(find.byKey(const Key('settings_app_about_close_btn')));
    await tester.pumpAndSettle();
    await tester.drag(find.byType(ListView).first, const Offset(0, 320));
    await tester.pumpAndSettle();

    // 3. EditProfilePage at 320x640
    await tester.ensureVisible(find.byKey(const Key('settings_profiles_tile')));
    await tester.tap(find.byKey(const Key('settings_profiles_tile')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('edit_profile_page')), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.tap(find.byKey(const Key('profiles_sheet_close_btn')));
    await tester.pumpAndSettle();

    // 4. CommunityRelaysPage at 320x640
    await tester.ensureVisible(
      find.byKey(const Key('settings_communities_relays_tile')),
    );
    await tester.tap(find.byKey(const Key('settings_communities_relays_tile')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('community_relays_page')), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.tap(find.byKey(const Key('communities_sheet_close_btn')));
    await tester.pumpAndSettle();

    // 5. BitcoinAmountSheet (Shop POS) + CustomerPosDisplayScreen at 320x640
    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('wallet_slot_shop_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('wallet_open_shop_pos_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('bitcoin_amount_sheet')), findsOneWidget);
    expect(tester.takeException(), isNull);

    await tester.tap(find.byKey(const Key('keypad_digit_1')));
    await tester.tap(find.byKey(const Key('keypad_digit_0')));
    await tester.tap(find.byKey(const Key('keypad_digit_0')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);

    await tester.ensureVisible(
      find.byKey(const Key('pos_open_customer_display_btn')),
    );
    await tester.tap(find.byKey(const Key('pos_open_customer_display_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('pos_display_active_qr')), findsOneWidget);
    expect(tester.takeException(), isNull);

    await tester.ensureVisible(
      find.byKey(const Key('pos_display_simulate_paid_btn')),
    );
    await tester.tap(find.byKey(const Key('pos_display_simulate_paid_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('pos_display_paid_green')), findsOneWidget);
    expect(tester.takeException(), isNull);

    await tester.pump(const Duration(seconds: 5));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('pos_display_idle')), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  test(
      '10. SEC-FT1-01 & QA-FT1-02: Strict rendering-allowlist image sanitizer (JPEG, PNG, WebP, trailing bytes & >2 MiB ceiling)',
      () {
    // --- JPEG ---
    final Uint8List jpegDirty = Uint8List.fromList(<int>[
      0xFF, 0xD8, // SOI
      ..._jpegSeg(0xE0, <int>[...'JFIF'.codeUnits, 0x00, 1, 1, 0, 0, 1, 0, 1, 0, 0]),
      ..._jpegSeg(0xE0, <int>[...'JFXX'.codeUnits, 0x00, 0x10, 0xAA, 0xBB]), // strip APP0 JFXX\0
      ..._jpegSeg(0xE1, 'Exif\x00\x00SECRET_GPS'.codeUnits), // strip APP1
      ..._jpegSeg(0xE2, <int>[...'ICC_PROFILE'.codeUnits, 0x00, 1, 1, 0x55]), // keep ICC_PROFILE\0
      ..._jpegSeg(0xE2, <int>[...'MPF'.codeUnits, 0x00, 0x11, 0x22, 0x33]), // strip APP2 MPF\0
      ..._jpegSeg(0xE3, 'APP3_META'.codeUnits), // strip APP3
      ..._jpegSeg(0xEB, 'APP11_JUMBF'.codeUnits), // strip APP11
      ..._jpegSeg(0xEE, 'Adobe\x00\x64\x00\x00\x00\x00\x01'.codeUnits), // keep APP14 Adobe
      ..._jpegSeg(0xFE, 'COM_SECRET'.codeUnits), // strip COM
      ..._jpegSeg(0xC0, <int>[8, 0, 1, 0, 1, 1, 1, 0x11, 0]), // keep SOF0
      ..._jpegSeg(0xDA, <int>[1, 1, 0, 0, 63, 0]), // SOS header
      0x12, 0xFF, 0x00, 0x34, // stuffed entropy scan bytes
      0xFF, 0xD9, // EOI
      ...'TRAILING_POLYGLOT_JPEG'.codeUnits, // strip post-EOI bytes
    ]);
    final PickedProfileImage cleanJpeg = sanitizePickedImageBytes(jpegDirty);
    expect(cleanJpeg.mimeType, equals('image/jpeg'));
    final String cleanJpegStr = String.fromCharCodes(cleanJpeg.bytes);
    expect(cleanJpegStr, contains('JFIF'));
    expect(cleanJpegStr, contains('ICC_PROFILE'));
    expect(cleanJpegStr, contains('Adobe'));
    expect(cleanJpegStr, isNot(contains('JFXX')));
    expect(cleanJpegStr, isNot(contains('SECRET_GPS')));
    expect(cleanJpegStr, isNot(contains('MPF')));
    expect(cleanJpegStr, isNot(contains('APP3_META')));
    expect(cleanJpegStr, isNot(contains('APP11_JUMBF')));
    expect(cleanJpegStr, isNot(contains('COM_SECRET')));
    expect(cleanJpegStr, isNot(contains('TRAILING_POLYGLOT_JPEG')));
    expect(cleanJpeg.bytes[cleanJpeg.bytes.length - 2], equals(0xFF));
    expect(cleanJpeg.bytes.last, equals(0xD9));

    // Invalid marker == 0x00 outside SOS rejected fail-closed
    final Uint8List jpegBadMarker00 = Uint8List.fromList(<int>[
      0xFF, 0xD8,
      0xFF, 0x00,
      ..._jpegSeg(0xDA, <int>[1, 1, 0, 0, 63, 0]),
      0x12,
      0xFF, 0xD9,
    ]);
    expect(
      () => sanitizePickedImageBytes(jpegBadMarker00),
      throwsA(
        isA<ImageValidationException>()
            .having((ImageValidationException e) => e.errorCode, 'errorCode', 'IMAGE_MALFORMED'),
      ),
    );

    // Zero-scan FF D8 FF D9 rejected fail-closed
    expect(
      () => sanitizePickedImageBytes(Uint8List.fromList(<int>[0xFF, 0xD8, 0xFF, 0xD9])),
      throwsA(
        isA<ImageValidationException>()
            .having((ImageValidationException e) => e.errorCode, 'errorCode', 'IMAGE_MALFORMED'),
      ),
    );

    // --- PNG ---
    const List<int> pngSig = <int>[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    const List<int> ihdrData = <int>[0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0];
    final Uint8List pngDirty = Uint8List.fromList(<int>[
      ...pngSig,
      ..._pngChunk('IHDR', ihdrData),
      ..._pngChunk('sRGB', <int>[0]), // keep
      ..._pngChunk('caBX', 'C2PA_SECRET'.codeUnits), // strip
      ..._pngChunk('zxIf', 'ZXIF_SECRET'.codeUnits), // strip
      ..._pngChunk('eXIf', 'EXIF_SECRET'.codeUnits), // strip
      ..._pngChunk('dSIG', 'DSIG_SECRET'.codeUnits), // strip
      ..._pngChunk('iDOT', 'IDOT_SECRET'.codeUnits), // strip
      ..._pngChunk('IDAT', <int>[0x78, 0x9C, 0x63, 0x00, 0x01]),
      ..._pngChunk('IEND', const <int>[]),
      ...'POST_IEND_POLYGLOT'.codeUnits,
    ]);
    final PickedProfileImage cleanPng = sanitizePickedImageBytes(pngDirty);
    expect(cleanPng.mimeType, equals('image/png'));
    final String cleanPngStr = String.fromCharCodes(cleanPng.bytes);
    expect(cleanPngStr, contains('IHDR'));
    expect(cleanPngStr, contains('sRGB'));
    expect(cleanPngStr, contains('IDAT'));
    expect(cleanPngStr, contains('IEND'));
    expect(cleanPngStr, isNot(contains('caBX')));
    expect(cleanPngStr, isNot(contains('zxIf')));
    expect(cleanPngStr, isNot(contains('eXIf')));
    expect(cleanPngStr, isNot(contains('dSIG')));
    expect(cleanPngStr, isNot(contains('iDOT')));
    expect(cleanPngStr, isNot(contains('POST_IEND_POLYGLOT')));

    // Non-zero IEND rejected fail-closed
    final Uint8List pngBadIend = Uint8List.fromList(<int>[
      ...pngSig,
      ..._pngChunk('IHDR', ihdrData),
      ..._pngChunk('IDAT', <int>[1, 2, 3]),
      ..._pngChunk('IEND', <int>[0xDE, 0xAD]),
    ]);
    expect(
      () => sanitizePickedImageBytes(pngBadIend),
      throwsA(
        isA<ImageValidationException>()
            .having((ImageValidationException e) => e.errorCode, 'errorCode', 'IMAGE_MALFORMED'),
      ),
    );

    // Missing IDAT rejected fail-closed
    final Uint8List pngNoIdat = Uint8List.fromList(<int>[
      ...pngSig,
      ..._pngChunk('IHDR', ihdrData),
      ..._pngChunk('IEND', const <int>[]),
    ]);
    expect(
      () => sanitizePickedImageBytes(pngNoIdat),
      throwsA(
        isA<ImageValidationException>()
            .having((ImageValidationException e) => e.errorCode, 'errorCode', 'IMAGE_MALFORMED'),
      ),
    );

    // Invalid IHDR length (!= 13) rejected fail-closed
    final Uint8List pngBadIhdr = Uint8List.fromList(<int>[
      ...pngSig,
      ..._pngChunk('IHDR', <int>[0, 0, 0, 1]),
      ..._pngChunk('IDAT', <int>[1, 2]),
      ..._pngChunk('IEND', const <int>[]),
    ]);
    expect(
      () => sanitizePickedImageBytes(pngBadIhdr),
      throwsA(
        isA<ImageValidationException>()
            .having((ImageValidationException e) => e.errorCode, 'errorCode', 'IMAGE_MALFORMED'),
      ),
    );

    // --- WebP ---
    // VP8X flags: 0x3C = ICC(0x20) | Alpha(0x10) | EXIF(0x08) | XMP(0x04)
    final Uint8List webpDirty = _buildWebp(
      <Uint8List>[
        _webpChunk('VP8X', <int>[0x3C, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        _webpChunk('LIST', 'INFO_SECRET'.codeUnits),
        _webpChunk('C2PA', 'C2PA_WEBP'.codeUnits),
        _webpChunk('EXIF', 'EXIF_WEBP'.codeUnits),
        _webpChunk('XMP ', 'XMP_WEBP'.codeUnits),
        _webpChunk('exif', 'LOWER_EXIF'.codeUnits),
        _webpChunk('VP8 ', <int>[0x9D, 0x01, 0x2A, 0x01, 0x00, 0x01]),
      ],
      trailing: 'POST_RIFF_TRAILING'.codeUnits,
    );
    final PickedProfileImage cleanWebp = sanitizePickedImageBytes(webpDirty);
    expect(cleanWebp.mimeType, equals('image/webp'));
    final String cleanWebpStr = String.fromCharCodes(cleanWebp.bytes);
    expect(cleanWebpStr, contains('VP8X'));
    expect(cleanWebpStr, contains('VP8 '));
    expect(cleanWebpStr, isNot(contains('LIST')));
    expect(cleanWebpStr, isNot(contains('C2PA')));
    expect(cleanWebpStr, isNot(contains('EXIF')));
    expect(cleanWebpStr, isNot(contains('XMP ')));
    expect(cleanWebpStr, isNot(contains('LOWER_EXIF')));
    expect(cleanWebpStr, isNot(contains('POST_RIFF_TRAILING')));
    // VP8X flags at byte 20 (12 header + 8 chunk header): EXIF(0x08)|XMP(0x04) cleared -> 0x30 preserved
    expect(cleanWebp.bytes[20] & (0x08 | 0x04), equals(0));
    expect(cleanWebp.bytes[20], equals(0x30));

    // Malformed VP8X (chunkSize != 10) rejected fail-closed
    final Uint8List webpBadVp8x = _buildWebp(<Uint8List>[
      _webpChunk('VP8X', <int>[0x0C, 0, 0, 0, 0, 0, 0, 0]),
      _webpChunk('VP8 ', <int>[1, 2, 3, 4]),
    ]);
    expect(
      () => sanitizePickedImageBytes(webpBadVp8x),
      throwsA(
        isA<ImageValidationException>()
            .having((ImageValidationException e) => e.errorCode, 'errorCode', 'IMAGE_MALFORMED'),
      ),
    );

    // VP8X-only (no actual VP8 / VP8L / ANMF frame chunk) rejected fail-closed
    final Uint8List webpVp8xOnly = _buildWebp(<Uint8List>[
      _webpChunk('VP8X', <int>[0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ]);
    expect(
      () => sanitizePickedImageBytes(webpVp8xOnly),
      throwsA(
        isA<ImageValidationException>()
            .having((ImageValidationException e) => e.errorCode, 'errorCode', 'IMAGE_MALFORMED'),
      ),
    );

    // > 2 MiB ceiling rejected with IMAGE_TOO_LARGE
    final Uint8List oversized = Uint8List(maxProfileImageBytes + 1);
    oversized[0] = 0xFF;
    oversized[1] = 0xD8;
    oversized[2] = 0xFF;
    expect(
      () => sanitizePickedImageBytes(oversized),
      throwsA(
        isA<ImageValidationException>()
            .having((ImageValidationException e) => e.errorCode, 'errorCode', 'IMAGE_TOO_LARGE'),
      ),
    );
  });

  testWidgets(
      '11. SEC-FT1-02: ?pos_display= fail-closed negative tests (phishing/JS/testnet inv, BOLT11 amount mismatch, oversized sats, empty/short token, zero-width shop, non-https share origin)',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    // Pure-Dart BOLT11 satoshi decoder unit vectors (real BIP-173 Bech32 polymod checksums!)
    const List<int> samplePayload5Bit = <int>[
      1, 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    ];
    final String inv100m = encodeBech32('lnbc100m', samplePayload5Bit);
    final String inv35u = encodeBech32('lnbc35u', samplePayload5Bit);
    final String inv35000n = encodeBech32('lnbc35000n', samplePayload5Bit);
    final String inv3505n = encodeBech32('lnbc3505n', samplePayload5Bit);
    final String inv35000000p = encodeBech32('lnbc35000000p', samplePayload5Bit);
    final String inv35005000p = encodeBech32('lnbc35005000p', samplePayload5Bit);
    final String inv1btc = encodeBech32('lnbc1', samplePayload5Bit);
    final String inv2btc = encodeBech32('lnbc2', samplePayload5Bit);
    final String invTestnet = encodeBech32('lntb35000n', samplePayload5Bit);
    expect(decodeMainnetBolt11Sats(inv100m), equals(10000000));
    expect(decodeMainnetBolt11Sats(inv35u), equals(3500));
    expect(decodeMainnetBolt11Sats(inv35000n), equals(3500));
    expect(decodeMainnetBolt11Sats(inv3505n), isNull);
    expect(decodeMainnetBolt11Sats(inv35000000p), equals(3500));
    expect(decodeMainnetBolt11Sats(inv35005000p), isNull);
    expect(decodeMainnetBolt11Sats(inv1btc), equals(100000000));
    expect(decodeMainnetBolt11Sats(inv2btc), isNull);
    expect(decodeMainnetBolt11Sats(invTestnet), isNull);
    // Un-checksummed legacy string MUST be rejected fail-closed!
    expect(decodeMainnetBolt11Sats('lnbc35000n1pqpzry9x8gf2tvdw0s'), isNull);

    // Non-https baseOrigin in buildPosDisplayShareUrl falls back to https://getkijiji.com (`A-P0-5`, zero .example!)
    // and emits STRICTLY token-only `?pos_display=pos_<32hex>` (`SEC-P4S6-SPEC-05`)
    final FakeAppRuntimeFacade shareFacade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
    );
    final String fallbackHttpUrl =
        shareFacade.buildPosDisplayShareUrl(baseOrigin: 'http://evil.example');
    final String fallbackJsUrl =
        shareFacade.buildPosDisplayShareUrl(baseOrigin: 'javascript:alert(1)');
    expect(
      fallbackHttpUrl,
      matches(RegExp(r'^https://getkijiji\.com/\?pos_display=pos_[0-9a-f]{32}$')),
    );
    expect(
      fallbackJsUrl,
      matches(RegExp(r'^https://getkijiji\.com/\?pos_display=pos_[0-9a-f]{32}$')),
    );
    expect(fallbackHttpUrl, isNot(contains('inv=')));
    expect(fallbackHttpUrl, isNot(contains('sats=')));
    expect(fallbackHttpUrl, isNot(contains('shop=')));

    const String validTok = 'pos_0123456789abcdef0123456789abcdef';
    // Client-side defense-in-depth rejects tampered/mismatched/testnet/oversized session payloads
    final List<PosDisplaySessionSnapshot> rejectedSnapshots =
        <PosDisplaySessionSnapshot>[
      const PosDisplaySessionSnapshot(
        token: validTok,
        status: 'active',
        amountSats: 3500,
        invoice: 'https://evil.example/phish',
      ),
      const PosDisplaySessionSnapshot(
        token: validTok,
        status: 'active',
        amountSats: 3500,
        invoice: 'javascript:alert(1)',
      ),
      PosDisplaySessionSnapshot(
        token: validTok,
        status: 'active',
        amountSats: 3500,
        invoice: invTestnet,
      ),
      PosDisplaySessionSnapshot(
        token: validTok,
        status: 'active',
        amountSats: 350,
        invoice: inv100m,
      ),
      PosDisplaySessionSnapshot(
        token: validTok,
        status: 'active',
        amountSats: null,
        invoice: inv35000n,
      ),
      const PosDisplaySessionSnapshot(
        token: validTok,
        status: 'active',
        amountSats: 9223372036854775807,
        invoice: 'spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
      ),
    ];

    for (final PosDisplaySessionSnapshot badSnap in rejectedSnapshots) {
      final InMemoryPosDisplaySessionClient badClient =
          InMemoryPosDisplaySessionClient()..putSession(badSnap);
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pumpAndSettle();
      await tester.pumpWidget(
        buildRootAppForUri(
          Uri.parse('https://pay.kijiji.example/?pos_display=$validTok'),
          isWeb: true,
          posSessionClient: badClient,
        ),
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('pos_display_active_qr')),
        findsNothing,
        reason: 'Snapshot ${badSnap.invoice} MUST NOT enter pos_display_active_qr',
      );
      expect(find.byKey(const Key('pos_display_idle')), findsOneWidget);
    }

    // Empty ?pos_display= fails closed to pos_display_invalid_token (NEVER SovereignCommunityApp)
    final InMemoryPosDisplaySessionClient unusedClient =
        InMemoryPosDisplaySessionClient();
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pumpAndSettle();
    await tester.pumpWidget(
      buildRootAppForUri(
        Uri.parse('https://pay.kijiji.example/?pos_display='),
        isWeb: true,
        posSessionClient: unusedClient,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('pos_display_invalid_token')), findsOneWidget);
    expect(find.byType(SovereignCommunityApp), findsNothing);
    expect(unusedClient.fetchCount, equals(0));

    // Legacy non-`pos_` 16-char token & short token fail closed to pos_display_invalid_token with 0 fetches
    for (final String invalidTok in <String>[
      'short15char_tok',
      'abcdef1234567890',
      'pos_UPPERCASE00000000000000000000000',
    ]) {
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pumpAndSettle();
      await tester.pumpWidget(
        buildRootAppForUri(
          Uri.parse('https://pay.kijiji.example/?pos_display=$invalidTok'),
          isWeb: true,
          posSessionClient: unusedClient,
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('pos_display_invalid_token')), findsOneWidget);
    }
    expect(unusedClient.fetchCount, equals(0));

    // Zero-width/BiDi chars stripped from shop name; invalid currency falls back to KES; valid Spark invoice allowed
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pumpAndSettle();
    final InMemoryPosDisplaySessionClient sanitizedClient =
        InMemoryPosDisplaySessionClient()
          ..putSession(
            const PosDisplaySessionSnapshot(
              token: validTok,
              status: 'active',
              shopName: 'Mama\u200B\uFEFF\u202E\u00AD Grace',
              fiatCurrency: '123INVALID',
              amountSats: 3500,
              fiatMajor: 350,
              invoice: 'spark1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
            ),
          );
    await tester.pumpWidget(
      buildRootAppForUri(
        Uri.parse('https://pay.kijiji.example/?pos_display=$validTok'),
        isWeb: true,
        posSessionClient: sanitizedClient,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('pos_display_active_qr')), findsOneWidget);
    expect(find.text('Mama Grace'), findsOneWidget);
    expect(find.text('350 KES'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      '12. SEC-FT1-04: Web lock_and_wipe_web_session clears UI state (_lastWalletOperation, _savedPostIds, _marketQuery, _hideBalance), zeroizes image bytes in-place, and rotates POS displayToken',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade webFacade = FakeAppRuntimeFacade(
      isWebSurface: true,
      walletBackupState: WalletBackupState.active,
    );
    webFacade.pairWebViaNip46(encryptionScheme: 'nip44_v2');

    // Upload real PNG bytes to personal profile + publish POS display invoice
    final Uint8List pngBytes = _buildValid1x1PngWithExif();
    final ProfileOperationResult imgRes = webFacade.updateOwnProfileImageBytes(
      isShop: false,
      pictureBytes: pngBytes,
      bannerBytes: pngBytes,
    );
    expect(imgRes.success, isTrue);
    final Uint8List picRef = webFacade.loadOwnProfile(isShop: false).pictureBytes!;
    final Uint8List banRef = webFacade.loadOwnProfile(isShop: false).bannerBytes!;
    expect(picRef.any((int b) => b != 0), isTrue);
    expect(banRef.any((int b) => b != 0), isTrue);

    final String tokenBeforeWipe = webFacade.loadPosDisplayState().displayToken;
    webFacade.publishToPosDisplay(
      amountSats: 2500,
      invoice: encodeBech32(
        'lnbc25000n',
        const <int>[1, 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
      ),
    );
    expect(webFacade.loadPosDisplayState().hasActiveInvoice, isTrue);

    await tester.pumpWidget(SovereignCommunityApp(facade: webFacade));
    await tester.pumpAndSettle();

    // Populate UI-held session state: hide balance, market query, saved post, and wallet operation
    await tester.tap(find.byKey(const Key('hide_balance_toggle')));
    await tester.pumpAndSettle();
    expect(find.text('•••••• sats'), findsOneWidget);

    await tester.tap(find.byKey(const Key('dock_tab_market')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('market_search_field')), 'Mango');
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('bookmark_post_ts_discount_1')),
      180,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('bookmark_post_ts_discount_1')));
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byKey(const Key('bookmark_post_ts_discount_1')),
        matching: find.byWidgetPredicate(
          (Widget w) =>
              w is KijijiStiftIcon && w.icon == StiftIconId.bookmarkCheck,
        ),
      ),
      findsOneWidget,
    );

    // Send a small payment to populate _lastWalletOperation
    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('wallet_action_send_btn')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('amount_sheet_recipient_input')),
      'amina@rindingvijk.com',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('send_step1_continue_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('keypad_digit_5')));
    await tester.tap(find.byKey(const Key('keypad_digit_0')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('wallet_receipt_paper_card')), findsOneWidget);
    await tester.tap(find.byKey(const Key('amount_sheet_done_btn')));
    await tester.pumpAndSettle();
    // Slice M2.3: raw wallet_operation_status_card replaced by calm confirmation toast + receipt
    expect(find.byKey(const Key('wallet_operation_status_card')), findsNothing);
    expect(find.byKey(const Key('wallet_confirmation_toast')), findsOneWidget);

    // Navigate to Settings -> Privacy & Safety -> Lock & Wipe Web Session
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.drag(find.byType(ListView).first, const Offset(0, -360));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('lock_and_wipe_web_session')),
      180,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.ensureVisible(find.byKey(const Key('lock_and_wipe_web_session')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('lock_and_wipe_web_session')));
    await tester.pumpAndSettle();

    // Returned to Web Companion Gate + image bytes zeroized in-place + POS displayToken rotated!
    expect(find.byKey(const Key('web_oq_exp_04_gate')), findsOneWidget);
    expect(picRef.every((int b) => b == 0), isTrue);
    expect(banRef.every((int b) => b == 0), isTrue);
    expect(webFacade.loadOwnProfile(isShop: false).pictureBytes, isNull);
    expect(webFacade.loadOwnProfile(isShop: false).bannerBytes, isNull);
    expect(webFacade.loadPosDisplayState().hasActiveInvoice, isFalse);
    expect(
      webFacade.loadPosDisplayState().displayToken,
      isNot(equals(tokenBeforeWipe)),
    );

    // Re-pair Web -> verify ALL UI-held session fields were wiped cleanly!
    await tester.tap(find.byKey(const Key('web_pair_nip46_btn')));
    await tester.pumpAndSettle();
    // Returned to Home tab with balance unhidden
    expect(find.byKey(const Key('wallet_balance_ltr')), findsOneWidget);
    expect(find.text('•••••• sats'), findsNothing);

    await tester.tap(find.byKey(const Key('dock_tab_market')));
    await tester.pumpAndSettle();
    final TextField searchField = tester.widget<TextField>(
      find.byKey(const Key('market_search_field')),
    );
    expect(searchField.controller?.text, isEmpty);

    await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byKey(const Key('bookmark_post_ts_discount_1')),
        matching: find.byWidgetPredicate(
          (Widget w) => w is KijijiStiftIcon && w.icon == StiftIconId.bookmark,
        ),
      ),
      findsOneWidget,
    );

    await tester.tap(find.byKey(const Key('dock_tab_wallet')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('wallet_operation_status_card')), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      '13. CR-FT1-01 & SEC-FT1-06: non-Kilifi direct switch does NOT route to Kilifi, KILIFI-KIJIJI-2026 previews Kijiji Community, and free-form memo "kilifi" never triggers switch prompt',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
    );

    // 1. KILIFI-KIJIJI-2026 previews Kijiji Community (case-insensitive)
    final CommunitySummaryModel localPreview =
        facade.previewClosedCommunityByInvite('kilifi-kijiji-2026');
    expect(localPreview.id, equals('kijiji-local'));
    expect(localPreview.name, equals('Kijiji Community'));
    expect(localPreview.relayUrl, equals('wss://relay.kijiji.example'));

    // 2. Free-form memo "kilifi" when paying local recipient NEVER triggers cross-community hint
    final WalletOperationResult memoSend = facade.executeSendPayment(
      'amina@rindingvijk.com',
      1000,
      memo: 'kilifi holiday savings',
    );
    expect(memoSend.success, isTrue);
    expect(memoSend.crossCommunitySwitchHint, isNull);

    // 3. Direct detectCrossCommunitySwitchHint with allowDemoInviteCode: false omits demoInviteCode
    final CrossCommunitySwitchHint? liveStyleHint =
        AppRuntimeFacade.detectCrossCommunitySwitchHint(
      activeCommunityId: 'kijiji-local',
      target: 'mama.amina@kilifi.circular.example',
      allowDemoInviteCode: false,
    );
    expect(liveStyleHint, isNotNull);
    expect(liveStyleHint!.communityId, equals('kilifi_circular'));
    expect(liveStyleHint.demoInviteCode, isNull);

    // 4. Non-Kilifi invite direct switch in CommunityRelaysPage (without tapping Preview!) does NOT route to Kilifi
    await tester.pumpWidget(SovereignCommunityApp(facade: facade));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_communities_relays_tile')));
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byKey(const Key('community_invite_code_input')),
      'KARACHI-2026',
    );
    await tester.ensureVisible(find.byKey(const Key('community_join_btn')));
    await tester.tap(find.byKey(const Key('community_join_btn')));
    await tester.pumpAndSettle();

    final CommunitySummaryModel activeAfterSwitch = facade.loadActiveCommunity();
    expect(activeAfterSwitch.id, isNot(equals('kilifi_circular')));
    expect(activeAfterSwitch.relayUrl, equals('wss://community.circular.example'));
    expect(activeAfterSwitch.name, contains('KARACHI-2026'));
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      '14. QA-FT1-01, QA-FT1-02 & CR-FT1-04: BitcoinAmountSheet decimal 12.50 KES receipt, stale/24h sats-only badges, insufficient-balance inline trace_id, and avatar tap upload + error recovery',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(() => ProfileImagePicker.testPickerOverride = null);

    // 1. Decimal 12.50 KES renders exact "12.50 KES" on Paid receipt!
    final FakeAppRuntimeFacade decimalFacade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      balanceSats: 5000,
    );
    await tester.pumpWidget(
      MaterialApp(
        theme: buildKijijiTheme(),
        home: Scaffold(
          body: BitcoinAmountSheet(
            key: const ValueKey<String>('decimal_kes_sheet'),
            mode: BitcoinAmountSheetMode.marketPay,
            facade: decimalFacade,
            snapshot: decimalFacade.loadHomeSnapshot(),
            recipientTarget: 'mamagrace@rindingvijk.com',
            recipientDisplayName: 'Mama Grace',
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('keypad_digit_1')));
    await tester.tap(find.byKey(const Key('keypad_digit_2')));
    await tester.tap(find.byKey(const Key('keypad_dot')));
    await tester.tap(find.byKey(const Key('keypad_digit_5')));
    await tester.tap(find.byKey(const Key('keypad_digit_0')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('amount_sheet_paid_view')), findsOneWidget);
    expect(find.text('12.50 KES'), findsOneWidget);
    expect(find.text('125 sats'), findsOneWidget);

    // 2. Insufficient-balance error renders inline with trace_id!
    final FakeAppRuntimeFacade lowBalFacade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      balanceSats: 500,
    );
    await tester.pumpWidget(
      MaterialApp(
        theme: buildKijijiTheme(),
        home: Scaffold(
          body: BitcoinAmountSheet(
            key: const ValueKey<String>('insufficient_balance_sheet'),
            mode: BitcoinAmountSheetMode.marketPay,
            facade: lowBalFacade,
            snapshot: lowBalFacade.loadHomeSnapshot(),
            recipientTarget: 'mamagrace@rindingvijk.com',
            recipientDisplayName: 'Mama Grace',
            initialAmountSats: 2500,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('amount_sheet_error_banner')), findsOneWidget);
    expect(find.byKey(const Key('amount_sheet_error_trace_id')), findsOneWidget);
    expect(
      tester
          .widget<Text>(find.byKey(const Key('amount_sheet_error_trace_id')))
          .data,
      startsWith('trace_id: fake-wallet-'),
    );

    // 3. staleAmberWarn displays stale rate badge (>1h old)
    final FakeAppRuntimeFacade staleFacade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      rateFetchedAtUnix: 1700000000,
      nowUnix: 1700003700,
    );
    await tester.pumpWidget(
      MaterialApp(
        theme: buildKijijiTheme(),
        home: Scaffold(
          body: BitcoinAmountSheet(
            key: const ValueKey<String>('stale_amber_sheet'),
            mode: BitcoinAmountSheetMode.receive,
            facade: staleFacade,
            snapshot: staleFacade.loadHomeSnapshot(),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('receive_set_amount_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('amount_sheet_stale_rate_pill')), findsOneWidget);

    // 4. suppressedSatsOnly24h locks sheet to sats with sats-only badge and disabled swap
    final FakeAppRuntimeFacade suppressedFacade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
      rateFetchedAtUnix: 1700000000,
      nowUnix: 1700090000,
    );
    await tester.pumpWidget(
      MaterialApp(
        theme: buildKijijiTheme(),
        home: Scaffold(
          body: BitcoinAmountSheet(
            key: const ValueKey<String>('suppressed_24h_sheet'),
            mode: BitcoinAmountSheetMode.receive,
            facade: suppressedFacade,
            snapshot: suppressedFacade.loadHomeSnapshot(),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('receive_set_amount_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('amount_sheet_sats_only_pill')), findsOneWidget);
    expect(
      tester
          .widget<Text>(find.byKey(const Key('amount_sheet_primary_display')))
          .data,
      equals('0 sats'),
    );
    final InkWell swapBtn = tester.widget<InkWell>(
      find.byKey(const Key('amount_currency_swap_btn')),
    );
    expect(swapBtn.onTap, isNull);

    // 5. Round 2 §5.A: Consistent Upload Profile button uploads avatar photo cleanly (zero overlapping camera badge)
    final FakeAppRuntimeFacade profileFacade = FakeAppRuntimeFacade(
      walletBackupState: WalletBackupState.active,
    );
    ProfileImagePicker.testPickerOverride = () async => _buildValid1x1PngWithExif();
    await tester.pumpWidget(SovereignCommunityApp(facade: profileFacade));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('dock_tab_settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings_profiles_tile')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('profile_avatar_tap_target')), findsNothing);
    await tester.tap(find.byKey(const Key('profile_upload_avatar_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('profile_avatar_memory_image')), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}
