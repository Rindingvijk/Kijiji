/// Sprint G Verification Suite (`ADR-0006` §14.2–§14.5 Amendment 7):
/// (a) Public Blossom 3-server fallback chain (dedup, cap 3, private-host exclusion) &
///     Settings → Media & Relays fallback visibility.
/// (b) International Townsquare `Following` / `Discover` / `Trending 48h` pills, auto-select
///     (`Following` when `publicFollowedPubkeys.isNotEmpty`, else `Discover`), isolated public
///     social graph (`togglePublicFollowPubkey` vs local `toggleFollowPubkey`), and
///     `npub`/name profile search sheet (with fail-closed `nsec1` rejection).
/// (c) Community Group Chat photos (`kind:9` ONLY): attach button visible on community group,
///     hidden on `privateE2ee` + fail-closed `BLOSSOM_CLASS_B2_PLAINTEXT_BLOCKED`, inline photo
///     preview + shared `showKijijiPhotoLightbox` across Group Chat, Market detail & Profile avatar.
/// (d) In-app Notification bell exact unread badge count, mark-read decrement, and direct
///     deep-navigation to DM, Group Chat, Townsquare thread, Market → Merchants, & Classroom.
/// (e) Multi-role `loadActiveMemberRoles()` & `canClaimMerchantShop` parity (Fake + RustFfi hook),
///     plus static hygiene checks (0 `Icons.*`, 0 `DAG-03`, 0 `"BTCMap"`, 0 legacy DM slop).

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/rust_ffi_runtime_facade.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/group_chat_sheet.dart';
import 'package:project_communty_app/presentation/screens/market_product_detail_sheet.dart';
import 'package:project_communty_app/presentation/screens/public_profile_sheet.dart';
import 'package:project_communty_app/presentation/theme.dart';

final Uint8List _kValid1x1Png = Uint8List.fromList(<int>[
  0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
  0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
  0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
  0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
  0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
  0x42, 0x60, 0x82,
]);

void main() {
  group('(a) Public Blossom Fallback Chain & Settings UI (ADR-0006 §14.2)', () {
    test(
      'publicBlossomFallbackChainFor deduplicates, caps at 3, and blocks private community hosts',
      () {
        final List<String> defaults =
            AppRuntimeFacade.publicBlossomFallbackChainFor(
          'https://blossom.primal.net',
        );
        expect(
          defaults,
          equals(<String>[
            'https://blossom.primal.net',
            'https://blossom.band',
            'https://cdn.satellite.earth',
          ]),
        );

        final List<String> custom =
            AppRuntimeFacade.publicBlossomFallbackChainFor(
          'https://media.example.org/',
          blockedHosts: const <String>{'media.community.local'},
        );
        expect(
          custom,
          equals(<String>[
            'https://media.example.org',
            'https://blossom.primal.net',
            'https://blossom.band',
          ]),
        );

        // Private community host configured as primary MUST be excluded cleanly!
        final List<String> blocked =
            AppRuntimeFacade.publicBlossomFallbackChainFor(
          'https://media.community.local',
          blockedHosts: const <String>{'media.community.local'},
        );
        expect(
          blocked.any((String u) => u.contains('media.community.local')),
          isFalse,
        );
        expect(blocked.length, equals(3));
      },
    );

    testWidgets(
      'Settings → Media & Relays displays Public Blossom primary and automatic fallback list',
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

        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();
        await tester.drag(find.byType(Scrollable).first, const Offset(0, -350));
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('settings_privacy_safety_tile')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
        await tester.pumpAndSettle();

        final Finder fallbackRow =
            find.byKey(const Key('settings_public_blossom_fallbacks'));
        await tester.scrollUntilVisible(
          fallbackRow,
          180,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.pumpAndSettle();
        expect(fallbackRow, findsOneWidget);
        expect(find.textContaining('blossom.band'), findsOneWidget);
        expect(find.textContaining('cdn.satellite.earth'), findsOneWidget);

        // Open dialog and verify automatic fallbacks are explained clearly.
        await tester.ensureVisible(
          find.byKey(const Key('settings_public_blossom_row')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_public_blossom_row')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_public_blossom_dialog_fallbacks')),
          findsOneWidget,
        );
      },
    );
  });

  group('(b) International Following / Discover / Trending 48h & Search (ADR-0006 §14.3)', () {
    testWidgets(
      'International auto-selects Discover when empty vs Following when public follows exist, isolates social graph, and searches npub/name',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. No public follows yet -> auto-selects Discover!
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        expect(facade.loadPublicFollowedPubkeys(), isEmpty);
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_scope_international')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('townsquare_intl_filter_following')), findsOneWidget);
        expect(find.byKey(const Key('townsquare_intl_filter_all')), findsOneWidget);
        expect(find.byKey(const Key('townsquare_intl_filter_trending')), findsOneWidget);
        expect(find.text('Discover'), findsOneWidget);
        expect(find.text('Trending 48h'), findsOneWidget);
        // Discover displays all public international posts including ts_intl_1
        expect(find.byKey(const Key('townsquare_card_note_ts_intl_1')), findsOneWidget);

        // 2. Tap Trending 48h -> lazy on-demand load sorts top-liked post first!
        await tester.ensureVisible(
          find.byKey(const Key('townsquare_intl_filter_trending')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_intl_filter_trending')));
        await tester.pumpAndSettle();
        final double yIntl2 = tester
            .getTopLeft(find.byKey(const Key('townsquare_card_article_ts_intl_2')))
            .dy;
        final double yIntl1 = tester
            .getTopLeft(find.byKey(const Key('townsquare_card_note_ts_intl_1')))
            .dy;
        expect(yIntl2, lessThan(yIntl1));

        // 3. Open International npub/name search sheet
        await tester.tap(find.byKey(const Key('international_profile_search_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('international_profile_search_sheet')),
          findsOneWidget,
        );

        // 4. Entering nsec1 MUST fail closed with inline warning!
        await tester.enterText(
          find.byKey(const Key('international_profile_search_input')),
          'nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
        );
        await tester.tap(
          find.byKey(const Key('international_profile_search_submit_btn')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('international_profile_search_error')),
          findsOneWidget,
        );
        expect(find.textContaining('secret key'), findsOneWidget);

        // 5. Search by name -> find Amina -> 1-tap Follow updates ONLY public follows!
        await tester.enterText(
          find.byKey(const Key('international_profile_search_input')),
          'Amina',
        );
        await tester.tap(
          find.byKey(const Key('international_profile_search_submit_btn')),
        );
        await tester.pumpAndSettle();

        const Key aminaFollowBtn =
            Key('intl_search_follow_btn_${FakeAppRuntimeFacade.aminaPubkey}');
        expect(find.byKey(aminaFollowBtn), findsOneWidget);

        // Local follow state before public toggle
        final bool localFollowedBefore =
            facade.isFollowingPubkey(FakeAppRuntimeFacade.aminaPubkey);
        await tester.tap(find.byKey(aminaFollowBtn));
        await tester.pumpAndSettle();
        expect(
          facade.isFollowingPublicPubkey(FakeAppRuntimeFacade.aminaPubkey),
          isTrue,
        );
        expect(
          facade.isFollowingPubkey(FakeAppRuntimeFacade.aminaPubkey),
          equals(localFollowedBefore),
          reason: 'Public International follow MUST NEVER mutate local community follows',
        );

        // Close search sheet, switch away to Community and back to International ->
        // now auto-selects Following because publicFollowedPubkeys is non-empty!
        await tester.tap(
          find.byKey(const Key('international_profile_search_close_btn')),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('townsquare_scope_community')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_scope_international')));
        await tester.pumpAndSettle();

        // Following shows Amina's international post (ts_intl_2) and hides unfollowed ts_intl_1!
        expect(
          find.byKey(const Key('townsquare_card_article_ts_intl_2')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('townsquare_card_note_ts_intl_1')),
          findsNothing,
        );
      },
    );

    testWidgets(
      'PublicProfileSheet on International scope toggles isolated togglePublicFollowPubkey only',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        final String targetPk = FakeAppRuntimeFacade.coachJohnPubkey;
        expect(facade.isFollowingPubkey(targetPk), isFalse);
        expect(facade.isFollowingPublicPubkey(targetPk), isFalse);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: PublicProfileSheet(
                facade: facade,
                initialPubkey: targetPk,
                scope: TownsquareScope.international,
                zapScope: 'PUBLIC_INTERNATIONAL',
                zapOriginScope: 'PUBLIC_INTERNATIONAL',
                onMessageProfile: (_) {},
                onPayProfile: (_) {},
                onReportProfile: (_) {},
                onFollowChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.descendant(
            of: find.byKey(const Key('public_profile_follow_btn')),
            matching: find.text('Follow'),
          ),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('public_profile_follow_btn')));
        await tester.pumpAndSettle();
        expect(facade.isFollowingPublicPubkey(targetPk), isTrue);
        expect(facade.isFollowingPubkey(targetPk), isFalse);
        // CR-SG-B1: Button label MUST visually flip to 'Following' when public follow is active!
        expect(
          find.descendant(
            of: find.byKey(const Key('public_profile_follow_btn')),
            matching: find.text('Following'),
          ),
          findsOneWidget,
        );
        // Tapping again unfollows cleanly and flips back to 'Follow'.
        await tester.tap(find.byKey(const Key('public_profile_follow_btn')));
        await tester.pumpAndSettle();
        expect(facade.isFollowingPublicPubkey(targetPk), isFalse);
        expect(
          find.descendant(
            of: find.byKey(const Key('public_profile_follow_btn')),
            matching: find.text('Follow'),
          ),
          findsOneWidget,
        );
      },
    );
  });

  group('(c) Community Group Chat Photos (kind:9 ONLY) & Photo Lightbox (ADR-0006 §14.4)', () {
    testWidgets(
      'Public community group shows attach-photo button, sends photo with empty caption, and opens lightbox; Private E2EE hides attach button & fails closed',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        final List<ChatGroupModel> groups = facade.loadChatGroups();
        final ChatGroupModel communityGroupRaw = groups.firstWhere(
          (ChatGroupModel g) => g.kind == ChatGroupKind.communityNip29,
        );
        if (!communityGroupRaw.isJoined) {
          facade.joinOrLeaveChatGroup(
            groupId: communityGroupRaw.id,
            join: true,
          );
        }
        final ChatGroupModel communityGroup = facade.loadChatGroups().firstWhere(
          (ChatGroupModel g) => g.id == communityGroupRaw.id,
        );
        final ChatGroupModel e2eeGroup = groups.firstWhere(
          (ChatGroupModel g) => g.kind == ChatGroupKind.privateE2ee,
        );

        // 1. Fail-closed API check on privateE2ee group
        final GroupMessageOperationResult blockedRes =
            facade.sendGroupChatMessage(
          groupId: e2eeGroup.id,
          content: 'trying photo on e2ee',
          imageUrl: 'https://media.example.org/blossom/${'a' * 64}',
          imageSha256: 'a' * 64,
          imageMime: 'image/png',
        );
        expect(blockedRes.success, isFalse);
        expect(
          blockedRes.errorCode,
          equals('BLOSSOM_CLASS_B2_PLAINTEXT_BLOCKED'),
        );

        // 2. Render privateE2ee GroupChatSheet -> attach photo button MUST be absent!
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: GroupChatSheet(
                facade: facade,
                initialGroup: e2eeGroup,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('group_chat_attach_photo_btn')), findsNothing);

        // 3. Render public community GroupChatSheet -> attach button visible, send photo, open lightbox!
        final PickedProfileImage picked = sanitizePickedImageBytes(_kValid1x1Png);
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: GroupChatSheet(
                facade: facade,
                initialGroup: communityGroup,
                onStateChanged: () {},
                pickPhotoOverride: () async => picked,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('group_chat_attach_photo_btn')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('group_chat_attach_photo_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('group_chat_pending_photo_strip')),
          findsOneWidget,
        );

        // Send photo with empty caption -> succeeds & renders inline thumbnail!
        await tester.tap(find.byKey(const Key('group_chat_send_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('group_chat_pending_photo_strip')),
          findsNothing,
        );

        final List<GroupChatMessageModel> sentMsgs =
            facade.loadGroupChatMessages(communityGroup.id);
        final GroupChatMessageModel photoMsg = sentMsgs.last;
        expect(photoMsg.hasPhoto, isTrue);

        final Key photoTapKey = Key('group_msg_photo_${photoMsg.id}');
        await tester.scrollUntilVisible(
          find.byKey(photoTapKey),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(photoTapKey));
        await tester.pumpAndSettle();

        // Shared fullscreen photo lightbox opened with InteractiveViewer + Stift close button!
        expect(find.byKey(const Key('kijiji_photo_lightbox')), findsOneWidget);
        expect(find.byType(InteractiveViewer), findsOneWidget);
        await tester.tap(
          find.byKey(const Key('kijiji_photo_lightbox_close_btn')),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('kijiji_photo_lightbox')), findsNothing);
      },
    );

    testWidgets(
      'MarketProductDetailSheet gallery photo and PublicProfileSheet avatar open shared photo lightbox',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        final MarketProductItem productWithPhoto = MarketProductItem(
          id: 'prod_lightbox_1',
          listingId: 'prod_lightbox_1',
          name: 'Fresh Mandazi Basket',
          description: 'Warm morning mandazi from Kimbo.',
          merchantName: 'Mama Grace',
          merchantPubkey: FakeAppRuntimeFacade.coachJohnPubkey,
          priceSats: 2500,
          category: 'food',
          photoBytes: _kValid1x1Png,
          photoBytesList: <Uint8List>[_kValid1x1Png],
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MarketProductDetailSheet(
                facade: facade,
                item: productWithPhoto,
                snapshot: facade.loadHomeSnapshot(),
                onPayProduct: (_) {},
                onMessageSeller: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('market_detail_photo_0')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('kijiji_photo_lightbox')), findsOneWidget);
        await tester.tap(
          find.byKey(const Key('kijiji_photo_lightbox_close_btn')),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('kijiji_photo_lightbox')), findsNothing);

        // Now verify Profile avatar opens shared lightbox when pictureBytes is present
        facade.updateOwnProfileImageBytes(
          isShop: false,
          pictureBytes: _kValid1x1Png,
        );
        final String ownPk = facade.loadOwnProfile(isShop: false).pubkey;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: PublicProfileSheet(
                facade: facade,
                initialPubkey: ownPk,
                onMessageProfile: (_) {},
                onPayProfile: (_) {},
                onReportProfile: (_) {},
                onFollowChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(
          find.byKey(const Key('public_profile_avatar_lightbox_tap')),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('kijiji_photo_lightbox')), findsOneWidget);
        await tester.tap(
          find.byKey(const Key('kijiji_photo_lightbox_close_btn')),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('kijiji_photo_lightbox')), findsNothing);
      },
    );
  });

  group('(d) Notification Bell Exact Unread Count & Deep-Navigation (ADR-0006 §14.5)', () {
    testWidgets(
      'Bell displays exact unread count, decrements on read, and deep-navigates across Townsquare, Merchant Claims, & Classroom',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['owner'],
          initialPendingAdminSignRequests: const <PendingAdminSignRequestModel>[
            PendingAdminSignRequestModel(
              reqId: 'srq_notif_test_1',
              kind: 30004,
              dSlug: 'bitcoin-basics',
              summaryLabel: 'Bitcoin Basics',
              tags: <List<String>>[
                <String>['d', 'bitcoin-basics'],
                <String>['-'],
                <String>['title', 'Bitcoin Basics'],
              ],
              content: 'Intro course',
              createdAtUnix: 1735142400,
              expiresAtUnix: 1735143000,
            ),
          ],
          initialPendingMerchantClaims: const <MerchantVerificationClaimModel>[
            MerchantVerificationClaimModel(
              claimId: 'mcl_notif_claim_1',
              claimantPubkey: FakeAppRuntimeFacade.coachJohnPubkey,
              requestedShopName: 'Kimbo Roasters',
              requestedCategory: 'cafe',
              requestedLandmark: 'Kimbo Junction',
              status: 'pending',
              createdAtUnix: 1735142500,
              updatedAtUnix: 1735142500,
            ),
          ],
        );

        facade.addIncomingTownsquareReplyForTest(
          rootPostId: 'ts_discount_1',
          authorPubkey: FakeAppRuntimeFacade.coachJohnPubkey,
          authorName: 'Coach John',
          body: 'Are fresh beans ready today?',
        );

        final List<AppNotificationItem> initialNotifs =
            facade.loadNotifications();
        final int initialUnread =
            initialNotifs.where((AppNotificationItem n) => n.unread).length;
        expect(initialUnread, greaterThanOrEqualTo(3));
        expect(
          initialNotifs.any(
            (AppNotificationItem n) =>
                n.kind == AppNotificationKind.merchantClaim,
          ),
          isTrue,
        );
        expect(
          initialNotifs.any(
            (AppNotificationItem n) => n.kind == AppNotificationKind.classroom,
          ),
          isTrue,
        );
        expect(
          initialNotifs.any(
            (AppNotificationItem n) =>
                n.kind == AppNotificationKind.townsquarePost,
          ),
          isTrue,
        );

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        // Top bell badge shows exact unread count!
        expect(
          find.byKey(const Key('header_notifications_unread_dot')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('header_notifications_unread_count')),
          findsOneWidget,
        );
        final Text badgeText = tester.widget<Text>(
          find.byKey(const Key('header_notifications_unread_count')),
        );
        expect(badgeText.data, equals('$initialUnread'));

        // 1. Tap bell -> tap Merchant Claim notification -> jumps straight to Market → Merchants & decrements unread!
        await tester.tap(find.byKey(const Key('header_notifications_btn')));
        await tester.pumpAndSettle();
        final AppNotificationItem claimNotif = initialNotifs.firstWhere(
          (AppNotificationItem n) =>
              n.kind == AppNotificationKind.merchantClaim,
        );
        await tester.tap(
          find.byKey(Key('notification_item_${claimNotif.id}')),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('market_merchants_list')), findsOneWidget);
        expect(facade.isNotificationRead(claimNotif.id), isTrue);
        final Text decrementedBadge = tester.widget<Text>(
          find.byKey(const Key('header_notifications_unread_count')),
        );
        expect(decrementedBadge.data, equals('${initialUnread - 1}'));

        // 2. Tap bell -> tap Classroom signing request notification (`CR-SG-NB1`) -> opens Admin Dashboard Login / Phone Signing sheet directly!
        await tester.tap(find.byKey(const Key('header_notifications_btn')));
        await tester.pumpAndSettle();
        final AppNotificationItem classNotif = initialNotifs.firstWhere(
          (AppNotificationItem n) => n.kind == AppNotificationKind.classroom,
        );
        expect(classNotif.id.startsWith('notif_classroom_sign_'), isTrue);
        await tester.tap(
          find.byKey(Key('notification_item_${classNotif.id}')),
        );
        await tester.pumpAndSettle();
        expect(facade.isNotificationRead(classNotif.id), isTrue);
        expect(
          find.byKey(const Key('workshop_admin_login_sheet')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('admin_login_close_btn')));
        await tester.pumpAndSettle();

        // 3. Tap bell -> tap Townsquare reply notification -> jumps straight to Townsquare thread sheet!
        await tester.tap(find.byKey(const Key('header_notifications_btn')));
        await tester.pumpAndSettle();
        final AppNotificationItem tsNotif = initialNotifs.firstWhere(
          (AppNotificationItem n) =>
              n.kind == AppNotificationKind.townsquarePost,
        );
        await tester.tap(
          find.byKey(Key('notification_item_${tsNotif.id}')),
        );
        await tester.pumpAndSettle();
        expect(facade.isNotificationRead(tsNotif.id), isTrue);
        expect(find.byKey(const Key('townsquare_thread_sheet')), findsOneWidget);
      },
    );
  });

  group('(e) Multi-Role canClaimMerchantShop Parity & Static Hygiene (ADR-0006 §14.5)', () {
    test(
      'FakeAppRuntimeFacade and RustFfiRuntimeFacade preserve all server-synced roles for canClaimMerchantShop',
      () async {
        final FakeAppRuntimeFacade ownerMerchant = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: false,
          activeMemberRoles: const <String>['owner', 'verified_merchant'],
        );
        expect(
          ownerMerchant.loadActiveMemberRoles(),
          containsAll(<String>['owner', 'verified_merchant']),
        );
        expect(ownerMerchant.canClaimMerchantShop, isFalse);
        expect(ownerMerchant.canSignClassroomAdminRequests, isTrue);

        final FakeAppRuntimeFacade neighborEducator = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: false,
          activeMemberRoles: const <String>['neighbor', 'educator'],
        );
        expect(neighborEducator.canClaimMerchantShop, isTrue);
        expect(neighborEducator.canSignClassroomAdminRequests, isTrue);

        // RustFfiRuntimeFacade projection of `query_own_profile.active_member_roles`!
        final RustFfiRuntimeFacade ffiFacade =
            RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700506000,
          executeNetworkInline: true,
        );
        addTearDown(() async => ffiFacade.disposeAndDrain());
        ffiFacade.syncDispatchHookForTest =
            (Map<String, dynamic> cmd, String traceId) {
          if (cmd['command'] == 'query_own_profile') {
            return <String, dynamic>{
              'status': 'ok',
              'message': jsonEncode(<String, dynamic>{
                'active_member_roles': <String>[
                  'owner',
                  'verified_merchant',
                  'educator',
                ],
              }),
              'trace_id': traceId,
            };
          }
          return null;
        };
        expect(
          ffiFacade.loadActiveMemberRoles(),
          equals(<String>['owner', 'verified_merchant', 'educator']),
        );
        expect(ffiFacade.canClaimMerchantShop, isFalse);
        expect(ffiFacade.canSignClassroomAdminRequests, isTrue);
      },
    );

    test(
      'CR-SG-B5 & SEC-SG-03: RustFfiRuntimeFacade blocks embedded nsec1/ncryptsec1 before worker and bounds International search cache at 256 without caching own pubkey',
      () async {
        final RustFfiRuntimeFacade ffiFacade =
            RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700506000,
          executeNetworkInline: true,
        );
        addTearDown(() async => ffiFacade.disposeAndDrain());

        int workerCalls = 0;
        ffiFacade.workerHookForTest = (Uint8List cmdUtf8, String traceId) async {
          workerCalls++;
          final Map<String, dynamic> cmd =
              jsonDecode(utf8.decode(cmdUtf8)) as Map<String, dynamic>;
          if (cmd['command'] == 'search_international_profiles') {
            final int batch = int.tryParse(
                  (cmd['query'] as String? ?? '').replaceAll(RegExp(r'[^0-9]'), ''),
                ) ??
                0;
            final List<Map<String, dynamic>> batchProfiles =
                List<Map<String, dynamic>>.generate(20, (int idx) {
              final int n = batch * 20 + idx + 1;
              final String pk = n.toRadixString(16).padLeft(64, '0');
              return <String, dynamic>{
                'pubkey': pk,
                'npub': 'npub1${pk.substring(0, 8)}',
                'display_name': 'Builder $n',
                'about': 'Public Nostr builder',
                'is_following': false,
              };
            });
            return <String, dynamic>{
              'status': 'ok',
              'message': jsonEncode(<String, dynamic>{
                'profiles': batchProfiles,
              }),
              'trace_id': traceId,
            };
          }
          return <String, dynamic>{
            'status': 'ok',
            'message': '{}',
            'trace_id': traceId,
          };
        };

        // Embedded nsec1 & ncryptsec1 MUST be blocked in Dart BEFORE touching the worker!
        final InternationalProfileSearchResult embeddedNsec =
            await ffiFacade.searchInternationalProfiles('hello nsec1secretkey');
        expect(embeddedNsec.success, isFalse);
        expect(embeddedNsec.errorCode, equals('RELAY_SCOPE_LEAK_BLOCKED'));
        final InternationalProfileSearchResult embeddedNcrypt =
            await ffiFacade.searchInternationalProfiles('my NCRYPTSEC1payload');
        expect(embeddedNcrypt.success, isFalse);
        expect(embeddedNcrypt.errorCode, equals('RELAY_SCOPE_LEAK_BLOCKED'));
        expect(workerCalls, equals(0));

        // 15 search batches × 20 unique profiles = 300 distinct profiles -> cache MUST stay bounded <= 256!
        for (int b = 0; b < 15; b++) {
          final InternationalProfileSearchResult res =
              await ffiFacade.searchInternationalProfiles('builder$b');
          expect(res.success, isTrue);
          expect(res.profiles.length, equals(20));
        }
        expect(ffiFacade.cachedInternationalProfileCountForTest, lessThanOrEqualTo(256));
        expect(ffiFacade.cachedInternationalProfileCountForTest, equals(256));
      },
    );

    test(
      'Static hygiene guard: zero Icons.*/CupertinoIcons.*, zero DAG-03 in presentation/, zero BTCMap copy, zero legacy DM slop',
      () {
        final Directory libDir = Directory('lib');
        expect(libDir.existsSync(), isTrue);
        final List<File> dartFiles = libDir
            .listSync(recursive: true)
            .whereType<File>()
            .where((File f) => f.path.endsWith('.dart'))
            .toList();

        final RegExp iconsRe = RegExp(r'\b(Icons|CupertinoIcons)\.');
        final RegExp dag03Re = RegExp(
          r"import\s+'(?:dart:ffi|dart:io|dart:js_interop|[^']*core/security/|[^']*rust_ffi_runtime_facade\.dart)",
        );
        final RegExp btcMapUserRe = RegExp(r'BTCMap');
        for (final File f in dartFiles) {
          final String normPath = f.path.replaceAll('\\', '/');
          final String content = f.readAsStringSync();
          final String codeOnly = content
              .split('\n')
              .where((String line) => !line.trimLeft().startsWith('//'))
              .join('\n');
          expect(
            iconsRe.hasMatch(codeOnly),
            isFalse,
            reason: 'Disallowed Material/Cupertino Icons.* found in $normPath',
          );
          if (normPath.contains('/presentation/')) {
            expect(
              dag03Re.hasMatch(codeOnly),
              isFalse,
              reason: 'DAG-03 import violation found in $normPath',
            );
            expect(
              btcMapUserRe.hasMatch(codeOnly),
              isFalse,
              reason: 'User-facing BTCMap copy found in $normPath',
            );
          }
          expect(
            content.contains('Private end-to-end encrypted direct message'),
            isFalse,
            reason: 'Legacy DM slop still present in $normPath',
          );
        }
      },
    );
  });
}
