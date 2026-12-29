/// Comprehensive Verification Suite for `ADR-0006` §10:
/// Tab 4 Townsquare Feed, X-Style International Experience & Hybrid Group Chats.

import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/compose_sheets.dart';
import 'package:project_communty_app/presentation/screens/group_chat_sheet.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

class _RecordingScreenSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];

  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

void main() {
  group('1. ExternalMediaLinkSanitizer (Tier-2 Privacy & SSRF Guard)', () {
    test(
        'accepts valid public https URLs, classifies media vs links, and rejects unsafe/non-public URLs',
        () {
      final SanitizedExternalUrl? img = ExternalMediaLinkSanitizer.sanitizeUrl(
        'https://circular-economies.org/photos/market_day.jpg',
      );
      expect(img, isNotNull);
      expect(img!.isMediaLike, isTrue);
      expect(img.kind, ExternalUrlKind.image);
      expect(img.host, 'circular-economies.org');

      final SanitizedExternalUrl? vid = ExternalMediaLinkSanitizer.sanitizeUrl(
        'https://media.nostr.build/demo/clip.mp4',
      );
      expect(vid, isNotNull);
      expect(vid!.isMediaLike, isTrue);
      expect(vid.kind, ExternalUrlKind.video);

      final SanitizedExternalUrl? webLink =
          ExternalMediaLinkSanitizer.sanitizeUrl(
        'https://bitcoin.org/en/how-it-works',
      );
      expect(webLink, isNotNull);
      expect(webLink!.isMediaLike, isFalse);
      expect(webLink.kind, ExternalUrlKind.link);

      // Fail-closed rejections: schemes, IPs, localhost, private hosts, credentials, ports, BiDi
      const List<String> rejected = <String>[
        'javascript:alert(1)',
        'data:image/png;base64,AAAA',
        'vbscript:msgbox(1)',
        'http://bitcoin.org/insecure.jpg',
        'https://127.0.0.1/secret.png',
        'https://169.254.169.254/latest/meta-data/',
        'https://[::1]/local.png',
        'https://localhost/test.jpg',
        'https://relay.local/pic.webp',
        'https://admin.internal/photo.jpg',
        'https://user:pass@bitcoin.org/photo.jpg',
        'https://bitcoin.org:8443/photo.jpg',
        'https://bitcoin.org/\u202Eevil.jpg',
        'https://bitcoin.org/foo\\bar.jpg',
      ];
      for (final String bad in rejected) {
        expect(
          ExternalMediaLinkSanitizer.sanitizeUrl(bad),
          isNull,
          reason: 'Must reject unsafe URL: $bad',
        );
      }

      final List<String> tags = ExternalMediaLinkSanitizer.extractHashtags(
        'Building #Bitcoin and #Nostr in #bitcoin circular economies!',
      );
      expect(tags, equals(<String>['bitcoin', 'nostr']));
    });
  });

  group('2. Townsquare Feed, Thread Sheet, Repost, Event RSVP & Deal CTA', () {
    testWidgets(
        'Pinned announcement renders at top, Saved filter works, Thread replies publish, Repost/RSVP update live, and Deal CTA opens Market detail (NEVER 2100 sats payment sheet)',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
      );
      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();

      // Header pill renamed from DMs -> Chats
      expect(find.byKey(const Key('townsquare_chats_pill')), findsOneWidget);
      expect(find.text('Chats'), findsOneWidget);
      expect(find.text('DMs'), findsNothing);

      // Pinned Official Announcement renders at the top of Community All
      expect(
        find.byKey(const Key('pinned_post_badge_ts_announce_1')),
        findsOneWidget,
      );

      // Merchant Deal CTA opens MarketProductDetailSheet (ZERO hardcoded 2100 sats payment sheet!)
      await tester.ensureVisible(
        find.byKey(const Key('claim_deal_ts_discount_1')),
      );
      await tester.pumpAndSettle();
      expect(find.text('View Deal'), findsOneWidget);
      await tester.tap(find.byKey(const Key('claim_deal_ts_discount_1')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('market_product_detail_sheet')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('bitcoin_amount_sheet')), findsNothing);
      Navigator.of(
        tester.element(find.byKey(const Key('market_product_detail_sheet'))),
      ).pop();
      await tester.pumpAndSettle();

      // 1-Tap Repost increments count cleanly
      final int beforeReposts = facade
          .loadTownsquareFeed(scope: TownsquareScope.community)
          .firstWhere((TownsquarePostItem p) => p.id == 'ts_discount_1')
          .repostsCount;
      await tester.ensureVisible(
        find.byKey(const Key('repost_post_ts_discount_1')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('repost_post_ts_discount_1')));
      await tester.pumpAndSettle();
      final int afterReposts = facade
          .loadTownsquareFeed(scope: TownsquareScope.community)
          .firstWhere((TownsquarePostItem p) => p.id == 'ts_discount_1')
          .repostsCount;
      expect(afterReposts, equals(beforeReposts + 1));

      // Tapping Reply opens TownsquareThreadSheet and publishes a new reply
      await tester.tap(find.byKey(const Key('reply_post_ts_discount_1')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('townsquare_thread_sheet')), findsOneWidget);
      expect(
        find.text(
          'Picked up mangoes and sukuma wiki this morning — super fresh!',
        ),
        findsOneWidget,
      );
      await tester.enterText(
        find.byKey(const Key('thread_reply_input')),
        'Save me two mango baskets please!',
      );
      await tester.tap(find.byKey(const Key('thread_reply_send_btn')));
      await tester.pumpAndSettle();
      expect(find.text('Save me two mango baskets please!'), findsOneWidget);
      await tester.tap(find.byKey(const Key('townsquare_thread_close_btn')));
      await tester.pumpAndSettle();

      // Bookmark + reveal X-style collapsible Townsquare header + Saved filter (inside compact Filter sheet per `R-08`)
      await tester.tap(find.byKey(const Key('bookmark_post_ts_discount_1')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_filter_sheet_btn')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_filter_saved')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('townsquare_card_discount_ts_discount_1')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('townsquare_card_note_ts_note_1')),
        findsNothing,
      );

      // Events filter (inside compact Filter sheet per `R-08`) + live Going RSVP count increment (8 -> 9)
      await tester.tap(find.byKey(const Key('townsquare_filter_sheet_btn')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_filter_events')));
      await tester.pumpAndSettle();
      expect(find.text('8 going'), findsOneWidget);
      await tester.tap(find.byKey(const Key('event_rsvp_ts_event_1')));
      await tester.pumpAndSettle();
      expect(find.text('9 going'), findsOneWidget);
      expect(find.text('Going ✓'), findsNothing);
      expect(
        find.descendant(
          of: find.byKey(const Key('event_rsvp_ts_event_1')),
          matching: find.byWidgetPredicate(
            (Widget w) => w is KijijiStiftIcon && w.icon == StiftIconId.check,
          ),
        ),
        findsOneWidget,
      );

      expect(tester.takeException(), isNull);
    });
  });

  group('3. Redesigned Composer, Zero-GPS, International Privacy Card & Hashtags',
      () {
    testWidgets(
        'Community composer supports Post As Personal/Shop, decluttered X-style toolbar (zero Note pill, zero EXIF slop, zero Local Hub pill), Zero-GPS rejection, disabled BC-09 AI seam, and International shows direct validated Image.network + explicit warning + Add Photo button',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        activeMemberRoles: const <String>[
          'neighbor',
          'verified_merchant',
          'board_admin',
        ],
      );
      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();

      // Open Community composer -> shows Post As Personal/Shop + compact X-style toolbar (NO Note pill, NO Local Hub pill, NO EXIF slop!)
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('compose_scope_badge')), findsNothing);
      expect(find.text('Local Hub · Community Relay'), findsNothing);
      expect(
        find.textContaining('Location info is automatically removed'),
        findsNothing,
      );
      expect(find.byKey(const Key('compose_post_as_personal')), findsOneWidget);
      expect(find.byKey(const Key('compose_post_as_shop')), findsOneWidget);
      expect(find.byKey(const Key('compose_kind_note')), findsNothing);
      expect(find.byKey(const Key('compose_add_photo_btn')), findsOneWidget);
      expect(find.byKey(const Key('compose_kind_event')), findsOneWidget);
      expect(find.byKey(const Key('compose_kind_discount')), findsOneWidget);
      expect(find.byKey(const Key('compose_kind_announcement')), findsOneWidget);
      expect(find.byKey(const Key('polish_text_btn')), findsNothing);

      // Select Event & attempt raw GPS coordinates -> rejected with ZERO_GPS_VIOLATION
      await tester.tap(find.byKey(const Key('compose_kind_event')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('compose_event_title_input')),
        'Sunday Harvest Meetup',
      );
      await tester.ensureVisible(
        find.byKey(const Key('compose_event_location_input')),
      );
      await tester.enterText(
        find.byKey(const Key('compose_event_location_input')),
        '-1.2921, 36.8219',
      );
      await tester.ensureVisible(
        find.byKey(const Key('compose_post_content_input')),
      );
      await tester.enterText(
        find.byKey(const Key('compose_post_content_input')),
        'Bring baskets!',
      );
      await tester.drag(
        find.byKey(const Key('townsquare_compose_sheet')),
        const Offset(0, -320),
      );
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(const Key('compose_publish_btn')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('compose_publish_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('compose_error_banner')), findsOneWidget);
      expect(find.textContaining('ZERO_GPS_VIOLATION'), findsOneWidget);

      // Close Community composer and switch to International
      Navigator.of(
        tester.element(find.byKey(const Key('townsquare_compose_sheet'))),
      ).pop();
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('townsquare_scope_international')));
      await tester.pumpAndSettle();

      // Default showInternationalImages == true renders validated https:// image directly via Image.network!
      expect(
        find.byKey(const Key('intl_direct_image_ts_intl_1_0')),
        findsOneWidget,
      );
      final Iterable<Image> netImages = tester
          .widgetList<Image>(find.byType(Image))
          .where((Image img) => img.image is NetworkImage);
      expect(netImages, isNotEmpty);

      // Tapping #bitcoin hashtag chip filters International feed cleanly
      await tester.tap(find.byKey(const Key('post_hashtag_ts_intl_1_bitcoin')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('townsquare_card_note_ts_intl_1')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('townsquare_card_article_ts_intl_2')),
        findsNothing,
      );

      // Open International composer -> explicit warning banner, [Add <image>] enabled, NO Shop/Deal/Event/Pin
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('compose_international_warning_banner')),
        findsOneWidget,
      );
      expect(
        find.text(
          'Heads up: this post is public worldwide on Nostr and cannot be guaranteed deleted once relayed.',
        ),
        findsOneWidget,
      );
      expect(find.byKey(const Key('compose_add_photo_btn')), findsOneWidget);
      expect(find.byKey(const Key('compose_post_as_shop')), findsNothing);
      expect(find.byKey(const Key('compose_kind_discount')), findsNothing);
      expect(find.byKey(const Key('compose_kind_event')), findsNothing);
      expect(find.byKey(const Key('compose_kind_announcement')), findsNothing);
      expect(tester.takeException(), isNull);
    });
  });

  group('4. Moderation, Own-Post Delete, Mute User & Same-Scope Firewall', () {
    test('Fail-closed cross-scope repost/reply, non-author delete, non-steward pin/hide, and max-2 pin cap', () {
      final FakeAppRuntimeFacade member = FakeAppRuntimeFacade(
        activeMemberRoles: const <String>['neighbor'],
      );
      // Cross-scope repost Local -> International MUST fail closed
      final TownsquareActionResult crossRepost = member.repostTownsquarePost(
        postId: 'ts_note_1',
        scope: TownsquareScope.international,
      );
      expect(crossRepost.success, isFalse);
      expect(crossRepost.errorCode, 'RELAY_SCOPE_LEAK_BLOCKED');

      // Cross-scope reply Local -> International MUST fail closed
      final TownsquarePublishResult crossReply = member.replyToTownsquarePost(
        rootPostId: 'ts_note_1',
        scope: TownsquareScope.international,
        content: 'Attempting leak',
      );
      expect(crossReply.success, isFalse);
      expect(crossReply.errorCode, 'RELAY_SCOPE_LEAK_BLOCKED');

      // Non-author delete fails closed; own-post delete succeeds cleanly (`QA-TAB4-04`)
      final TownsquareActionResult nonAuthorDel = member.deleteTownsquarePost(
        postId: 'ts_note_1',
        scope: TownsquareScope.community,
      );
      expect(nonAuthorDel.success, isFalse);
      expect(nonAuthorDel.errorCode, 'RELAY_CHANNEL_ACL_DENIED');

      final TownsquarePublishResult ownNote = member.publishTownsquarePost(
        scope: TownsquareScope.community,
        content: 'Temporary note I will delete myself',
      );
      expect(ownNote.success, isTrue);
      expect(ownNote.post, isNotNull);
      final TownsquareActionResult ownDel = member.deleteTownsquarePost(
        postId: ownNote.post!.id,
        scope: TownsquareScope.community,
      );
      expect(ownDel.success, isTrue);
      expect(
        member
            .loadTownsquareFeed(scope: TownsquareScope.community)
            .any((TownsquarePostItem p) => p.id == ownNote.post!.id),
        isFalse,
      );

      // Input hygiene: raw HTML/script & BiDi overrides rejected fail-closed (`SEC-T4-07`)
      expect(
        member
            .publishTownsquarePost(
              scope: TownsquareScope.community,
              content: '<script>alert(1)</script>',
            )
            .errorCode,
        'CLASSROOM_RAW_HTML_REJECTED',
      );
      expect(
        member
            .publishTownsquarePost(
              scope: TownsquareScope.community,
              content: 'Hidden\u202Eoverride text',
            )
            .errorCode,
        'WALLET_INVOICE_MALFORMED',
      );

      // Non-steward Pin & Hide fail closed
      final TownsquareActionResult nonStewardPin = member.moderateTownsquarePost(
        postId: 'ts_note_1',
        action: 'pin',
      );
      expect(nonStewardPin.success, isFalse);
      expect(nonStewardPin.errorCode, 'RELAY_CHANNEL_ACL_DENIED');

      // Steward Pin enforces max 2 pinned posts & Hide hides post cleanly
      final FakeAppRuntimeFacade steward = FakeAppRuntimeFacade(
        activeMemberRoles: const <String>['board_admin'],
      );
      expect(
        steward.moderateTownsquarePost(postId: 'ts_note_1', action: 'pin').success,
        isTrue,
      );
      expect(
        steward.moderateTownsquarePost(postId: 'ts_event_1', action: 'pin').success,
        isTrue,
      );
      final List<TownsquarePostItem> pinnedAfter3 = steward
          .loadTownsquareFeed(scope: TownsquareScope.community)
          .where((TownsquarePostItem p) => p.isPinned)
          .toList();
      expect(pinnedAfter3.length, equals(2));

      expect(
        steward
            .moderateTownsquarePost(
              postId: 'ts_article_1',
              action: 'hide',
              reason: 'Duplicate post',
            )
            .success,
        isTrue,
      );
      expect(
        steward
            .loadTownsquareFeed(scope: TownsquareScope.community)
            .any((TownsquarePostItem p) => p.id == 'ts_article_1'),
        isFalse,
      );
    });

    testWidgets('Mute User hides author posts immediately with Undo restoration',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade();
      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('post_more_menu_ts_note_1')),
        220,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('townsquare_card_note_ts_note_1')),
        findsOneWidget,
      );

      await tester.tap(find.byKey(const Key('post_more_menu_ts_note_1')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('post_menu_mute_ts_note_1')));
      await tester.pumpAndSettle();

      expect(
        find.byKey(const Key('townsquare_card_note_ts_note_1')),
        findsNothing,
      );
      expect(
        find.byKey(const Key('mute_user_undo_snackbar')),
        findsOneWidget,
      );

      // Tap Undo -> author post reappears!
      await tester.tap(find.text('Undo'));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('townsquare_card_note_ts_note_1')),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
    });
  });

  group('5. Tourist Calm Read-Only UX & Strict Group Isolation', () {
    testWidgets(
        'Tourist sees calm read-only banner, no compose FAB, 0 groups in Chats, and no New Group Chat option',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade tourist = FakeAppRuntimeFacade(
        isMerchantOrStaff: false,
        activeMemberRoles: const <String>['tourist'],
      );
      expect(tourist.isActiveMemberTourist, isTrue);
      expect(tourist.loadChatGroups(), isEmpty);
      expect(
        tourist
            .publishTownsquarePost(
              scope: TownsquareScope.community,
              content: 'Blocked guest post',
            )
            .errorCode,
        'RELAY_CHANNEL_ACL_DENIED',
      );
      // SEC-T4-02: Tourist reply is ALWAYS blocked even if touristCanPostGeneral == true!
      final FakeAppRuntimeFacade touristWithGeneral = FakeAppRuntimeFacade(
        isMerchantOrStaff: false,
        activeMemberRoles: const <String>['tourist'],
        touristCanPostGeneral: true,
      );
      expect(
        touristWithGeneral
            .replyToTownsquarePost(
              rootPostId: 'ts_note_1',
              scope: TownsquareScope.community,
              content: 'Blocked guest reply',
            )
            .errorCode,
        'RELAY_CHANNEL_ACL_DENIED',
      );
      // SEC-T4-03: Tourist can DM Verified Merchants & Stewards, but NOT regular Neighbors!
      expect(
        tourist
            .sendPrivateDm(
              recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
              content: 'Hello regular neighbor',
            )
            .errorCode,
        'RELAY_CHANNEL_ACL_DENIED',
      );
      expect(
        tourist
            .sendPrivateDm(
              recipientPubkey: FakeAppRuntimeFacade.coachJohnPubkey,
              content: 'Hello community steward',
            )
            .success,
        isTrue,
      );
      expect(
        tourist
            .toggleEventRsvp(eventPostId: 'ts_event_1', going: true)
            .errorCode,
        'RELAY_CHANNEL_ACL_DENIED',
      );
      expect(
        tourist
            .createChatGroup(
              name: 'Guest Club',
              kind: ChatGroupKind.communityNip29,
            )
            .errorCode,
        'RELAY_CHANNEL_ACL_DENIED',
      );
      expect(
        tourist
            .archiveChatGroup(
              groupId: 'group-community-football',
              reason: 'Unauthorized guest archive',
            )
            .errorCode,
        'RELAY_CHANNEL_ACL_DENIED',
      );

      await tester.pumpWidget(SovereignCommunityApp(facade: tourist));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();

      // Calm guest banner visible, FAB hidden, Repost button hidden (`SEC-T4-08`)
      expect(
        find.byKey(const Key('townsquare_tourist_readonly_banner')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('primary_add_fab')), findsNothing);
      expect(find.byKey(const Key('repost_post_ts_note_1')), findsNothing);

      // Chats view shows 0 groups & FAB opens action sheet WITHOUT New Group Chat
      await tester.tap(find.byKey(const Key('townsquare_chats_pill')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('chats_section_official_groups')),
        findsNothing,
      );
      expect(
        find.byKey(const Key('chats_section_discover_groups')),
        findsNothing,
      );
      expect(find.byKey(const Key('primary_add_fab')), findsOneWidget);
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('chats_action_new_dm')), findsOneWidget);
      expect(find.byKey(const Key('chats_action_new_group')), findsNothing);

      // Opening New 1-on-1 Chat as Tourist shows calm guest notice & filters out non-merchant/steward neighbors
      await tester.tap(find.byKey(const Key('chats_action_new_dm')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('dm_tourist_picker_notice')), findsOneWidget);
      expect(
        find.descendant(
          of: find.byKey(const Key('dm_contact_picker_view')),
          matching: find.text('Amina Otieno'),
        ),
        findsNothing,
      );
      expect(
        find.descendant(
          of: find.byKey(const Key('dm_contact_picker_view')),
          matching: find.text('Coach John'),
        ),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
    });
  });

  group('6. Unified Chats, Hybrid Group Chats, Unread Tracking & FLAG_SECURE',
      () {
    test(
        'Private E2EE enforces 3..=25 unique participants, Community Group enforces slug/rate limit 3/24h, and Steward archive works ONLY on Community Groups (never Private E2EE)',
        () {
      final FakeAppRuntimeFacade steward = FakeAppRuntimeFacade(
        activeMemberRoles: const <String>['neighbor', 'board_admin'],
      );

      // Private E2EE with < 2 other members fails closed (`QA-TAB4-03`)
      final ChatGroupOperationResult tooSmall = steward.createChatGroup(
        name: 'Too Small',
        kind: ChatGroupKind.privateE2ee,
        memberPubkeys: const <String>[FakeAppRuntimeFacade.aminaPubkey],
      );
      expect(tooSmall.success, isFalse);
      expect(tooSmall.errorCode, 'RELAY_CHANNEL_ACL_DENIED');

      // Private E2EE upper bound: 24 peers + self (= 25 total) succeeds; 25 peers + self (= 26) denied (`QA-TAB4-04`)
      String hex64(int n) => n.toRadixString(16).padLeft(64, 'a');
      final List<String> peers24 = List<String>.generate(24, (int i) => hex64(i + 1));
      final ChatGroupOperationResult okMax25 = steward.createChatGroup(
        name: 'Max Twenty Five',
        kind: ChatGroupKind.privateE2ee,
        memberPubkeys: peers24,
      );
      expect(okMax25.success, isTrue);
      expect(okMax25.group!.memberCount, equals(25));

      final List<String> peers25 = List<String>.generate(25, (int i) => hex64(i + 100));
      final ChatGroupOperationResult tooLarge26 = steward.createChatGroup(
        name: 'Too Large Twenty Six',
        kind: ChatGroupKind.privateE2ee,
        memberPubkeys: peers25,
      );
      expect(tooLarge26.success, isFalse);
      expect(tooLarge26.errorCode, 'RELAY_CHANNEL_ACL_DENIED');

      // Reject `--` and trailing `-` in community group slugs (`SEC-T4-09`)
      expect(
        steward
            .createChatGroup(
              name: 'Double Dash',
              kind: ChatGroupKind.communityNip29,
              slug: 'group-bad--slug',
            )
            .errorCode,
        'RELAY_CHANNEL_ACL_DENIED',
      );
      expect(
        steward
            .createChatGroup(
              name: 'Trailing Dash',
              kind: ChatGroupKind.communityNip29,
              slug: 'group-badslug-',
            )
            .errorCode,
        'RELAY_CHANNEL_ACL_DENIED',
      );

      // Private E2EE with 2 unique neighbors (total 3) succeeds
      final ChatGroupOperationResult okPrivate = steward.createChatGroup(
        name: 'School Run',
        kind: ChatGroupKind.privateE2ee,
        memberPubkeys: const <String>[
          FakeAppRuntimeFacade.aminaPubkey,
          FakeAppRuntimeFacade.faithPubkey,
        ],
      );
      expect(okPrivate.success, isTrue);
      expect(okPrivate.group!.memberCount, equals(3));

      // Steward CANNOT archive a Private E2EE group!
      final ChatGroupOperationResult archivePrivate = steward.archiveChatGroup(
        groupId: okPrivate.group!.id,
        reason: 'Policy test',
      );
      expect(archivePrivate.success, isFalse);
      expect(archivePrivate.errorCode, 'RELAY_CHANNEL_ACL_DENIED');

      // Community group creation enforces 3/24h rate limit + reserved channel rejection
      expect(
        steward
            .createChatGroup(
              name: 'Reserved Attempt',
              kind: ChatGroupKind.communityNip29,
              slug: 'group-merchants',
            )
            .errorCode,
        'RELAY_CHANNEL_ACL_DENIED',
      );
      final ChatGroupOperationResult g1 = steward.createChatGroup(
        name: 'Garden Club',
        kind: ChatGroupKind.communityNip29,
      );
      final ChatGroupOperationResult g2 = steward.createChatGroup(
        name: 'Solar Repairs',
        kind: ChatGroupKind.communityNip29,
      );
      final ChatGroupOperationResult g3 = steward.createChatGroup(
        name: 'Choir Practice',
        kind: ChatGroupKind.communityNip29,
      );
      final ChatGroupOperationResult g4 = steward.createChatGroup(
        name: 'Fourth Blocked',
        kind: ChatGroupKind.communityNip29,
      );
      expect(g1.success, isTrue);
      expect(g2.success, isTrue);
      expect(g3.success, isTrue);
      expect(g4.success, isFalse);
      expect(g4.errorCode, 'RELAY_RATE_LIMITED');

      // Steward CAN archive a Community Group with reason -> disappears from loadChatGroups()
      final ChatGroupOperationResult archived = steward.archiveChatGroup(
        groupId: g1.group!.id,
        reason: 'Abusive spam',
      );
      expect(archived.success, isTrue);
      expect(
        steward.loadChatGroups().any((ChatGroupModel g) => g.id == g1.group!.id),
        isFalse,
      );
    });

    testWidgets(
        'Chats tab displays Official Groups, My Groups, DMs & Discover Groups, clears unread counts on open, and acquires FLAG_SECURE on Private E2EE GroupChatSheet',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        activeMemberRoles: const <String>['neighbor', 'verified_merchant'],
      );
      facade.injectIncomingDmForTest(
        peerPubkey: FakeAppRuntimeFacade.aminaPubkey,
        peerName: 'Amina Otieno',
        body: 'Meet at stall #4?',
      );
      facade.injectIncomingGroupMessageForTest(
        groupId: 'e2ee_school_parents',
        senderPubkey: FakeAppRuntimeFacade.faithPubkey,
        senderName: 'Educator Faith',
        body: 'School bus arrives at 07:40.',
      );
      expect(facade.totalUnreadChatsCount, equals(2));

      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();

      // Accurate total unread badge shows 2
      expect(
        find.descendant(
          of: find.byKey(const Key('townsquare_dms_unread_badge')),
          matching: find.text('2'),
        ),
        findsOneWidget,
      );

      // Open Chats view -> all 4 sections visible
      await tester.tap(find.byKey(const Key('townsquare_chats_pill')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('chats_section_official_groups')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('chats_section_my_groups')), findsOneWidget);
      expect(find.byKey(const Key('chats_section_dms')), findsOneWidget);
      expect(
        find.byKey(const Key('chats_section_discover_groups')),
        findsOneWidget,
      );

      // Open E2EE group -> clears its unread count (2 -> 1)
      await tester.tap(find.byKey(const Key('chat_group_card_e2ee_school_parents')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('group_chat_sheet')), findsOneWidget);
      expect(
        find.descendant(
          of: find.byKey(const Key('group_chat_sheet')),
          matching: find.text('School bus arrives at 07:40.'),
        ),
        findsOneWidget,
      );
      expect(facade.totalUnreadChatsCount, equals(1));
      await tester.tap(find.byKey(const Key('group_chat_close_btn')));
      await tester.pumpAndSettle();

      // Open DM thread -> clears DM unread count (1 -> 0) and header badge disappears!
      await tester.tap(
        find.byKey(
          const Key('dm_thread_card_${FakeAppRuntimeFacade.aminaPubkey}'),
        ),
      );
      await tester.pumpAndSettle();
      expect(facade.totalUnreadChatsCount, equals(0));
      await tester.tap(find.byKey(const Key('private_dms_close_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('townsquare_dms_unread_badge')), findsNothing);

      // Verify per-screen FLAG_SECURE acquires on Private E2EE GroupChatSheet and releases on dispose
      final _RecordingScreenSecurityTransport transport =
          _RecordingScreenSecurityTransport();
      final ScreenSecurityController controller = ScreenSecurityController(
        transport: transport,
        defaultSecure: false,
      );
      final ChatGroupModel e2eeGroup = facade
          .loadChatGroups()
          .firstWhere((ChatGroupModel g) => g.id == 'e2ee_school_parents');
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: GroupChatSheet(
              facade: facade,
              initialGroup: e2eeGroup,
              onStateChanged: () {},
              screenSecurity: controller,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(controller.activeSensitiveLocks, equals(1));
      expect(transport.calls, contains(true));
      await tester.pumpWidget(const MaterialApp(home: SizedBox.shrink()));
      await tester.pumpAndSettle();
      expect(controller.activeSensitiveLocks, equals(0));
      expect(transport.calls.last, isFalse);
      expect(tester.takeException(), isNull);
    });

    test('Empty Live Community Mode contains ZERO demo groups, posts, or replies',
        () {
      final FakeAppRuntimeFacade live = FakeAppRuntimeFacade(
        isLiveCommunityMode: true,
      );
      expect(live.loadTownsquareFeed(scope: TownsquareScope.community), isEmpty);
      expect(
        live.loadTownsquareFeed(scope: TownsquareScope.international),
        isEmpty,
      );
      expect(live.loadChatGroups(), isEmpty);
      expect(live.loadTownsquareReplies('ts_discount_1'), isEmpty);
      expect(live.totalUnreadChatsCount, equals(0));
    });

    test('Community switch cleanly wipes community-scoped feeds, groups, DMs, bookmarks & RSVPs (SEC-T4-09)',
        () {
      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade();
      facade.toggleSaveTownsquarePost(postId: 'ts_note_1', saved: true);
      expect(facade.loadSavedTownsquarePostIds(), contains('ts_note_1'));
      expect(facade.loadChatGroups(), isNotEmpty);

      final CommunityOperationResult joined = facade.joinCommunityWithInvite(
        relayUrl: 'wss://kilifi.circular.example',
        inviteCode: 'KIJIJI-KILIFI-2026',
      );
      expect(joined.success, isTrue);
      final CommunityOperationResult switched =
          facade.switchActiveCommunity(joined.community!.id);
      expect(switched.success, isTrue);
      expect(facade.loadTownsquareFeed(scope: TownsquareScope.community), isEmpty);
      expect(facade.loadChatGroups(), isEmpty);
      expect(facade.loadSavedTownsquarePostIds(), isEmpty);
      expect(facade.loadPrivateDms(), isEmpty);
    });
  });

  group('7. ADR-0006 §10.6 — All 8 Founder Polish Points & International Media',
      () {
    test(
        'NIP-25 Like toggle, same-scope firewall, Tourist local deny, BUD-03 Public Blossom upload & pure-Dart NIP-19 nevent1 Share Post link',
        () {
      final FakeAppRuntimeFacade member = FakeAppRuntimeFacade(
        activeMemberRoles: const <String>['neighbor'],
      );
      final TownsquareActionResult likeOn = member.toggleLikeTownsquarePost(
        postId: 'ts_note_1',
        scope: TownsquareScope.community,
      );
      expect(likeOn.success, isTrue);
      expect(likeOn.active, isTrue);
      expect(likeOn.count, equals(1));
      final TownsquareActionResult likeOff = member.toggleLikeTownsquarePost(
        postId: 'ts_note_1',
        scope: TownsquareScope.community,
      );
      expect(likeOff.success, isTrue);
      expect(likeOff.active, isFalse);
      expect(likeOff.count, equals(0));

      // Cross-scope like MUST fail closed!
      expect(
        member
            .toggleLikeTownsquarePost(
              postId: 'ts_note_1',
              scope: TownsquareScope.international,
            )
            .errorCode,
        equals('RELAY_SCOPE_LEAK_BLOCKED'),
      );

      // Tourist denied on LocalCommunity likes
      final FakeAppRuntimeFacade tourist = FakeAppRuntimeFacade(
        isMerchantOrStaff: false,
        activeMemberRoles: const <String>['tourist'],
      );
      expect(
        tourist
            .toggleLikeTownsquarePost(
              postId: 'ts_note_1',
              scope: TownsquareScope.community,
            )
            .errorCode,
        equals('RELAY_CHANNEL_ACL_DENIED'),
      );

      // International photo upload uses BUD-03 Public Blossom server (NEVER private community Blossom!)
      final Uint8List tinyPng = Uint8List.fromList(<int>[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
        0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54,
        0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
        0x0D, 0x0A, 0x2D, 0xB4,
        0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
      ]);
      expect(
        member.publicBlossomServerUrl,
        equals('https://blossom.primal.net'),
      );
      final TownsquarePublishResult intlPhoto = member.publishTownsquarePost(
        scope: TownsquareScope.international,
        content: 'Worldwide photo from circular hub!',
        photoBytesList: <Uint8List>[tinyPng],
      );
      expect(intlPhoto.success, isTrue);
      expect(intlPhoto.post!.photoBytesList.length, equals(1));
      expect(
        intlPhoto.post!.externalMediaUrls.first,
        startsWith('https://blossom.primal.net/'),
      );
      expect(
        intlPhoto.post!.externalMediaUrls.first,
        isNot(contains('media.kijiji.example')),
      );

      // Private community host rejected for Public Blossom Server config!
      expect(
        member
            .configureInternationalMedia(
              publicBlossomServerUrl: 'https://relay.kijiji.example',
            )
            .errorCode,
        equals('RELAY_SCOPE_LEAK_BLOCKED'),
      );
      expect(
        member
            .configureInternationalMedia(
              publicBlossomServerUrl: 'http://blossom.primal.net',
            )
            .errorCode,
        equals('WALLET_LNURL_SSRF_BLOCKED'),
      );
      expect(
        member
            .configureInternationalMedia(
              publicBlossomServerUrl: 'https://blossom.nostr.build/',
              showInternationalImages: false,
            )
            .success,
        isTrue,
      );
      expect(
        member.publicBlossomServerUrl,
        equals('https://blossom.nostr.build'),
      );
      expect(member.showInternationalImages, isFalse);

      // Share Post: Pure-Dart NIP-19 Bech32 nevent1 on International vs kijiji://community/post/ on Local
      final String hex64Event = 'a' * 64;
      final String hex64Author = 'b' * 64;
      final String intlShare = ExternalMediaLinkSanitizer.buildShareLinkForPost(
        postId: hex64Event,
        isInternational: true,
        authorPubkey: hex64Author,
      );
      expect(intlShare, startsWith('https://njump.me/nevent1'));
      expect(intlShare.length, greaterThan('https://njump.me/nevent1'.length + 60));

      final String localShare =
          ExternalMediaLinkSanitizer.buildShareLinkForPost(
        postId: hex64Event,
        isInternational: false,
        authorPubkey: hex64Author,
      );
      expect(localShare, equals('kijiji://community/post/$hex64Event'));
      expect(localShare, isNot(contains('njump.me')));
      expect(localShare, isNot(contains('relay.kijiji.example')));
    });

    testWidgets(
        'Like button, Community-only Report bar, Share Post menu, Home Agenda Going strip/dot, Settings International Media toggle & Public Blossom dialog, and Group Avatars vs no DM Avatars',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
        activeMemberRoles: const <String>['neighbor', 'verified_merchant'],
      );
      // Inject two consecutive messages from same sender in group + DM to verify grouping & avatars!
      facade.injectIncomingGroupMessageForTest(
        groupId: 'e2ee_school_parents',
        senderPubkey: FakeAppRuntimeFacade.faithPubkey,
        senderName: 'Educator Faith',
        body: 'First grouped update from Faith',
      );
      facade.injectIncomingGroupMessageForTest(
        groupId: 'e2ee_school_parents',
        senderPubkey: FakeAppRuntimeFacade.faithPubkey,
        senderName: 'Educator Faith',
        body: 'Second consecutive update from Faith',
      );
      facade.injectIncomingDmForTest(
        peerPubkey: FakeAppRuntimeFacade.aminaPubkey,
        peerName: 'Amina Otieno',
        body: 'Quick DM note from Amina',
      );

      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();

      // Initially 0 Going events -> green Home Agenda Going strip auto-hidden
      expect(find.byKey(const Key('home_agenda_going_strip')), findsNothing);

      // Go to Townsquare -> verify Like button & Community Report flag on non-own post + Share Post in ...
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();

      await tester.scrollUntilVisible(
        find.byKey(const Key('like_post_ts_note_1')),
        220,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('report_post_ts_note_1')), findsOneWidget);
      await tester.tap(find.byKey(const Key('like_post_ts_note_1')));
      await tester.pumpAndSettle();
      expect(
        facade
            .loadTownsquareFeed(scope: TownsquareScope.community)
            .firstWhere((TownsquarePostItem p) => p.id == 'ts_note_1')
            .isLikedByMe,
        isTrue,
      );

      // Share Post in ... menu on Local Community
      await tester.ensureVisible(
        find.byKey(const Key('post_more_menu_ts_note_1')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('post_more_menu_ts_note_1')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('post_menu_share_ts_note_1')), findsOneWidget);
      expect(
        find.byKey(const Key('post_menu_report_ts_note_1')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('post_menu_share_ts_note_1')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('share_post_copied_snackbar')),
        findsOneWidget,
      );

      // RSVP Going on ts_event_1 -> switch to Tab 1 Home -> green Going strip, green dot & Going pill appear!
      await tester.scrollUntilVisible(
        find.byKey(const Key('event_rsvp_ts_event_1')),
        240,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('event_rsvp_ts_event_1')));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('dock_tab_home')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('home_agenda_going_strip')),
        220,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('home_agenda_going_strip')), findsOneWidget);
      expect(
        find.byKey(const Key('home_agenda_day_going_dot_2')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('home_agenda_day_2')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('home_agenda_event_going_pill_ts_event_1')),
        findsOneWidget,
      );

      // Tap Home Agenda Going strip -> jumps directly to Townsquare Events!
      await tester.tap(find.byKey(const Key('home_agenda_going_strip')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('event_rsvp_ts_event_1')), findsOneWidget);

      // Switch to International -> ZERO Report flag button & ZERO Report Post in ... menu, Share Post present!
      await tester.tap(find.byKey(const Key('townsquare_scope_international')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('report_post_ts_intl_1')), findsNothing);
      expect(find.byKey(const Key('like_post_ts_intl_1')), findsOneWidget);
      await tester.tap(find.byKey(const Key('post_more_menu_ts_intl_1')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('post_menu_report_ts_intl_1')), findsNothing);
      expect(find.byKey(const Key('post_menu_mute_ts_intl_1')), findsOneWidget);
      expect(
        find.byKey(const Key('post_menu_share_ts_intl_1')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('post_menu_share_ts_intl_1')));
      await tester.pumpAndSettle();

      // Open Chats -> GroupChatSheet shows tappable 28px avatar ONLY on first grouped message of sender run!
      await tester.tap(find.byKey(const Key('townsquare_chats_pill')));
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const Key('chat_group_card_e2ee_school_parents')),
      );
      await tester.pumpAndSettle();
      final List<GroupChatMessageModel> grpMsgs =
          facade.loadGroupChatMessages('e2ee_school_parents');
      final GroupChatMessageModel firstFaith = grpMsgs.firstWhere(
        (GroupChatMessageModel m) =>
            m.body == 'First grouped update from Faith',
      );
      final GroupChatMessageModel secondFaith = grpMsgs.firstWhere(
        (GroupChatMessageModel m) =>
            m.body == 'Second consecutive update from Faith',
      );
      expect(
        find.byKey(Key('group_msg_avatar_${firstFaith.id}')),
        findsOneWidget,
      );
      expect(
        find.byKey(Key('group_msg_avatar_${secondFaith.id}')),
        findsNothing,
      );
      await tester.tap(find.byKey(const Key('group_chat_close_btn')));
      await tester.pumpAndSettle();

      // Open 1-on-1 DM -> ZERO group avatars!
      await tester.tap(
        find.byKey(
          const Key('dm_thread_card_${FakeAppRuntimeFacade.aminaPubkey}'),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        find.byWidgetPredicate(
          (Widget w) =>
              w.key is ValueKey<String> &&
              (w.key! as ValueKey<String>).value.startsWith('group_msg_avatar_'),
        ),
        findsNothing,
      );
      await tester.tap(find.byKey(const Key('private_dms_close_btn')));
      await tester.pumpAndSettle();

      // Settings -> Privacy & Safety -> International Media card: toggle Show photos OFF & verify International falls back to privacy link card!
      await tester.tap(find.byKey(const Key('dock_tab_settings')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_privacy_safety_tile')),
        240,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_intl_images_switch')),
        180,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('settings_intl_images_switch')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('settings_intl_images_switch')));
      await tester.pumpAndSettle();
      expect(facade.showInternationalImages, isFalse);

      // Edit Public Blossom Server dialog: reject private relay, save valid https://blossom.nostr.build
      await tester.scrollUntilVisible(
        find.byKey(const Key('settings_public_blossom_row')),
        120,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings_public_blossom_row')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('settings_public_blossom_dialog')),
        findsOneWidget,
      );
      await tester.enterText(
        find.byKey(const Key('settings_public_blossom_input')),
        'https://relay.kijiji.example',
      );
      await tester.tap(find.byKey(const Key('settings_public_blossom_save_btn')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('settings_public_blossom_error')),
        findsOneWidget,
      );
      await tester.enterText(
        find.byKey(const Key('settings_public_blossom_input')),
        'https://blossom.nostr.build',
      );
      await tester.tap(find.byKey(const Key('settings_public_blossom_save_btn')));
      await tester.pumpAndSettle();
      expect(
        facade.publicBlossomServerUrl,
        equals('https://blossom.nostr.build'),
      );
      await tester.tap(find.byKey(const Key('settings_privacy_safety_close_btn')));
      await tester.pumpAndSettle();

      // Return to Townsquare International -> direct Image.network is OFF, privacy link card is rendered!
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_scope_international')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('intl_direct_image_ts_intl_1_0')),
        findsNothing,
      );
      expect(
        find.byKey(const Key('external_media_privacy_card')),
        findsOneWidget,
      );
      final Iterable<Image> netImagesAfterOptOut = tester
          .widgetList<Image>(find.byType(Image))
          .where((Image img) => img.image is NetworkImage);
      expect(netImagesAfterOptOut, isEmpty);
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        'Remediation pass (CR Blocking #1/#2, SEC-S106-01, SEC-S106-03, Minor #4/#5/#6): International photoBytesList + web link both render, blockedHosts strips private hosts, extensionless imeta image renders, International Add Photo opens picker, Tourist Like denied both scopes & live-mode unuploaded International photo fails closed',
        (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final Uint8List tinyPng = Uint8List.fromList(<int>[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
        0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54,
        0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
        0x0D, 0x0A, 0x2D, 0xB4,
        0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
      ]);

      // 1. SEC-S106-01: ExternalMediaLinkSanitizer rejects private community hosts when in blockedHosts
      //    and Minor #5: forceImageKind classifies extensionless Blossom URL as image!
      final Set<String> privHosts = <String>{
        'relay.kijiji.example',
        'media.kijiji.example',
      };
      expect(
        ExternalMediaLinkSanitizer.sanitizeUrl(
          'https://media.kijiji.example/blossom/${'a' * 64}.jpg',
          blockedHosts: privHosts,
        ),
        isNull,
      );
      expect(
        ExternalMediaLinkSanitizer.extractSanitizedUrls(
          'Leak https://relay.kijiji.example/img.png and ok https://bitcoin.org',
          blockedHosts: privHosts,
        ),
        equals(<String>['https://bitcoin.org']),
      );
      final SanitizedExternalUrl? extensionlessImg =
          ExternalMediaLinkSanitizer.sanitizeUrl(
        'https://blossom.primal.net/${'d' * 64}',
        blockedHosts: privHosts,
        forceImageKind: true,
      );
      expect(extensionlessImg, isNotNull);
      expect(extensionlessImg!.kind, equals(ExternalUrlKind.image));

      // 2. SEC-S106-03: Tourist Like denied consistently across BOTH scopes (Local + International)
      final FakeAppRuntimeFacade tourist = FakeAppRuntimeFacade(
        isMerchantOrStaff: false,
        activeMemberRoles: const <String>['tourist'],
      );
      expect(
        tourist
            .toggleLikeTownsquarePost(
              postId: 'ts_note_1',
              scope: TownsquareScope.community,
            )
            .errorCode,
        equals('RELAY_CHANNEL_ACL_DENIED'),
      );
      expect(
        tourist
            .toggleLikeTownsquarePost(
              postId: 'ts_intl_1',
              scope: TownsquareScope.international,
            )
            .errorCode,
        equals('RELAY_CHANNEL_ACL_DENIED'),
      );

      // Verify Tourist hides Like button on International feed too!
      await tester.pumpWidget(SovereignCommunityApp(facade: tourist));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_scope_international')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('like_post_ts_intl_1')), findsNothing);

      // 3. CR Blocking #2: Live-mode unuploaded International photoBytesList MUST fail closed (0 dead 404 URLs!)
      final FakeAppRuntimeFacade liveFacade = FakeAppRuntimeFacade(
        isLiveCommunityMode: true,
      );
      final TownsquarePublishResult liveUnuploaded =
          liveFacade.publishTownsquarePost(
        scope: TownsquareScope.international,
        content: 'Must not publish unuploaded dead URL',
        photoBytesList: <Uint8List>[tinyPng],
      );
      expect(liveUnuploaded.success, isFalse);
      expect(liveUnuploaded.errorCode, equals('MEDIA_UPLOAD_FAILED'));

      // 4. CR Blocking #1: International post with photoBytesList + https://bitcoin.org renders BOTH photo AND link card (feed + thread!)
      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
        walletBackupState: WalletBackupState.active,
      );
      final TownsquarePublishResult intlCombined = facade.publishTownsquarePost(
        scope: TownsquareScope.international,
        content:
            'Field notes from hub + open guide https://bitcoin.org and private leak https://media.kijiji.example/secret.jpg',
        photoBytesList: <Uint8List>[tinyPng],
      );
      expect(intlCombined.success, isTrue);
      final String combinedId = intlCombined.post!.id;
      expect(
        intlCombined.post!.externalMediaUrls,
        isNot(contains('https://media.kijiji.example/secret.jpg')),
      );
      expect(
        intlCombined.post!.externalMediaUrls,
        contains('https://bitcoin.org'),
      );

      await tester.pumpWidget(SovereignCommunityApp(facade: facade));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_scope_international')));
      await tester.pumpAndSettle();

      // Both in-memory photo AND bitcoin.org web link card render on International feed!
      expect(find.byKey(Key('post_photo_${combinedId}_0')), findsOneWidget);
      expect(
        find.descendant(
          of: find.byKey(Key('townsquare_card_note_$combinedId')),
          matching: find.text('bitcoin.org'),
        ),
        findsOneWidget,
      );

      // Open Thread Sheet -> both thread photo strip AND bitcoin.org web link card render!
      await tester.tap(find.byKey(Key('post_card_tap_$combinedId')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('thread_photo_tile_0')), findsOneWidget);
      expect(
        find.descendant(
          of: find.byKey(const Key('townsquare_thread_sheet')),
          matching: find.text('bitcoin.org'),
        ),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('townsquare_thread_close_btn')));
      await tester.pumpAndSettle();

      // 5. CR Blocking #1: International [Add <image>] opens photo picker (no longer early-returning on _isInternational!)
      //    AND live Web Companion shows calm inline notice instead of publishing dead URL!
      int pickerCalls = 0;
      List<Uint8List>? publishedBytes;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: TownsquareComposeSheet(
              scope: TownsquareScope.international,
              communityShortName: 'Local Hub',
              pickPhotoOverride: () async {
                pickerCalls += 1;
                return PickedProfileImage(
                  bytes: Uint8List.fromList(tinyPng),
                  mimeType: 'image/png',
                );
              },
              onPublishRich: ({
                required String content,
                required TownsquarePostKind postKind,
                required ProfileSlot authorSlot,
                int? discountPercent,
                List<Uint8List>? photoBytesList,
                List<String>? imageRefs,
                String? linkedListingId,
                int? discountExpiresAtUnix,
                String? eventTitle,
                int? eventStartUnix,
                String? eventLocationLabel,
                bool pinAnnouncement = false,
              }) {
                publishedBytes = photoBytesList;
                return const TownsquarePublishResult(
                  success: true,
                  message: 'Published',
                );
              },
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('compose_add_photo_btn')));
      await tester.pumpAndSettle();
      expect(pickerCalls, equals(1));
      expect(find.text('Add (1/4)'), findsOneWidget);
      await tester.enterText(
        find.byKey(const Key('compose_post_content_input')),
        'Picked photo on International!',
      );
      await tester.tap(find.byKey(const Key('compose_publish_btn')));
      await tester.pumpAndSettle();
      expect(publishedBytes, isNotNull);
      expect(publishedBytes!.length, equals(1));

      // Live Web Companion shows calm inline notice on International [Add <image>]
      await tester.pumpWidget(
        MaterialApp(
          key: const Key('live_web_compose_test_app'),
          home: Scaffold(
            body: TownsquareComposeSheet(
              scope: TownsquareScope.international,
              communityShortName: 'Local Hub',
              isWebSurface: true,
              isLiveNetworkEnabled: true,
              onPublish: ({required String content, int? discountPercent}) =>
                  const TownsquarePublishResult(success: true, message: 'OK'),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('compose_add_photo_btn')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('compose_error_banner')), findsOneWidget);
      expect(
        find.textContaining('require the Android/iOS app'),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
    });
  });
}
