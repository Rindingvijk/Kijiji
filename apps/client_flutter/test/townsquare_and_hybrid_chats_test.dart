/// Comprehensive Verification Suite for `ADR-0006` §10:
/// Tab 4 Townsquare Feed, X-Style International Experience & Hybrid Group Chats.

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/group_chat_sheet.dart';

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

      // Bookmark + Saved filter
      await tester.tap(find.byKey(const Key('bookmark_post_ts_discount_1')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('townsquare_filter_saved')),
      );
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

      // Events filter + live Going RSVP count increment (8 -> 9)
      await tester.ensureVisible(
        find.byKey(const Key('townsquare_filter_events')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('townsquare_filter_events')));
      await tester.pumpAndSettle();
      expect(find.text('8 going'), findsOneWidget);
      await tester.tap(find.byKey(const Key('event_rsvp_ts_event_1')));
      await tester.pumpAndSettle();
      expect(find.text('9 going'), findsOneWidget);
      expect(find.text('Going ✓'), findsOneWidget);

      expect(tester.takeException(), isNull);
    });
  });

  group('3. Redesigned Composer, Zero-GPS, International Privacy Card & Hashtags',
      () {
    testWidgets(
        'Community composer supports Post As Personal/Shop, 4 post types, Zero-GPS rejection, disabled BC-09 AI seam, and International shows explicit Dutch warning + privacy-safe external link card with 0 Image.network',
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

      // Open Community composer -> shows Post As Personal/Shop + all 4 types; BC-09 polish hidden by default
      await tester.tap(find.byKey(const Key('primary_add_fab')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('compose_post_as_personal')), findsOneWidget);
      expect(find.byKey(const Key('compose_post_as_shop')), findsOneWidget);
      expect(find.byKey(const Key('compose_kind_note')), findsOneWidget);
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
      await tester.enterText(
        find.byKey(const Key('compose_event_location_input')),
        '-1.2921, 36.8219',
      );
      await tester.enterText(
        find.byKey(const Key('compose_post_content_input')),
        'Bring baskets!',
      );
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

      // Privacy-safe external media card renders with ZERO Image.network widgets!
      expect(
        find.byKey(const Key('external_media_privacy_card')),
        findsOneWidget,
      );
      expect(find.byType(Image), findsWidgets); // local demo article asset only
      final Iterable<Image> netImages = tester
          .widgetList<Image>(find.byType(Image))
          .where((Image img) => img.image is NetworkImage);
      expect(netImages, isEmpty);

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

      // Open International composer -> explicit warning banner, NO Shop selector, NO Deal/Event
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
      expect(find.byKey(const Key('compose_post_as_shop')), findsNothing);
      expect(find.byKey(const Key('compose_kind_discount')), findsNothing);
      expect(find.byKey(const Key('compose_upload_photo_btn')), findsNothing);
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
}
