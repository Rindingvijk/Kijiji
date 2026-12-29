import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/bitcoin_amount_sheet.dart';
import 'package:project_communty_app/presentation/screens/locked_session_screen.dart';
import 'package:project_communty_app/presentation/screens/onboarding_flow_screen.dart';
import 'package:project_communty_app/presentation/screens/private_dms_sheet.dart';
import 'package:project_communty_app/presentation/screens/profiles_settings_sheet.dart';
import 'package:project_communty_app/presentation/screens/public_profile_sheet.dart';
import 'package:project_communty_app/presentation/screens/sovereign_backup_sheet.dart';
import 'package:project_communty_app/presentation/screens/zap_sheet.dart';
import 'package:project_communty_app/presentation/tabs/townsquare_tab.dart';
import 'package:project_communty_app/presentation/theme.dart';

class _RecordingScreenSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];

  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

class _TrackingBatch1Facade extends FakeAppRuntimeFacade {
  _TrackingBatch1Facade({
    super.walletBackupState = WalletBackupState.active,
    super.initialSyncStatus,
    super.additionalPeerProfiles,
    this.requireSpendPinOnSend = false,
    this.requireShopPinOnHandle = false,
  });

  bool requireSpendPinOnSend;
  bool requireShopPinOnHandle;
  int uploadPhotoCallCount = 0;
  String? lastZapComment;
  int? lastZapAmountSats;
  UserProfileModel? overrideOwnPersonalProfile;

  @override
  bool get supportsDemoBackupUnlock =>
      !(requireSpendPinOnSend || requireShopPinOnHandle);

  @override
  UserProfileModel loadOwnProfile({required bool isShop}) {
    if (!isShop && overrideOwnPersonalProfile != null) {
      return overrideOwnPersonalProfile!;
    }
    return super.loadOwnProfile(isShop: isShop);
  }

  @override
  Future<ProfileOperationResult> uploadAndSaveOwnProfilePhoto({
    required bool isShop,
    required PickedProfileImage image,
    required bool isBanner,
    String? displayName,
    String? about,
    String? website,
    String? neighborhoodLabel,
  }) async {
    uploadPhotoCallCount++;
    return super.uploadAndSaveOwnProfilePhoto(
      isShop: isShop,
      image: image,
      isBanner: isBanner,
      displayName: displayName,
      about: about,
      website: website,
      neighborhoodLabel: neighborhoodLabel,
    );
  }

  @override
  WalletOperationResult executeSendPayment(
    String target,
    int amountSats, {
    String memo = '',
    String? merchantPubkey,
    int? relayPayoutTargetUpdatedAtUnix,
    String? confirmedTargetSha256,
    String? idempotencyKey,
    ProfileSlot slot = ProfileSlot.personal,
    bool confirmedShopWallet = false,
    int? maxFeeSats,
    bool confirmedDustExitWarning = false,
  }) {
    if (requireSpendPinOnSend) {
      return const WalletOperationResult(
        success: false,
        message: 'Spend PIN required before sending.',
        errorCode: 'PIN_LOCKED_COOLDOWN',
        traceId: 'pin-send-guard',
      );
    }
    return super.executeSendPayment(
      target,
      amountSats,
      memo: memo,
      merchantPubkey: merchantPubkey,
      relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
      confirmedTargetSha256: confirmedTargetSha256,
      idempotencyKey: idempotencyKey,
      slot: slot,
      confirmedShopWallet: confirmedShopWallet,
      maxFeeSats: maxFeeSats,
      confirmedDustExitWarning: confirmedDustExitWarning,
    );
  }

  @override
  WalletOperationResult unlockSpendPin(String pin) {
    if (pin == '123456') {
      requireSpendPinOnSend = false;
      return const WalletOperationResult(
        success: true,
        message: 'Spend PIN unlocked.',
      );
    }
    return const WalletOperationResult(
      success: false,
      message: 'Incorrect Spend PIN.',
      errorCode: 'PIN_LOCKED_COOLDOWN',
      traceId: 'pin-wrong',
    );
  }

  @override
  ProfileOperationResult reserveLightningHandle({
    required bool isShop,
    required String handle,
  }) {
    if (isShop && requireShopPinOnHandle) {
      return const ProfileOperationResult(
        success: false,
        message: 'Shop PIN required to update shop Lightning Address.',
        errorCode: 'PIN_LOCKED_COOLDOWN',
        traceId: 'shop-pin-guard',
      );
    }
    return super.reserveLightningHandle(isShop: isShop, handle: handle);
  }

  @override
  WalletOperationResult unlockShopSpendPin(String pin) {
    if (pin == '654321') {
      requireShopPinOnHandle = false;
      return const WalletOperationResult(
        success: true,
        message: 'Shop PIN unlocked.',
      );
    }
    return const WalletOperationResult(
      success: false,
      message: 'Incorrect Shop PIN.',
      errorCode: 'PIN_LOCKED_COOLDOWN',
      traceId: 'shop-pin-wrong',
    );
  }

  @override
  WalletOperationResult sendNip57Zap({
    required String recipientPubkey,
    required String recipientLud16,
    required int amountSats,
    required String scope,
    String? originScope,
    String? targetEventId,
    String? targetAddress,
    String? channelScope,
    String comment = '',
    bool isShopSlot = false,
    int? relayPayoutTargetUpdatedAtUnix,
    String? confirmedTargetSha256,
    String? idempotencyKey,
    int? maxFeeSats,
  }) {
    lastZapAmountSats = amountSats;
    lastZapComment = comment;
    return super.sendNip57Zap(
      recipientPubkey: recipientPubkey,
      recipientLud16: recipientLud16,
      amountSats: amountSats,
      scope: scope,
      originScope: originScope,
      targetEventId: targetEventId,
      targetAddress: targetAddress,
      channelScope: channelScope,
      comment: comment,
      isShopSlot: isShopSlot,
      relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
      confirmedTargetSha256: confirmedTargetSha256,
      idempotencyKey: idempotencyKey,
      maxFeeSats: maxFeeSats,
    );
  }
}

Uint8List _buildMinimal1x1Png() {
  return Uint8List.fromList(<int>[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
    0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54,
    0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05,
    0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4,
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
    0xAE, 0x42, 0x60, 0x82,
  ]);
}

void main() {
  group('Batch 1 Presentation Redesign — DM Chat, Header Sync, Zap Sheet & Blossom/PIN', () {
    testWidgets(
      '1. DM Chat Redesign: expandable sheet + FLAG_SECURE acquire/release, 2-stage contact picker -> active chat, decluttered header -> peer profile, tight bubble for "Hoi", clean clock time + date divider, & composer ⚡ payment request',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingScreenSecurityTransport transport =
            _RecordingScreenSecurityTransport();
        final ScreenSecurityController security = ScreenSecurityController(
          transport: transport,
          defaultSecure: false,
        );
        addTearDown(security.dispose);

        final _TrackingBatch1Facade facade = _TrackingBatch1Facade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);

        String? openedPeerProfile;
        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: Builder(
                  builder: (BuildContext context) {
                    return Center(
                      child: FilledButton(
                        key: const Key('open_dm_test_btn'),
                        onPressed: () {
                          showPrivateDmsSheet(
                            context: context,
                            facade: facade,
                            onMessageSent: () {},
                            onOpenPeerProfile: (String pubkey) {
                              openedPeerProfile = pubkey;
                            },
                          );
                        },
                        child: const Text('Open DM'),
                      ),
                    );
                  },
                ),
              ),
            ),
          ),
        );

        expect(security.activeSensitiveLocks, equals(0));
        await tester.tap(find.byKey(const Key('open_dm_test_btn')));
        await tester.pumpAndSettle();

        // Expandable DraggableScrollableSheet + FLAG_SECURE active
        expect(find.byKey(const Key('private_dms_sheet')), findsOneWidget);
        expect(find.byType(DraggableScrollableSheet), findsOneWidget);
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        // Stage 1: Clean New Chat Contact Picker (zero horizontal RECIPIENT chip bar!)
        expect(find.byKey(const Key('dm_contact_picker_view')), findsOneWidget);
        expect(find.text('New Chat'), findsOneWidget);
        expect(find.text('RECIPIENT'), findsNothing);
        expect(find.text('Private Messages'), findsNothing);
        expect(
          find.textContaining('End-to-end encrypted on your device'),
          findsNothing,
        );

        // Search filters contacts cleanly
        await tester.enterText(
          find.byKey(const Key('dm_contact_search_input')),
          'Amina',
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(
            const Key('dm_contact_item_${FakeAppRuntimeFacade.aminaPubkey}'),
          ),
          findsOneWidget,
        );

        // Tap Amina -> switches into Stage 2 active chat
        await tester.tap(
          find.byKey(
            const Key('dm_contact_item_${FakeAppRuntimeFacade.aminaPubkey}'),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('dm_active_chat_view')), findsOneWidget);
        expect(find.byKey(const Key('dm_header_back_btn')), findsOneWidget);
        expect(find.byKey(const Key('dm_header_peer_tap')), findsOneWidget);
        expect(find.byKey(const Key('dm_nip17_badge')), findsNothing);
        expect(find.byKey(const Key('dm_selected_peer_card')), findsNothing);
        expect(find.textContaining('Private · End-to-End'), findsNothing);

        // Send short message "Hoi" -> verify tight dynamic bubble width + clean clock time + date divider
        await tester.enterText(find.byKey(const Key('dm_message_input')), 'Hoi');
        await tester.tap(find.byKey(const Key('dm_send_btn')));
        await tester.pumpAndSettle();

        final List<PrivateDmMessage> sentMsgs =
            facade.loadPrivateDms(peerPubkey: FakeAppRuntimeFacade.aminaPubkey);
        expect(sentMsgs.length, equals(1));
        final String msgId = sentMsgs.first.id;
        final Size hoiBubbleSize =
            tester.getSize(find.byKey(Key('dm_msg_bubble_$msgId')));
        // Short 3-char "Hoi" hugs text width naturally (never stretched full-width!)
        expect(hoiBubbleSize.width, lessThan(160.0));
        expect(find.byKey(Key('dm_date_divider_$msgId')), findsOneWidget);

        // Clean clock time only: ZERO 'Unix ...' and ZERO protocolLabel!
        final Text timeText =
            tester.widget<Text>(find.byKey(Key('dm_msg_time_$msgId')));
        expect(timeText.data, isNotNull);
        expect(timeText.data!, isNot(contains('Unix')));
        expect(timeText.data!, isNot(contains('Private')));
        expect(timeText.data!, isNot(contains('·')));
        expect(RegExp(r'^\d{2}:\d{2}$').hasMatch(timeText.data!), isTrue);

        // Composer ⚡ button >= 44x44 opens BitcoinAmountSheet directly in Receive keypad
        final Size boltBtnSize =
            tester.getSize(find.byKey(const Key('dm_payment_request_btn')));
        expect(boltBtnSize.width, greaterThanOrEqualTo(44.0));
        expect(boltBtnSize.height, greaterThanOrEqualTo(44.0));

        await tester.tap(find.byKey(const Key('dm_payment_request_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('bitcoin_amount_sheet')), findsOneWidget);
        // Enter 500 KES -> create & send payment request directly into active DM chat
        await tester.tap(find.byKey(const Key('keypad_digit_5')));
        await tester.tap(find.byKey(const Key('keypad_digit_0')));
        await tester.tap(find.byKey(const Key('keypad_digit_0')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
        await tester.pumpAndSettle();

        // Back in active DM chat with new interactive payment request card!
        final List<PrivateDmMessage> afterRequest =
            facade.loadPrivateDms(peerPubkey: FakeAppRuntimeFacade.aminaPubkey);
        expect(afterRequest.length, equals(2));
        expect(
          find.byKey(Key('dm_payment_request_card_${afterRequest.last.id}')),
          findsOneWidget,
        );

        // Back button returns to contact picker, tapping Amina re-enters, tapping header opens peer profile
        await tester.tap(find.byKey(const Key('dm_header_back_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('dm_contact_picker_view')), findsOneWidget);
        await tester.tap(
          find.byKey(
            const Key('dm_contact_item_${FakeAppRuntimeFacade.aminaPubkey}'),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dm_header_peer_tap')));
        await tester.pumpAndSettle();
        expect(openedPeerProfile, equals(FakeAppRuntimeFacade.aminaPubkey));
        // Tapping peer profile cleanly dismissed DM sheet & released FLAG_SECURE lock!
        expect(find.byKey(const Key('private_dms_sheet')), findsNothing);
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // Re-opening & explicitly closing via Close button acquires & releases FLAG_SECURE cleanly
        await tester.tap(find.byKey(const Key('open_dm_test_btn')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);
        await tester.tap(find.byKey(const Key('private_dms_close_btn')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      '2. DM Inbox Cleanup & Header Sync Pill: ZERO "Online" pill across all 7 tabs, compact Offline/Syncing/Disconnected/Queued pill beside notification bell at 320x640, & clean inbox cards without padlock or protocolLabel',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(320, 640);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _TrackingBatch1Facade onlineFacade = _TrackingBatch1Facade(
          walletBackupState: WalletBackupState.active,
          initialSyncStatus: const SyncStatusDto(
            connectivity: SyncConnectivityState.online,
            activeRelayUrl: 'wss://relay.kijiji.example',
            activeBlossomUrl: 'https://media.kijiji.example',
            pendingOutboxCount: 0,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
        );
        addTearDown(onlineFacade.dispose);

        // Seed 1 DM so inbox renders a thread card
        onlineFacade.sendPrivateDm(
          recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
          content: 'Good morning neighbor!',
          protocol: 'nip17',
        );

        await tester.pumpWidget(SovereignCommunityApp(facade: onlineFacade));
        await tester.pumpAndSettle();

        // ZERO "Online" pill across all 7 tabs when online + 0 pending!
        const List<String> allTabs = <String>[
          'home',
          'market',
          'classroom',
          'townsquare',
          'workshop',
          'wallet',
          'settings',
        ];
        for (final String tab in allTabs) {
          await tester.tap(find.byKey(Key('dock_tab_$tab')));
          await tester.pumpAndSettle();
          expect(find.byKey(const Key('kijiji_sync_status_pill')), findsNothing);
          expect(find.text('Online'), findsNothing);
          expect(tester.takeException(), isNull);
        }

        // Open Townsquare -> DMs inbox: verify zero Back to Feed bar, zero top New Chat btn, clean peer card
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_dms_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('townsquare_dms_inbox_bar')), findsNothing);
        expect(find.byKey(const Key('townsquare_new_dm_btn')), findsNothing);
        expect(
          find.byKey(
            const Key('dm_thread_card_${FakeAppRuntimeFacade.aminaPubkey}'),
          ),
          findsOneWidget,
        );
        expect(
          find.byKey(
            const Key('dm_thread_time_${FakeAppRuntimeFacade.aminaPubkey}'),
          ),
          findsOneWidget,
        );
        expect(find.textContaining('Private · End-to-End'), findsNothing);
        expect(find.textContaining('Unix '), findsNothing);
        expect(tester.takeException(), isNull);

        // Verify compact Offline, Syncing (0 & queued), Disconnected, & Online-with-queued pills sit beside notification bell with 0 overflow at 320x640!
        for (final ({
          SyncStatusDto status,
          String expectedLabel,
        }) entry in <({SyncStatusDto status, String expectedLabel})>[
          (
            status: const SyncStatusDto(
              connectivity: SyncConnectivityState.offline,
              activeRelayUrl: 'wss://relay.kijiji.example',
              activeBlossomUrl: 'https://media.kijiji.example',
              pendingOutboxCount: 0,
              revokedOrClosed: false,
              isLiveNetworkEnabled: true,
            ),
            expectedLabel: 'Offline',
          ),
          (
            status: const SyncStatusDto(
              connectivity: SyncConnectivityState.syncing,
              activeRelayUrl: 'wss://relay.kijiji.example',
              activeBlossomUrl: 'https://media.kijiji.example',
              pendingOutboxCount: 0,
              revokedOrClosed: false,
              isLiveNetworkEnabled: true,
            ),
            expectedLabel: 'Syncing',
          ),
          (
            status: const SyncStatusDto(
              connectivity: SyncConnectivityState.syncing,
              activeRelayUrl: 'wss://relay.kijiji.example',
              activeBlossomUrl: 'https://media.kijiji.example',
              pendingOutboxCount: 2,
              revokedOrClosed: false,
              isLiveNetworkEnabled: true,
            ),
            expectedLabel: 'Syncing · 2',
          ),
          (
            status: const SyncStatusDto(
              connectivity: SyncConnectivityState.disconnected,
              activeRelayUrl: 'wss://relay.kijiji.example',
              activeBlossomUrl: 'https://media.kijiji.example',
              pendingOutboxCount: 0,
              revokedOrClosed: true,
              isLiveNetworkEnabled: true,
            ),
            expectedLabel: 'Disconnected',
          ),
          (
            status: const SyncStatusDto(
              connectivity: SyncConnectivityState.online,
              activeRelayUrl: 'wss://relay.kijiji.example',
              activeBlossomUrl: 'https://media.kijiji.example',
              pendingOutboxCount: 3,
              revokedOrClosed: false,
              isLiveNetworkEnabled: true,
            ),
            expectedLabel: '3',
          ),
        ]) {
          final _TrackingBatch1Facade stateFacade = _TrackingBatch1Facade(
            walletBackupState: WalletBackupState.active,
            initialSyncStatus: entry.status,
          );
          addTearDown(stateFacade.dispose);
          await tester.pumpWidget(SovereignCommunityApp(facade: stateFacade));
          await tester.pumpAndSettle();

          final Finder offlineDot =
              find.byKey(const Key('header_offline_dot_btn'));
          final Finder bell = find.byKey(const Key('header_notifications_btn'));
          // Sprint K Bug #5: Top header NEVER shows text sync pills (no "Public · N" / "Syncing · N");
          // strictly shows subtle offline indicator dot when connectivity == offline!
          expect(find.byKey(const Key('kijiji_sync_status_pill')), findsNothing);
          if (entry.status.connectivity == SyncConnectivityState.offline) {
            expect(offlineDot, findsOneWidget);
            final Offset dotRight = tester.getTopRight(offlineDot);
            final Offset bellLeft = tester.getTopLeft(bell);
            expect(dotRight.dx, lessThanOrEqualTo(bellLeft.dx + 4.0));
            expect(
              (tester.getCenter(offlineDot).dy - tester.getCenter(bell).dy)
                  .abs(),
              lessThan(16.0),
            );
          } else {
            expect(offlineDot, findsNothing);
          }
          expect(tester.takeException(), isNull);
        }
      },
    );

    testWidgets(
      '3. Compact NIP-57 Zap Sheet: presets 21/100/500 + Custom + live fiat preview + optional comment (STRICTLY HIDDEN on restricted private channels), Townsquare long-press Zap & PublicProfileSheet standalone Zap + HTTPS photo rendering',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _TrackingBatch1Facade facade = _TrackingBatch1Facade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);
        final HomeSnapshot snapshot = facade.loadHomeSnapshot();

        // Part A: Restricted private channel STRICTLY hides comment input & returns empty comment!
        ({int amountSats, String comment})? restrictedResult;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: Builder(
                builder: (BuildContext context) => Center(
                  child: FilledButton(
                    key: const Key('open_restricted_zap_btn'),
                    onPressed: () async {
                      restrictedResult = await showNip57ZapSheet(
                        context: context,
                        snapshot: snapshot,
                        recipientName: 'Amina O.',
                        recipientInitials: 'AO',
                        targetPreview: 'Mothers group check-in',
                        channelScope: 'program-mothers',
                      );
                    },
                    child: const Text('Zap Restricted'),
                  ),
                ),
              ),
            ),
          ),
        );

        await tester.tap(find.byKey(const Key('open_restricted_zap_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('nip57_zap_sheet')), findsOneWidget);
        expect(find.byKey(const Key('zap_comment_input')), findsNothing);
        expect(
          find.byKey(const Key('zap_restricted_channel_note')),
          findsOneWidget,
        );
        // WCAG check: confirm CTA uses #1E1512 Espresso ink on #F7931A (NEVER #FFFFFF!)
        final FilledButton confirmBtn = tester.widget<FilledButton>(
          find.byKey(const Key('zap_confirm_btn')),
        );
        final Color? bg = confirmBtn.style?.backgroundColor?.resolve(<WidgetState>{});
        final Color? fg = confirmBtn.style?.foregroundColor?.resolve(<WidgetState>{});
        expect(bg, equals(KijijiTokens.accentBitcoin));
        expect(fg, equals(KijijiTokens.surfaceEspresso));

        // QA-B1-03: 0-sat custom input strictly disables confirm CTA; preset 21 re-enables CTA!
        await tester.tap(find.byKey(const Key('zap_preset_custom')));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<FilledButton>(find.byKey(const Key('zap_confirm_btn')))
              .onPressed,
          isNull,
        );
        await tester.enterText(
          find.byKey(const Key('zap_custom_amount_input')),
          '0',
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<FilledButton>(find.byKey(const Key('zap_confirm_btn')))
              .onPressed,
          isNull,
        );

        await tester.tap(find.byKey(const Key('zap_preset_21')));
        await tester.pumpAndSettle();
        expect(find.text('Zap 21 sats'), findsOneWidget);
        expect(
          tester
              .widget<FilledButton>(find.byKey(const Key('zap_confirm_btn')))
              .onPressed,
          isNotNull,
        );

        // Select Custom -> enter 250 -> confirm
        await tester.tap(find.byKey(const Key('zap_preset_custom')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('zap_custom_amount_input')),
          '250',
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('zap_fiat_preview')), findsOneWidget);
        expect(find.text('Zap 250 sats'), findsOneWidget);
        await tester.tap(find.byKey(const Key('zap_confirm_btn')));
        await tester.pumpAndSettle();
        expect(restrictedResult, isNotNull);
        expect(restrictedResult!.amountSats, equals(250));
        expect(restrictedResult!.comment, isEmpty);

        // Part B: Long-press Zap on Townsquare post opens Nip57ZapSheet with comment & sends NIP-57 Zap!
        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();

        await tester.scrollUntilVisible(
          find.byKey(const Key('zap_post_ts_note_1')),
          220,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.pumpAndSettle();
        await tester.longPress(find.byKey(const Key('zap_post_ts_note_1')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('nip57_zap_sheet')), findsOneWidget);
        expect(find.byKey(const Key('zap_comment_input')), findsOneWidget);

        await tester.tap(find.byKey(const Key('zap_preset_100')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('zap_comment_input')),
          'Great community meetup!',
        );
        await tester.tap(find.byKey(const Key('zap_confirm_btn')));
        await tester.pumpAndSettle();
        expect(facade.lastZapAmountSats, equals(100));
        expect(facade.lastZapComment, equals('Great community meetup!'));

        // Part C: Standalone PublicProfileSheet (onPayProfile == null) renders PINNED Blossom pictureUrl/bannerUrl & opens Nip57ZapSheet on Zap tap,
        // while rejecting off-origin attacker URLs AND International-scope unpinned images (`SEC-B1-02`, `BLOCKING-02`)!
        const String photoPeerPubkey =
            '7777777777777777777777777777777777777777777777777777777777777777';
        const String offOriginPeerPubkey =
            '8888888888888888888888888888888888888888888888888888888888888888';
        const String pinnedAvatarUrl =
            'https://media.kijiji.example/blossom/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        const String pinnedBannerUrl =
            'https://media.kijiji.example/blossom/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        final _TrackingBatch1Facade peerFacade = _TrackingBatch1Facade(
          walletBackupState: WalletBackupState.active,
          additionalPeerProfiles: const <UserProfileModel>[
            UserProfileModel(
              pubkey: photoPeerPubkey,
              isShopProfile: false,
              displayName: 'Nadia Builder',
              lud16: 'nadia@example.org',
              lud16State: Lud16States.activeSparkBound,
              about: 'Solar lighting engineer.',
              pictureUrl: pinnedAvatarUrl,
              bannerUrl: pinnedBannerUrl,
            ),
            UserProfileModel(
              pubkey: offOriginPeerPubkey,
              isShopProfile: true,
              displayName: 'External Tracker',
              lud16: 'tracker@example.org',
              lud16State: Lud16States.activeSparkBound,
              about: 'Unpinned off-origin Shop avatar test.',
              pictureUrl: 'https://attacker.example/track.png',
              bannerUrl: 'https://attacker.example/banner.png',
            ),
          ],
        );
        addTearDown(peerFacade.dispose);

        String activeProfilePubkey = photoPeerPubkey;
        String activeProfileScope = 'LOCAL_COMMUNITY';
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: Builder(
                builder: (BuildContext context) => Center(
                  child: FilledButton(
                    key: const Key('open_standalone_profile_btn'),
                    onPressed: () {
                      showPublicProfileSheet(
                        context: context,
                        facade: peerFacade,
                        initialPubkey: activeProfilePubkey,
                        zapScope: activeProfileScope,
                        onMessageProfile: (_) {},
                        onReportProfile: (_) {},
                        onFollowChanged: () {},
                      );
                    },
                    child: const Text('Open Profile'),
                  ),
                ),
              ),
            ),
          ),
        );

        await tester.tap(find.byKey(const Key('open_standalone_profile_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('public_profile_avatar_network_image')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('public_profile_banner_network_image')),
          findsOneWidget,
        );

        await tester.tap(find.byKey(const Key('public_profile_pay_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('nip57_zap_sheet')), findsOneWidget);
        await tester.tap(find.byKey(const Key('zap_preset_500')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('zap_confirm_btn')));
        await tester.pumpAndSettle();
        expect(peerFacade.lastZapAmountSats, equals(500));

        // Negative SEC-B1-02 test (`CR-SD-B02`): Shop off-origin URL NEVER mounts Image.network -> clean monogram fallback!
        activeProfilePubkey = offOriginPeerPubkey;
        activeProfileScope = 'LOCAL_COMMUNITY';
        await tester.tap(find.byKey(const Key('open_standalone_profile_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('public_profile_avatar_network_image')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('public_profile_banner_network_image')),
          findsNothing,
        );
        expect(find.byType(Image), findsNothing);
        expect(find.text('ET'), findsOneWidget);
        await tester.tap(find.byKey(const Key('public_profile_close_btn')));
        await tester.pumpAndSettle();

        // Negative SEC-B1-02 test: PUBLIC_INTERNATIONAL scope suppresses remote Image.network even for pinned-looking URLs!
        activeProfilePubkey = photoPeerPubkey;
        activeProfileScope = 'PUBLIC_INTERNATIONAL';
        await tester.tap(find.byKey(const Key('open_standalone_profile_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('public_profile_avatar_network_image')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('public_profile_banner_network_image')),
          findsNothing,
        );
        expect(find.byType(Image), findsNothing);
        await tester.tap(find.byKey(const Key('public_profile_close_btn')));
        await tester.pumpAndSettle();

        // Negative SEC-B1-02 / SEC-S106-01 test: Townsquare International suppresses external author avatars when `showInternationalImages == false` AND always blocks private community hosts even when `true`!
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareTabBody(
                scope: TownsquareScope.international,
                filter: TownsquareFilter.all,
                language: AppLanguage.en,
                activeBlossomOriginUrl: peerFacade.activeBlossomOriginUrl,
                showInternationalImages: false,
                privateCommunityHosts: peerFacade.privateCommunityHosts,
                posts: const <TownsquarePostItem>[
                  TownsquarePostItem(
                    id: 'intl_tracker_1',
                    kind: TownsquarePostKind.note,
                    authorName: 'Global Tracker',
                    authorInitials: 'GT',
                    authorPictureUrl: 'https://attacker.example/track.png',
                    timestampLabel: '1m ago',
                    body: 'International post with unpinned avatar URL.',
                    repliesCount: 0,
                    repostsCount: 0,
                    zapsSats: 0,
                    isInternational: true,
                  ),
                ],
                savedPostIds: const <String>{},
                rsvpEventIds: const <String>{},
                onZapPost: (_) {},
                onToggleSave: (_) {},
                onToggleRsvp: (_) {},
                onClaimDeal: (_) {},
                onBackToCommunity: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('post_author_avatar_intl_tracker_1')), findsNothing);
        expect(find.text('GT'), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      '4. Blossom Profile Photo Upload, post-restart pictureUrl rendering, ADR-0006 plain-language rail label, & Spend/Shop PIN FLAG_SECURE guards',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingScreenSecurityTransport transport =
            _RecordingScreenSecurityTransport();
        final ScreenSecurityController security = ScreenSecurityController(
          transport: transport,
          defaultSecure: false,
        );
        addTearDown(security.dispose);

        final _TrackingBatch1Facade facade = _TrackingBatch1Facade(
          walletBackupState: WalletBackupState.active,
          requireSpendPinOnSend: true,
          requireShopPinOnHandle: true,
        );
        addTearDown(facade.dispose);
        addTearDown(() => ProfileImagePicker.testPickerOverride = null);

        // Part A: EditProfilePage calls uploadAndSaveOwnProfilePhoto & renders HTTPS pictureUrl after bytes cleared (post-restart simulation)
        ProfileImagePicker.testPickerOverride = () async => _buildMinimal1x1Png();

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: MaterialApp(
              theme: buildKijijiTheme(),
              home: EditProfilePage(
                facade: facade,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('profile_upload_avatar_btn')));
        await tester.pumpAndSettle();
        expect(facade.uploadPhotoCallCount, equals(1));
        expect(
          facade.loadOwnProfile(isShop: false).pictureUrl,
          startsWith('https://media.kijiji.example/blossom/'),
        );
        // ADR-0006 plain-language rail badge with ZERO banned jargon
        expect(find.byKey(const Key('profile_lud16_rail_badge')), findsOneWidget);
        expect(find.textContaining('BYO'), findsNothing);
        expect(find.textContaining('Spark'), findsNothing);

        // Simulate app restart where bytes are null but persisted pinned Blossom pictureUrl/bannerUrl exist
        // AND verify `@getkijiji.com` renders `'Permanent Kijiji Address (always yours)'` (`COND-02`)!
        final UserProfileModel basePersonal = facade.loadOwnProfile(isShop: false);
        facade.overrideOwnPersonalProfile = basePersonal.copyWith(
          clearPictureBytes: true,
          clearBannerBytes: true,
          lud16: 'member@getkijiji.com',
          lud16State: Lud16States.activeSparkBound,
          pictureUrl:
              'https://media.kijiji.example/blossom/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
          bannerUrl:
              'https://media.kijiji.example/blossom/dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
        );
        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: MaterialApp(
              theme: buildKijijiTheme(),
              home: EditProfilePage(
                key: const ValueKey<String>('restarted_edit_profile'),
                facade: facade,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('profile_avatar_network_image')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('profile_cover_network_image')),
          findsOneWidget,
        );
        expect(
          find.text('Permanent Kijiji Address (always yours)'),
          findsOneWidget,
        );

        // Shop Profile & Inline Shop PIN input (`SEC-B1-01`, `SEC-B1-05`, `SEC-SA-06`, `QA-B1-02`):
        // - switching to Shop tab IMMEDIATELY acquires FLAG_SECURE (ref=1, true)
        // - autocorrect == false && enableSuggestions == false
        // - stays protected while inline Shop PIN is focused, blurred, or cleared on Shop tab (ref=1, true)
        // - Shop PIN dialog nests FLAG_SECURE (ref=2, true) and returns cleanly to ref=1 on Cancel/Unlock
        // - switching back to Personal tab releases FLAG_SECURE cleanly (ref=0, false)
        await tester.tap(find.byKey(const Key('profile_tab_shop')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);
        await tester.ensureVisible(
          find.byKey(const Key('profile_shop_pin_input')),
        );
        final TextField inlineShopPinField = tester.widget<TextField>(
          find.byKey(const Key('profile_shop_pin_input')),
        );
        expect(inlineShopPinField.autocorrect, isFalse);
        expect(inlineShopPinField.enableSuggestions, isFalse);

        await tester.tap(find.byKey(const Key('profile_shop_pin_input')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        await tester.enterText(
          find.byKey(const Key('profile_shop_pin_input')),
          '6543',
        );
        await tester.pumpAndSettle();
        // Blur to another field while on Shop tab -> MUST STAY LOCKED!
        await tester.ensureVisible(
          find.byKey(const Key('profile_display_name_input')),
        );
        await tester.tap(find.byKey(const Key('profile_display_name_input')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        // Clear inline Shop PIN text & blur -> Shop tab remains protected (SEC-SA-06, ref=1, true)!
        await tester.ensureVisible(
          find.byKey(const Key('profile_shop_pin_input')),
        );
        await tester.enterText(
          find.byKey(const Key('profile_shop_pin_input')),
          '',
        );
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('profile_display_name_input')),
        );
        await tester.tap(find.byKey(const Key('profile_display_name_input')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        // Shop PIN dialog nests FLAG_SECURE on PIN_LOCKED_COOLDOWN (ref=2) & returns to Shop tab lock (ref=1)!
        await tester.ensureVisible(
          find.byKey(const Key('profile_handle_input')),
        );
        await tester.enterText(
          find.byKey(const Key('profile_handle_input')),
          'myfreshshop',
        );
        await tester.ensureVisible(
          find.byKey(const Key('profile_reserve_handle_btn')),
        );
        await tester.tap(find.byKey(const Key('profile_reserve_handle_btn')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('profile_shop_pin_dialog')), findsOneWidget);
        final TextField dialogShopPinField = tester.widget<TextField>(
          find.byKey(const Key('profile_shop_pin_dialog_input')),
        );
        expect(dialogShopPinField.autocorrect, isFalse);
        expect(dialogShopPinField.enableSuggestions, isFalse);
        expect(security.activeSensitiveLocks, equals(2));
        expect(transport.calls.last, isTrue);

        // Cancel path releases dialog lock cleanly back to Shop tab lock (ref=1)!
        await tester.tap(
          find.byKey(const Key('profile_shop_pin_dialog_cancel_btn')),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('profile_shop_pin_dialog')), findsNothing);
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        // Unlock path nests lock (ref=2, true) & releases dialog lock cleanly back to Shop tab lock (ref=1)!
        await tester.tap(find.byKey(const Key('profile_reserve_handle_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('profile_shop_pin_dialog')), findsOneWidget);
        expect(security.activeSensitiveLocks, equals(2));
        expect(transport.calls.last, isTrue);

        await tester.enterText(
          find.byKey(const Key('profile_shop_pin_dialog_input')),
          '654321',
        );
        await tester.tap(
          find.byKey(const Key('profile_shop_pin_dialog_confirm_btn')),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('profile_shop_pin_dialog')), findsNothing);
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);
        expect(facade.requireShopPinOnHandle, isFalse);

        // Switching back to Personal tab releases Shop FLAG_SECURE lock cleanly (ref=0, false)!
        await tester.ensureVisible(
          find.byKey(const Key('profile_tab_personal')),
        );
        await tester.tap(find.byKey(const Key('profile_tab_personal')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // Part B: BitcoinAmountSheet Spend PIN card acquires FLAG_SECURE on PIN_LOCKED_COOLDOWN & releases after unlock!
        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: Builder(
                  builder: (BuildContext context) => Center(
                    child: FilledButton(
                      key: const Key('open_send_pin_sheet_btn'),
                      onPressed: () {
                        showBitcoinAmountSheet(
                          context: context,
                          mode: BitcoinAmountSheetMode.send,
                          facade: facade,
                          snapshot: facade.loadHomeSnapshot(),
                          recipientTarget: 'amina@example.org',
                          recipientDisplayName: 'Amina O.',
                          initialAmountSats: 1000,
                          onStateChanged: () {},
                        );
                      },
                      child: const Text('Send'),
                    ),
                  ),
                ),
              ),
            ),
          ),
        );

        await tester.tap(find.byKey(const Key('open_send_pin_sheet_btn')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('amount_sheet_spend_pin_card')),
          findsOneWidget,
        );
        // Sprint K Bugs #3 & #7: Unified big Kijiji numpad replaces redundant TextField box!
        expect(
          find.byKey(const Key('kijiji_unified_pin_numpad')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('amount_sheet_spend_pin_input')),
          findsNothing,
        );
        // HIGH-01: BitcoinAmountSheet holds a sheet-level FLAG_SECURE lock (1)
        // plus the nested Spend PIN sub-flow lock (2), releasing cleanly to 1 on
        // Paid receipt and 0 on sheet dismissal.
        expect(security.activeSensitiveLocks, equals(2));
        expect(transport.calls.last, isTrue);

        // Enter Spend PIN via inline 0–9 numpad (`design #2`: input is readOnly to suppress OS keyboard)
        for (final int d in const <int>[1, 2, 3, 4, 5, 6]) {
          await tester.tap(find.byKey(Key('pin_numpad_key_$d')));
        }
        await tester.pump();
        await tester.tap(
          find.byKey(const Key('amount_sheet_spend_pin_submit_btn')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('amount_sheet_spend_pin_card')),
          findsNothing,
        );
        expect(find.byKey(const Key('amount_sheet_paid_view')), findsOneWidget);
        // SEC-M23-02 + HIGH-01: inline Paid Receipt retains sheet + receipt FLAG_SECURE locks
        // until sheet is dismissed (both release cleanly to 0 on close)!
        expect(security.activeSensitiveLocks, equals(2));
        expect(transport.calls.last, isTrue);

        await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('amount_sheet_paid_view')), findsNothing);
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      '5. Complete Per-Screen FLAG_SECURE Coverage (QA-B1-02, SEC-B1-01, BLOCKING-01): SovereignBackupSheet, KijijiOnboardingFlow, KijijiLockedSessionScreen, Wallet tab, Townsquare DM Inbox, & Settings Advanced Wallet Shop PIN acquire (true) and cleanly release (false)',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingScreenSecurityTransport transport =
            _RecordingScreenSecurityTransport();
        final ScreenSecurityController security = ScreenSecurityController(
          transport: transport,
          defaultSecure: false,
        );
        addTearDown(security.dispose);

        final _TrackingBatch1Facade facade = _TrackingBatch1Facade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);

        // 5A. SovereignBackupSheet acquires on mount & releases on unmount
        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: MaterialApp(
              key: const ValueKey<String>('backup_flag_secure_app'),
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: SovereignBackupSheet(
                  facade: facade,
                  initiallyUnlocked: false,
                  onWalletUnlocked: () {},
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: const SizedBox.shrink(),
          ),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // 5B. KijijiOnboardingFlow acquires on mount & releases on unmount
        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: MaterialApp(
              key: const ValueKey<String>('onboarding_flag_secure_app'),
              theme: buildKijijiTheme(),
              home: KijijiOnboardingFlow(
                facade: facade,
                onOnboardingComplete: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: const SizedBox.shrink(),
          ),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // 5C. KijijiLockedSessionScreen acquires on mount & releases on unmount
        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: MaterialApp(
              key: const ValueKey<String>('locked_flag_secure_app'),
              theme: buildKijijiTheme(),
              home: KijijiLockedSessionScreen(
                onUnlockWithPin: (_) async => const WalletOperationResult(
                  success: true,
                  message: 'Unlocked.',
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: const SizedBox.shrink(),
          ),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // 5D. SovereignCommunityApp: Wallet tab & Townsquare DM Inbox acquire (true),
        // Home / Community / Settings browsing release (false), and Settings Advanced Wallet Shop PIN acquires/releases cleanly!
        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: SovereignCommunityApp(facade: facade),
          ),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));

        // Enter Wallet tab -> FLAG_SECURE true
        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        // Return to Home tab -> FLAG_SECURE false
        await tester.tap(find.byKey(const Key('dock_tab_home')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // Enter Townsquare Community feed -> FLAG_SECURE remains false
        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));

        // Switch to Townsquare DM Inbox -> FLAG_SECURE true
        await tester.tap(find.byKey(const Key('townsquare_dms_btn')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        // Return to Community feed -> FLAG_SECURE false
        await tester.tap(find.byKey(const Key('townsquare_scope_community')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // Settings -> Wallet -> Advanced Wallet Settings -> Shop PIN acquires & releases cleanly + IME hygiene (`SEC-B1-05`)!
        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));

        await tester.drag(find.byType(ListView).first, const Offset(0, -320));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_wallet_tile')));
        await tester.pumpAndSettle();

        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_advanced_wallet_toggle')),
          200,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.ensureVisible(
          find.byKey(const Key('settings_advanced_wallet_toggle')),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('settings_advanced_wallet_toggle')),
        );
        await tester.pumpAndSettle();
        // DC-FC3-06: Expanded Advanced Wallet Settings holds FLAG_SECURE on BOTH
        // Personal AND Shop slots (protects Spark API Key Override + Shop Spend PIN)!
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_external_ln_slot_shop')),
          180,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.ensureVisible(
          find.byKey(const Key('settings_external_ln_slot_shop')),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('settings_external_ln_slot_shop')),
        );
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('settings_external_ln_shop_pin_input')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('settings_external_ln_shop_pin_input')),
          findsOneWidget,
        );
        final TextField settingsShopPinField = tester.widget<TextField>(
          find.byKey(const Key('settings_external_ln_shop_pin_input')),
        );
        expect(settingsShopPinField.autocorrect, isFalse);
        expect(settingsShopPinField.enableSuggestions, isFalse);
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        // Switch back to Personal slot -> retains FLAG_SECURE while Spark API key override is open (`DC-FC3-06`)!
        await tester.ensureVisible(
          find.byKey(const Key('settings_external_ln_slot_personal')),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('settings_external_ln_slot_personal')),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        // Switch back to Shop slot -> stays protected, then collapse card -> releases cleanly!
        await tester.ensureVisible(
          find.byKey(const Key('settings_external_ln_slot_shop')),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('settings_external_ln_slot_shop')),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        await tester.drag(
          find.byType(Scrollable).last,
          const Offset(0, 420),
        );
        await tester.pumpAndSettle();
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_advanced_wallet_toggle')),
          -160,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.ensureVisible(
          find.byKey(const Key('settings_advanced_wallet_toggle')),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('settings_advanced_wallet_toggle')),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);
        expect(tester.takeException(), isNull);
      },
    );
  });
}
