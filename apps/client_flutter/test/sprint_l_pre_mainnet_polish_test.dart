// Deterministic Verification Suite for Sprint L — Mandatory Community Gate (Punt 2),
// Rich 1-Screen Onboarding Profile & Merchant Claim, and Instant Startup / Unlock /
// Resume Wallet Balance Auto-Sync (Punt 4).
//
// Zero network, zero real keys/PII, zero new packages, strictly Tier-3 clean.

import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/runtime_bootstrap.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/main.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/onboarding_flow_screen.dart';
import 'package:project_communty_app/presentation/theme.dart';

/// Minimal valid 1x1 transparent PNG (67 bytes) for deterministic EXIF-strip & Blossom upload tests.
final Uint8List _valid1x1Png = Uint8List.fromList(<int>[
  0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
  0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, // IHDR len + type
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // 1x1
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, // RGBA + CRC
  0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, // IDAT len + type
  0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, // zlib 1x1
  0x0D, 0x0A, 0x2D, 0xB4, // CRC
  0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, // IEND
  0xAE, 0x42, 0x60, 0x82, // CRC
]);

class _RecordingSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];
  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

class _FreshAccountOnboardingFacade extends FakeAppRuntimeFacade {
  _FreshAccountOnboardingFacade({
    super.activeMemberRoles = const <String>['neighbor'],
    this.failMerchantClaim = false,
  }) : super(
          walletBackupState: WalletBackupState.lockedUnbacked,
        );

  final bool failMerchantClaim;
  bool _hasCustomName = false;
  int submitMerchantClaimCalls = 0;
  String? lastSubmittedShopName;
  String? lastSubmittedLandmark;
  String? lastSubmittedCategory;

  @override
  UserProfileModel loadOwnProfile({required bool isShop}) {
    final UserProfileModel base = super.loadOwnProfile(isShop: isShop);
    if (!isShop && !_hasCustomName) {
      return base.copyWith(displayName: 'Member 1234abcd…');
    }
    return base;
  }

  @override
  ProfileOperationResult updateOwnProfile({
    required bool isShop,
    required String displayName,
    required String about,
    String? pictureAssetPath,
    String? bannerAssetPath,
    String? publicPictureUrl,
    String? publicBannerUrl,
    bool clearPicture = false,
    bool clearBanner = false,
    String? website,
    String? neighborhoodLabel,
    String? linkedShopPubkey,
    String? linkedOwnerPubkey,
  }) {
    if (!isShop && displayName.trim().isNotEmpty) {
      _hasCustomName = true;
    }
    return super.updateOwnProfile(
      isShop: isShop,
      displayName: displayName,
      about: about,
      pictureAssetPath: pictureAssetPath,
      bannerAssetPath: bannerAssetPath,
      publicPictureUrl: publicPictureUrl,
      publicBannerUrl: publicBannerUrl,
      clearPicture: clearPicture,
      clearBanner: clearBanner,
      website: website,
      neighborhoodLabel: neighborhoodLabel,
      linkedShopPubkey: linkedShopPubkey,
      linkedOwnerPubkey: linkedOwnerPubkey,
    );
  }

  @override
  Future<MerchantClaimSubmitResult> submitMerchantClaim({
    int? osmNodeId,
    required String shopName,
    String? shopCategory,
    required String landmarkLabel,
    String? stewardNote,
  }) async {
    submitMerchantClaimCalls++;
    lastSubmittedShopName = shopName;
    lastSubmittedLandmark = landmarkLabel;
    lastSubmittedCategory = shopCategory;
    if (failMerchantClaim) {
      return const MerchantClaimSubmitResult(
        success: false,
        errorCode: 'RELAY_UNREACHABLE',
        message: 'Could not reach community server.',
        traceId: 'trace-claim-fail',
      );
    }
    return super.submitMerchantClaim(
      osmNodeId: osmNodeId,
      shopName: shopName,
      shopCategory: shopCategory,
      landmarkLabel: landmarkLabel,
      stewardNote: stewardNote,
    );
  }
}

class _AutoSyncBalanceFacade extends FakeAppRuntimeFacade {
  _AutoSyncBalanceFacade({
    required int initialSats,
    required this.syncedSats,
    bool liveNetwork = true,
  }) : super(
          balanceSats: initialSats,
          walletBackupState: WalletBackupState.active,
          initialSyncStatus: SyncStatusDto(
            connectivity: SyncConnectivityState.online,
            activeRelayUrl: 'wss://relay.kijiji.example',
            activeBlossomUrl: 'https://media.kijiji.example',
            pendingOutboxCount: 0,
            revokedOrClosed: false,
            isLiveNetworkEnabled: liveNetwork,
          ),
        );

  final int syncedSats;

  @override
  Future<HomeSnapshot> syncWalletBalance({
    ProfileSlot slot = ProfileSlot.personal,
  }) async {
    balanceSats = syncedSats;
    return super.syncWalletBalance(slot: slot);
  }
}

Future<void> _tapVisible(WidgetTester tester, Key key) async {
  final Finder finder = find.byKey(key);
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

Future<void> _advanceToOnboardingProfileStep(WidgetTester tester) async {
  await _tapVisible(tester, const Key('kijiji_onboard_create_btn'));
  await tester.enterText(
    find.byKey(const Key('kijiji_onboard_spend_pin_input')),
    '246810',
  );
  await tester.enterText(
    find.byKey(const Key('kijiji_onboard_spend_pin_confirm_input')),
    '246810',
  );
  await _tapVisible(tester, const Key('kijiji_onboard_spend_pin_confirm_btn'));

  // Step 2: Mandatory Community Gate (NO skip button!)
  expect(find.byKey(const Key('kijiji_onboard_skip_join_btn')), findsNothing);
  await _tapVisible(tester, const Key('kijiji_onboard_enter_code_btn'));
  await tester.enterText(
    find.byKey(const Key('kijiji_onboard_community_address_input')),
    'community.example',
  );
  await _tapVisible(tester, const Key('kijiji_onboard_check_community_btn'));
  await _tapVisible(tester, const Key('kijiji_onboard_join_confirm_btn'));
  expect(find.byKey(const Key('kijiji_onboard_name_step')), findsOneWidget);
}

void main() {
  group('Sprint L Deliverable 1 — Mandatory Community Gate (Punt 2)', () {
    testWidgets(
      'Native Android with existing vault and 0 joined communities routes straight into requireCommunityOnly gate, supports deep-link pre-fill & Spend-PIN 12-word recovery escape hatch, and enters app only after joining',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingSecurityTransport secTransport =
            _RecordingSecurityTransport();
        final ScreenSecurityController sec =
            ScreenSecurityController(transport: secTransport);
        addTearDown(sec.dispose);

        // Vault exists, user left all communities -> loadActiveCommunity().isJoined == false!
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          configuredSpendPin: '246810',
        );
        while (facade.loadActiveCommunity().isJoined) {
          facade.leaveActiveCommunity();
        }
        expect(facade.loadActiveCommunity().isJoined, isFalse);

        // Queue a valid community invite deep link on cold start -> pre-fills gate!
        const String inviteUri =
            'nostr+community://relay.community.example?invite=inv_0123456789abcdef0123456789abcdef';
        AppDeepLinkBridge.testPendingUriOverride = inviteUri;
        addTearDown(() => AppDeepLinkBridge.testPendingUriOverride = null);

        await tester.pumpWidget(
          KijijiRootBootstrapHost(
            key: const ValueKey<String>('cold_start_community_gate'),
            baseUri: Uri.parse('https://app.getkijiji.com/'),
            isWeb: false,
            screenSecurityController: sec,
            initialResult: RuntimeBootstrapResult.ready(
              facade: facade,
              isNativeAndroidRuntime: true,
              hasPersonalVaultOverride: true,
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Must be on Mandatory Community Gate — NEVER SovereignCommunityApp & ZERO skip button!
        expect(find.byType(SovereignCommunityApp), findsNothing);
        expect(find.byType(KijijiOnboardingFlow), findsOneWidget);
        expect(
          find.byKey(const Key('kijiji_community_gate_step')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('kijiji_onboard_skip_join_btn')),
          findsNothing,
        );
        expect(find.text('Join a Community'), findsOneWidget);
        expect(sec.activeSensitiveLocks, greaterThan(0));

        // Deep-link pre-filled the community address input cleanly!
        final TextField addrField = tester.widget<TextField>(
          find.byKey(const Key('kijiji_onboard_community_address_input')),
        );
        expect(addrField.controller?.text, equals('wss://relay.community.example'));

        // Self-Custody Sovereignty Escape Hatch: Spend-PIN-protected 12-word reveal works!
        await _tapVisible(
          tester,
          const Key('kijiji_community_gate_recovery_btn'),
        );
        expect(
          find.byKey(const Key('spend_pin_numpad_sheet')),
          findsOneWidget,
        );
        for (final int d in const <int>[2, 4, 6, 8, 1, 0]) {
          await tester.tap(find.byKey(Key('pin_numpad_key_$d')));
        }
        await tester.pump();
        await tester.tap(find.byKey(const Key('pin_numpad_confirm_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('recovery_mnemonic_reveal_sheet')),
          findsOneWidget,
        );
        await _tapVisible(tester, const Key('reveal_words_done_btn'));

        // Preview & Join community -> skips PIN/Backup/Profile & enters SovereignCommunityApp!
        await _tapVisible(
          tester,
          const Key('kijiji_onboard_check_community_btn'),
        );
        await _tapVisible(
          tester,
          const Key('kijiji_onboard_join_confirm_btn'),
        );
        expect(find.byType(SovereignCommunityApp), findsOneWidget);
        expect(find.byType(KijijiOnboardingFlow), findsNothing);
        expect(sec.activeSensitiveLocks, equals(0));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Leaving the last community via Settings immediately transitions into requireCommunityOnly gate while preserving wallet',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingSecurityTransport secTransport =
            _RecordingSecurityTransport();
        final ScreenSecurityController sec =
            ScreenSecurityController(transport: secTransport);
        addTearDown(sec.dispose);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          configuredSpendPin: '246810',
        );
        // Leave all except 1 active community so leaving via UI drops to 0 joined communities
        while (facade.loadJoinedCommunities().length > 1) {
          facade.leaveActiveCommunity();
        }
        expect(facade.loadJoinedCommunities().length, equals(1));
        final int balanceBeforeLeave = facade.loadHomeSnapshot().balanceSats;

        await tester.pumpWidget(
          KijijiRootBootstrapHost(
            key: const ValueKey<String>('leave_last_community_host'),
            baseUri: Uri.parse('https://app.getkijiji.com/'),
            isWeb: false,
            screenSecurityController: sec,
            initialResult: RuntimeBootstrapResult.ready(
              facade: facade,
              isNativeAndroidRuntime: true,
              hasPersonalVaultOverride: true,
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byType(SovereignCommunityApp), findsOneWidget);

        // Open Settings -> Privacy & Safety -> Leave Community -> Confirm
        await _tapVisible(tester, const Key('dock_tab_settings'));
        await _tapVisible(tester, const Key('settings_privacy_safety_tile'));
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_leave_community_btn')),
          220,
          scrollable: find.byType(Scrollable).last,
        );
        await _tapVisible(tester, const Key('settings_leave_community_btn'));
        await _tapVisible(
          tester,
          const Key('settings_leave_community_confirm_btn'),
        );

        // Immediately routed to Mandatory Community Gate while wallet balance stays intact!
        expect(find.byType(SovereignCommunityApp), findsNothing);
        expect(
          find.byKey(const Key('kijiji_community_gate_step')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('kijiji_community_gate_recovery_btn')),
          findsOneWidget,
        );
        expect(
          facade.loadHomeSnapshot().balanceSats,
          equals(balanceBeforeLeave),
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Sprint L Deliverable 2 — Rich 1-Screen Onboarding Profile & Merchant Claim', () {
    testWidgets(
      'Neighbor sees photo picker, Display Name & Shop toggle; validates Shop Name & Landmark, submits pending merchant claim with category, & never self-grants Verified Merchant',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        ProfileImagePicker.testPickerOverride = () async => _valid1x1Png;
        addTearDown(() => ProfileImagePicker.testPickerOverride = null);

        final _FreshAccountOnboardingFacade facade =
            _FreshAccountOnboardingFacade(
          activeMemberRoles: const <String>['neighbor'],
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiOnboardingFlow(
              facade: facade,
              onOnboardingComplete: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();
        await _advanceToOnboardingProfileStep(tester);

        // 72dp Avatar preview + Add Photo uploads cleanly via ProfileImagePicker!
        expect(
          tester.getSize(find.byKey(const Key('kijiji_onboard_avatar_preview'))),
          equals(const Size(72, 72)),
        );
        expect(find.text('Add Photo'), findsOneWidget);
        await _tapVisible(tester, const Key('kijiji_onboard_photo_btn'));
        expect(
          find.byKey(const Key('kijiji_onboard_avatar_memory_image')),
          findsOneWidget,
        );
        expect(find.text('Change Photo'), findsOneWidget);

        // Neighbor sees Merchant Toggle -> toggling ON reveals Shop Name, Landmark & Categories!
        expect(
          find.byKey(const Key('kijiji_onboard_merchant_toggle')),
          findsOneWidget,
        );
        await _tapVisible(tester, const Key('kijiji_onboard_merchant_toggle'));
        expect(
          find.byKey(const Key('kijiji_onboard_shop_name_input')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('kijiji_onboard_shop_landmark_input')),
          findsOneWidget,
        );
        // CR-SL-B1: Landmark cap strictly matches Rust submit_merchant_claim_inner (96 chars)
        expect(
          tester
              .widget<TextField>(
                find.byKey(const Key('kijiji_onboard_shop_landmark_input')),
              )
              .maxLength,
          equals(96),
        );

        // Validation: empty Shop Name blocks advancing
        await _tapVisible(tester, const Key('kijiji_onboard_name_continue_btn'));
        expect(
          find.byKey(const Key('kijiji_onboard_merchant_error_banner')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('kijiji_onboard_name_step')), findsOneWidget);

        // Fill Display Name + Shop Name, leave Landmark empty -> blocks advancing & preserves text!
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_name_input')),
          'Amina Baker',
        );
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_shop_name_input')),
          'Amina Fresh Bakery',
        );
        await _tapVisible(tester, const Key('kijiji_onboard_name_continue_btn'));
        expect(
          find.byKey(const Key('kijiji_onboard_merchant_error_banner')),
          findsOneWidget,
        );
        expect(
          tester
              .widget<TextField>(
                find.byKey(const Key('kijiji_onboard_shop_name_input')),
              )
              .controller
              ?.text,
          equals('Amina Fresh Bakery'),
        );

        // Fill Landmark + choose Food & Market category -> submits claim & advances to Backup!
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_shop_landmark_input')),
          'Near the main market square',
        );
        await _tapVisible(tester, const Key('kijiji_onboard_shop_cat_food'));
        await _tapVisible(tester, const Key('kijiji_onboard_name_continue_btn'));

        expect(facade.loadOwnProfile(isShop: false).displayName, 'Amina Baker');
        expect(facade.submitMerchantClaimCalls, equals(1));
        expect(facade.lastSubmittedShopName, equals('Amina Fresh Bakery'));
        expect(
          facade.lastSubmittedLandmark,
          equals('Near the main market square'),
        );
        expect(facade.lastSubmittedCategory, equals('Food & Market'));
        final MerchantVerificationClaimModel? pendingClaim =
            await facade.loadMyMerchantClaim();
        expect(pendingClaim, isNotNull);
        expect(pendingClaim!.isPending, isTrue);
        // Zero self-granted Verified Merchant role!
        expect(
          facade.loadActiveMemberRoles(),
          isNot(contains('verified_merchant')),
        );
        expect(find.byKey(const Key('kijiji_backup_words_grid')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'Merchant Toggle is strictly HIDDEN for Tourist and ShopManager/CashierPos (ADR-0007 §10.3), and failed claim preserves inputs cleanly',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. Tourist role -> merchant toggle hidden!
        for (final List<String> deniedRoles in const <List<String>>[
          <String>['tourist'],
          <String>['neighbor', 'shop_manager'],
          <String>['neighbor', 'cashier_pos'],
        ]) {
          final _FreshAccountOnboardingFacade deniedFacade =
              _FreshAccountOnboardingFacade(activeMemberRoles: deniedRoles);
          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey<String>('denied_${deniedRoles.join('_')}'),
              theme: buildKijijiTheme(),
              home: KijijiOnboardingFlow(
                facade: deniedFacade,
                onOnboardingComplete: () {},
              ),
            ),
          );
          await tester.pumpAndSettle();
          await _advanceToOnboardingProfileStep(tester);
          expect(
            find.byKey(const Key('kijiji_onboard_merchant_toggle')),
            findsNothing,
            reason: 'Merchant toggle must be hidden for roles $deniedRoles',
          );
        }

        // 2. Claim submission error keeps user on Profile step with inputs intact & lets toggle off continue!
        final _FreshAccountOnboardingFacade failingFacade =
            _FreshAccountOnboardingFacade(
          activeMemberRoles: const <String>['neighbor'],
          failMerchantClaim: true,
        );
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey<String>('failing_claim_app'),
            theme: buildKijijiTheme(),
            home: KijijiOnboardingFlow(
              facade: failingFacade,
              onOnboardingComplete: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();
        await _advanceToOnboardingProfileStep(tester);
        await _tapVisible(tester, const Key('kijiji_onboard_merchant_toggle'));
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_shop_name_input')),
          'Harbor Tailor',
        );
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_shop_landmark_input')),
          'Opposite the clock tower',
        );
        await _tapVisible(tester, const Key('kijiji_onboard_name_continue_btn'));

        expect(failingFacade.submitMerchantClaimCalls, equals(1));
        expect(
          find.byKey(const Key('kijiji_onboard_merchant_error_banner')),
          findsOneWidget,
        );
        expect(find.textContaining('RELAY_UNREACHABLE'), findsNothing);
        expect(
          tester
              .widget<TextField>(
                find.byKey(const Key('kijiji_onboard_shop_name_input')),
              )
              .controller
              ?.text,
          equals('Harbor Tailor'),
        );

        // Toggle off -> Continue advances cleanly!
        await _tapVisible(tester, const Key('kijiji_onboard_merchant_toggle'));
        await _tapVisible(tester, const Key('kijiji_onboard_name_continue_btn'));
        expect(find.byKey(const Key('kijiji_backup_words_grid')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Sprint L Deliverable 3 — Startup / Unlock / Resume Wallet Auto-Sync (Punt 4)', () {
    testWidgets(
      'Auto-syncs wallet balance post-frame on startup (updating Home without opening Wallet), on unlock facade swap, and on resume respecting 15s cooldown',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        DateTime fakeNow = DateTime.utc(2026, 12, 30, 10, 0, 0);
        final _AutoSyncBalanceFacade facade1 = _AutoSyncBalanceFacade(
          initialSats: 0,
          syncedSats: 42500,
        );

        await tester.pumpWidget(
          SovereignCommunityApp(
            facade: facade1,
            nowProvider: () => fakeNow,
          ),
        );
        await tester.pumpAndSettle();

        // Startup synced automatically without ever tapping Wallet tab!
        expect(facade1.syncWalletBalanceCallCount, equals(1));
        expect(find.text('42,500 sats'), findsOneWidget);

        // Resume inside 15s cooldown (+5s) -> suppressed!
        fakeNow = fakeNow.add(const Duration(seconds: 5));
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await tester.pumpAndSettle();
        expect(facade1.syncWalletBalanceCallCount, equals(1));

        // Resume after 15s cooldown (+20s) -> syncs automatically!
        fakeNow = fakeNow.add(const Duration(seconds: 20));
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await tester.pumpAndSettle();
        expect(facade1.syncWalletBalanceCallCount, equals(2));

        // Facade swap (simulating PIN/Biometric unlock) -> syncs immediately on new facade!
        final _AutoSyncBalanceFacade facade2 = _AutoSyncBalanceFacade(
          initialSats: 0,
          syncedSats: 88000,
        );
        await tester.pumpWidget(
          SovereignCommunityApp(
            facade: facade2,
            nowProvider: () => fakeNow,
          ),
        );
        await tester.pumpAndSettle();
        expect(facade2.syncWalletBalanceCallCount, equals(1));
        expect(find.text('88,000 sats'), findsOneWidget);

        // Offline mode skips auto-sync cleanly
        final _AutoSyncBalanceFacade offlineFacade = _AutoSyncBalanceFacade(
          initialSats: 0,
          syncedSats: 99000,
        );
        await tester.pumpWidget(
          SovereignCommunityApp(
            key: const ValueKey<String>('offline_autosync_app'),
            facade: offlineFacade,
            initialConnectivity: ConnectivityState.offline,
            nowProvider: () => fakeNow,
          ),
        );
        await tester.pumpAndSettle();
        expect(offlineFacade.syncWalletBalanceCallCount, equals(0));

        // Non-live preview mode skips auto-sync cleanly
        final _AutoSyncBalanceFacade previewFacade = _AutoSyncBalanceFacade(
          initialSats: 0,
          syncedSats: 77000,
          liveNetwork: false,
        );
        await tester.pumpWidget(
          SovereignCommunityApp(
            key: const ValueKey<String>('preview_autosync_app'),
            facade: previewFacade,
            nowProvider: () => fakeNow,
          ),
        );
        await tester.pumpAndSettle();
        expect(previewFacade.syncWalletBalanceCallCount, equals(0));
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Sprint L Deliverable 4 — 4-Locale Strings & Neutral Brand Hygiene', () {
    test('All Sprint L AppStrings keys are localized across en/fr/sw/ur with zero banned jargon or pilot names', () {
      const List<String> sprintLKeys = <String>[
        'community_gate_title',
        'community_gate_subtitle',
        'community_gate_recovery_btn',
        'onboarding_profile_title',
        'onboarding_photo_add',
        'onboarding_photo_change',
        'onboarding_photo_uploading',
        'onboarding_photo_upload_failed',
        'onboarding_merchant_toggle_title',
        'onboarding_merchant_toggle_subtitle',
        'onboarding_shop_name_label',
        'onboarding_shop_name_hint',
        'onboarding_shop_landmark_label',
        'onboarding_shop_landmark_hint',
        'onboarding_shop_category_label',
        'onboarding_shop_cat_food',
        'onboarding_shop_cat_services',
        'onboarding_shop_cat_crafts',
        'onboarding_shop_cat_cafe',
        'onboarding_shop_cat_health',
        'onboarding_shop_cat_other',
        'onboarding_shop_name_required',
        'onboarding_shop_landmark_required',
        'onboarding_merchant_claim_failed',
        'onboarding_submitting_cta',
      ];
      final RegExp bannedJargonOrPilot = RegExp(
        r'\b(spark|nip-42|nsec|npub|bip-39|strongbox|relay|kimbo|kilifi)\b',
        caseSensitive: false,
      );
      for (final String key in sprintLKeys) {
        for (final AppLanguage lang in AppLanguage.values) {
          final String value = AppStrings.t(lang, key);
          expect(value, isNot(equals(key)), reason: 'Missing $lang key: $key');
          expect(value.trim(), isNotEmpty);
          expect(
            bannedJargonOrPilot.hasMatch(value),
            isFalse,
            reason: 'Banned term in $lang/$key: "$value"',
          );
        }
      }
    });
  });
}
