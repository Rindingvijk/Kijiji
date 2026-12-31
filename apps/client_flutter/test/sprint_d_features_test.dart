// Deterministic verification suite for Sprint D3 Flutter Application, UI & Polish:
// 1. Live BTC/KES fiat rate refresh triggers (`#3`): mount, Home Rate tap, sync, Wallet switch, offline resilience
// 2. Nostr `nsec` auto-hydration, Dual-Scope `syncProfileToPublicNostr` (`A1`), Public Blossom routing (`A2`),
//    `KijijiBlossomImage(allowPublicHttps)`, & honest External `lud16` Wallet + Edit Profile UX
// 3. `Reset Device` 200ms modal-close `StateError` fix (`#1`) with eager post-dispose throwing facade
// 4. P2 UI, RTL & A11y Polish (`#9`): Urdu RTL chevron flip, Market Add Listing slop removal,
//    Product Detail seller avatar (`KijijiBlossomImage` + initials fallback), & `group_chat_send_btn` semantics/tooltip

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/rust_ffi_runtime_facade.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/compose_sheets.dart';
import 'package:project_communty_app/presentation/screens/group_chat_sheet.dart';
import 'package:project_communty_app/presentation/screens/market_product_detail_sheet.dart';
import 'package:project_communty_app/presentation/screens/onboarding_flow_screen.dart';
import 'package:project_communty_app/presentation/screens/profiles_settings_sheet.dart';
import 'package:project_communty_app/presentation/screens/public_profile_sheet.dart';
import 'package:project_communty_app/presentation/widgets/master_chrome.dart';
import 'package:project_communty_app/presentation/screens/settings_sheets.dart';
import 'package:project_communty_app/presentation/screens/townsquare_thread_sheet.dart';
import 'package:project_communty_app/presentation/tabs/settings_tab.dart';
import 'package:project_communty_app/presentation/tabs/wallet_tab.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/blossom_image.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

int _sprintDSandboxCounter = 0;

/// Allocates a repo-local test sandbox under `../../target/m21-test-sandboxes/`
/// instead of `Directory.systemTemp` (`/tmp` is rejected fail-closed by Rust
/// `FORBIDDEN_ROOT_PREFIXES` on Linux CI).
Directory _allocateSprintDTestSandboxDir(String label) {
  final Directory workspaceTarget = Directory('../../target').existsSync()
      ? Directory('../../target')
      : Directory('target');
  workspaceTarget.createSync(recursive: true);
  final String canonicalTarget = workspaceTarget.resolveSymbolicLinksSync();
  final String uniqueId =
      '${label}_${DateTime.now().microsecondsSinceEpoch}_${pid}_${_sprintDSandboxCounter++}';
  final Directory sandbox = Directory(
    '$canonicalTarget${Platform.pathSeparator}'
    'm21-test-sandboxes${Platform.pathSeparator}$uniqueId',
  );
  sandbox.createSync(recursive: true);
  final Directory canonicalSandbox =
      Directory(sandbox.resolveSymbolicLinksSync());
  addTearDown(() {
    if (canonicalSandbox.existsSync()) {
      try {
        canonicalSandbox.deleteSync(recursive: true);
      } on FileSystemException {
        // Best-effort cleanup if host OS retains transient handle briefly.
      }
    }
  });
  return canonicalSandbox;
}

/// Test double whose getters/methods throw `StateError('RustFfiRuntimeFacade has been disposed')`
/// immediately after [markDisposedForTest], reproducing the 200ms sheet-dismiss race (`#1`).
class _StrictDisposingResetFacade extends FakeAppRuntimeFacade {
  _StrictDisposingResetFacade({required super.walletBackupState});

  bool _strictDisposed = false;

  void markDisposedForTest() {
    _strictDisposed = true;
  }

  void _checkNotDisposed() {
    if (_strictDisposed) {
      throw StateError('RustFfiRuntimeFacade has been disposed');
    }
  }

  @override
  Set<String> loadMutedPubkeys() {
    _checkNotDisposed();
    return super.loadMutedPubkeys();
  }

  @override
  UserProfileModel? loadPublicProfile(
    String pubkey, {
    TownsquareScope? scope,
  }) {
    _checkNotDisposed();
    return super.loadPublicProfile(pubkey, scope: scope);
  }

  @override
  bool get showInternationalImages {
    _checkNotDisposed();
    return super.showInternationalImages;
  }

  @override
  String get publicBlossomServerUrl {
    _checkNotDisposed();
    return super.publicBlossomServerUrl;
  }

  @override
  SettingsPreferencesModel loadSettingsPreferences() {
    _checkNotDisposed();
    return super.loadSettingsPreferences();
  }
}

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

/// Test double that simulates a live Coinbase rate update on each `refreshFiatRates()` call.
class _LiveRateUpdatingFacade extends FakeAppRuntimeFacade {
  _LiveRateUpdatingFacade({
    required super.walletBackupState,
    required super.isLiveCommunityMode,
    required super.satsPerFiatMajorX100,
    required super.rateFetchedAtUnix,
    required super.nowUnix,
    required super.initialRateHistory,
    this.nextSatsPerFiatMajorX100 = 800, // 1k sats ≈ 125 KES
  });

  int nextSatsPerFiatMajorX100;
  bool throwOnRefresh = false;

  @override
  FiatRateRefreshResult refreshFiatRates() {
    if (throwOnRefresh) {
      throw StateError('Simulated disposed/offline rate failure');
    }
    satsPerFiatMajorX100 = nextSatsPerFiatMajorX100;
    return super.refreshFiatRates();
  }
}

/// Test double allowing deterministic control of authoritative [querySyncStatus]
/// after a failed `syncActiveCommunity` call (`CR-SD-DELTA-B01`).
class _AuthoritativeSyncStatusFacade extends FakeAppRuntimeFacade {
  _AuthoritativeSyncStatusFacade({
    required super.walletBackupState,
    required super.isLiveCommunityMode,
    required super.initialSyncStatus,
    super.syncOverride,
  });

  SyncStatusDto? authoritativeAfterSync;

  @override
  Future<SyncStatusDto> querySyncStatus() =>
      Future<SyncStatusDto>.value(authoritativeAfterSync ?? super.querySyncStatus());
}

void main() {
  group('Sprint D3 #3 — Live BTC/KES Fiat Rate Refresh Wiring', () {
    testWidgets(
      'Triggers live fiat rate refresh on mount (empty/stale), Home Rate card tap, Wallet tab switch, and stays calm on offline/error',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. Fresh live boot with empty rateHistory -> mount post-frame triggers live refresh & updates 1k sats ≈ 125 KES
        final _LiveRateUpdatingFacade liveFacade = _LiveRateUpdatingFacade(
          walletBackupState: WalletBackupState.active,
          isLiveCommunityMode: true,
          satsPerFiatMajorX100: 1000, // initial fallback: 100 KES
          rateFetchedAtUnix: 1700000000,
          nowUnix: 1700000600,
          initialRateHistory: const <RateHistoryPoint>[],
          nextSatsPerFiatMajorX100: 800, // live Coinbase: 125 KES
        );
        addTearDown(liveFacade.dispose);

        await tester.pumpWidget(SovereignCommunityApp(facade: liveFacade));
        await tester.pumpAndSettle();

        expect(liveFacade.refreshFiatRatesCallCount, greaterThanOrEqualTo(1));
        expect(find.text('1k sats ≈ 125 KES'), findsOneWidget);

        // 2. Tapping home_rate_bento_card refreshes live rate on demand and updates UI immediately!
        final int countBeforeTap = liveFacade.refreshFiatRatesCallCount;
        liveFacade.nextSatsPerFiatMajorX100 = 500; // 1k sats ≈ 200 KES
        await tester.tap(find.byKey(const Key('home_rate_bento_card')));
        await tester.pumpAndSettle();

        expect(
          liveFacade.refreshFiatRatesCallCount,
          equals(countBeforeTap + 1),
        );
        expect(find.text('1k sats ≈ 200 KES'), findsOneWidget);

        // 3. Switching to Wallet tab when rate becomes stale (> 300s) triggers refresh!
        liveFacade.nowUnix += 600;
        liveFacade.nextSatsPerFiatMajorX100 = 1000;
        final int countBeforeWallet = liveFacade.refreshFiatRatesCallCount;
        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();
        expect(
          liveFacade.refreshFiatRatesCallCount,
          equals(countBeforeWallet + 1),
        );

        // 4. Community sync completion (pull-to-refresh on Home -> `_handleSyncRefresh`) refreshes live fiat rate!
        await tester.tap(find.byKey(const Key('dock_tab_home')));
        await tester.pumpAndSettle();
        liveFacade.nextSatsPerFiatMajorX100 = 625; // 1k sats ≈ 160 KES
        final int countBeforeSync = liveFacade.refreshFiatRatesCallCount;
        await tester.fling(
          find.byType(Scrollable).first,
          const Offset(0, 350),
          1000,
        );
        await tester.pumpAndSettle();
        expect(
          liveFacade.refreshFiatRatesCallCount,
          greaterThan(countBeforeSync),
        );
        expect(find.text('1k sats ≈ 160 KES'), findsOneWidget);

        // 5. Error-resilient: throwing refreshFiatRates NEVER crashes shell!
        liveFacade.throwOnRefresh = true;
        await tester.tap(find.byKey(const Key('home_rate_bento_card')));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Sprint D3 A1/A2 — Dual-Scope Public Nostr Sync, Hydration, Public Blossom & External lud16 UX', () {
    test(
      'UserProfileModel.syncProfileToPublicNostr defaults false (P1-7 private-first) for Personal & Shop, and Public Blossom routes per Decision A2 when explicitly opted in',
      () async {
        final FakeAppRuntimeFacade liveFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isLiveCommunityMode: true,
          initialSyncStatus: const SyncStatusDto(
            connectivity: SyncConnectivityState.online,
            activeRelayUrl: 'wss://relay.kijiji.example',
            activeBlossomUrl: 'https://media.kijiji.example',
            pendingOutboxCount: 0,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
        );
        addTearDown(liveFacade.dispose);

        // P1-7 / QA-SJ-01 defaults: BOTH Personal and Shop default private-first (OFF)
        expect(
          liveFacade.loadOwnProfile(isShop: false).syncProfileToPublicNostr,
          isFalse,
        );
        expect(
          liveFacade.loadOwnProfile(isShop: true).syncProfileToPublicNostr,
          isFalse,
        );
        expect(
          liveFacade
              .loadOwnProfile(isShop: true)
              .copyWith(syncProfileToPublicNostr: true)
              .syncProfileToPublicNostr,
          isFalse,
        );

        // Opt IN to global Nostr -> Dual-Upload BOTH Public Blossom & Community B-1 Blossom!
        expect(liveFacade.setSyncProfileToPublicNostr(true).success, isTrue);
        expect(
          liveFacade.loadOwnProfile(isShop: false).syncProfileToPublicNostr,
          isTrue,
        );
        final PickedProfileImage png = sanitizePickedImageBytes(_kValid1x1Png);
        final ProfileOperationResult pubUpload =
            await liveFacade.uploadAndSaveOwnProfilePhoto(
          isShop: false,
          image: png,
          isBanner: false,
        );
        expect(pubUpload.success, isTrue);
        expect(liveFacade.publicBlossomUploadCount, equals(1));
        expect(liveFacade.communityBlossomUploadCount, equals(1));
        expect(
          pubUpload.profile?.pictureUrl,
          startsWith('https://media.kijiji.example/blossom/'),
        );
        expect(
          liveFacade.lastPublishedPublicPictureUrl,
          startsWith('${AppRuntimeFacade.defaultPublicBlossomServerUrl}/'),
        );

        // Toggle OFF -> persists false & uploads route ONLY to private B-1 community Blossom
        final ProfileOperationResult toggledOff =
            liveFacade.setSyncProfileToPublicNostr(false);
        expect(toggledOff.success, isTrue);
        expect(
          liveFacade.loadOwnProfile(isShop: false).syncProfileToPublicNostr,
          isFalse,
        );
        final ProfileOperationResult privUpload =
            await liveFacade.uploadAndSaveOwnProfilePhoto(
          isShop: false,
          image: png,
          isBanner: false,
        );
        expect(privUpload.success, isTrue);
        expect(liveFacade.publicBlossomUploadCount, equals(1));
        expect(liveFacade.communityBlossomUploadCount, equals(2));
        expect(liveFacade.lastPublishedPublicPictureUrl, isNull);
        expect(
          privUpload.profile?.pictureUrl,
          startsWith('https://media.kijiji.example/blossom/'),
        );
      },
    );

    testWidgets(
      'EditProfilePage shows Public Nostr sync switch (Personal only), Refresh from Nostr hydration, and respectful External lud16 UX',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: true,
        );
        addTearDown(facade.dispose);
        facade.cannedHydrationResult = const ProfileHydrationResult(
          success: true,
          hydrated: true,
          displayName: 'Amina Primal',
          about: 'Bitcoin educator on global Nostr.',
          pictureUrl: 'https://blossom.primal.net/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.jpg',
          bannerUrl: 'https://blossom.primal.net/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.jpg',
          website: 'https://amina.nostr.org',
          lud16: 'amina@primal.net',
          nip05: 'amina@primal.net',
          appliedExternalLud16: true,
          message: 'Profile refreshed from Nostr for Amina Primal.',
        );

        int stateChanges = 0;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: EditProfilePage(
              facade: facade,
              onStateChanged: () => stateChanges += 1,
            ),
          ),
        );
        await tester.pumpAndSettle();

        // 1. Personal tab shows switch defaulting OFF (`P1-7` private-first) + exact A1 subtitle
        final Finder syncSwitch = find.byKey(
          const Key('profile_public_sync_switch'),
        );
        await tester.scrollUntilVisible(
          syncSwitch,
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(syncSwitch, findsOneWidget);
        expect(
          tester.widget<SwitchListTile>(syncSwitch).value,
          isFalse,
        );
        expect(
          find.text(
            'Shares name, bio, public photo & Lightning Address with global Nostr. Neighborhood & Shop stay private.',
          ),
          findsOneWidget,
        );

        // 2. Toggle switch ON -> persists true, then OFF -> persists false on facade
        await tester.tap(syncSwitch);
        await tester.pumpAndSettle();
        expect(
          facade.loadOwnProfile(isShop: false).syncProfileToPublicNostr,
          isTrue,
        );
        expect(tester.widget<SwitchListTile>(syncSwitch).value, isTrue);
        await tester.tap(syncSwitch);
        await tester.pumpAndSettle();
        expect(
          facade.loadOwnProfile(isShop: false).syncProfileToPublicNostr,
          isFalse,
        );
        expect(tester.widget<SwitchListTile>(syncSwitch).value, isFalse);

        // 3. Tap "Refresh from Nostr" -> hydrates form fields & external lud16!
        final Finder refreshBtn = find.byKey(
          const Key('profile_refresh_from_nostr_btn'),
        );
        await tester.ensureVisible(refreshBtn);
        await tester.tap(refreshBtn);
        await tester.pumpAndSettle();

        expect(facade.hydrateOwnProfileCallCount, equals(1));
        expect(stateChanges, greaterThanOrEqualTo(2));
        expect(
          tester
              .widget<TextField>(
                find.byKey(const Key('profile_display_name_input')),
              )
              .controller
              ?.text,
          equals('Amina Primal'),
        );
        expect(
          tester
              .widget<Text>(find.byKey(const Key('profile_current_lud16')))
              .data,
          equals('amina@primal.net'),
        );
        expect(
          find.byKey(const Key('profile_external_address_active_indicator')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('profile_external_address_active_notice')),
          findsOneWidget,
        );

        // 4. Switch to Shop tab -> Public Nostr sync switch is HIDDEN (Shop stays community-only!)
        await tester.ensureVisible(find.byKey(const Key('profile_tab_shop')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('profile_tab_shop')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('profile_public_sync_switch')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('profile_refresh_from_nostr_btn')),
          findsNothing,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'KijijiOnboardingFlow auto-hydrates profile from public Nostr right after ImportNsec succeeds',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.lockedUnbacked,
          isLiveCommunityMode: true,
        );
        addTearDown(facade.dispose);
        facade.cannedHydrationResult = const ProfileHydrationResult(
          success: true,
          hydrated: true,
          displayName: 'Satoshi Neighbor',
          about: 'Building local circular economies.',
          lud16: 'satoshi@primal.net',
          appliedExternalLud16: true,
          message: 'Profile refreshed from Nostr for Satoshi Neighbor.',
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

        await tester.tap(find.byKey(const Key('kijiji_onboard_import_btn')));
        await tester.pumpAndSettle();

        // Enter synthetic valid-length nsec1 key
        const String fakeNsec =
            'nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsmhltdc';
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_nostr_key_input')),
          fakeNsec,
        );
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('kijiji_onboard_import_continue_btn')),
        );
        await tester.tap(
          find.byKey(const Key('kijiji_onboard_import_continue_btn')),
        );
        await tester.pumpAndSettle();

        // Set Spend PIN -> triggers importSovereignAccount -> auto-hydrates profile!
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_spend_pin_input')),
          '246810',
        );
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_spend_pin_confirm_input')),
          '246810',
        );
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('kijiji_onboard_spend_pin_confirm_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('kijiji_onboard_spend_pin_confirm_btn')),
        );
        await tester.pumpAndSettle();

        expect(facade.hydrateOwnProfileCallCount, equals(1));
        expect(
          facade.loadOwnProfile(isShop: false).displayName,
          equals('Satoshi Neighbor'),
        );
        expect(
          facade.loadOwnProfile(isShop: false).lud16State,
          equals(Lud16States.activeByoOverride),
        );
        expect(
          find.byKey(const Key('kijiji_onboard_profile_hydrated_banner')),
          findsOneWidget,
        );
        expect(
          find.textContaining('Satoshi Neighbor'),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'WalletTabBody displays External Lightning Address cleanly with calm helper note',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(320, 640);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);
        final UserProfileModel extProfile = facade
            .loadOwnProfile(isShop: false)
            .copyWith(
              lud16: 'alice@primal.net',
              lud16State: Lud16States.activeByoOverride,
            );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WalletTabBody(
                snapshot: facade.loadHomeSnapshot(),
                language: AppLanguage.en,
                lockCode: null,
                activities: const <WalletActivityItem>[],
                personalProfile: extProfile,
                onGoToBackupKit: () {},
                onOpenReceive: () {},
                onOpenProfiles: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('alice@primal.net'), findsOneWidget);
        expect(find.text('Active · External Address'), findsOneWidget);
        expect(
          find.byKey(const Key('wallet_external_lud16_note')),
          findsOneWidget,
        );
        expect(
          find.text(
            'Public profile & zaps go to alice@primal.net — Receive here always adds sats to this Kijiji Wallet.',
          ),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'KijijiBlossomImage allowPublicHttps stays fail-closed by default, permits validated public HTTPS when opted-in, and still blocks private community hosts',
      (WidgetTester tester) async {
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);
        const String publicUrl =
            'https://blossom.primal.net/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.png';

        // 1. Default allowPublicHttps == false -> stays fail-closed to fallback
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: KijijiBlossomImage(
                facade: facade,
                imageUrl: publicUrl,
                width: 48,
                height: 48,
                fallbackBuilder: (_) =>
                    const Text('FB', key: Key('default_fb')),
              ),
            ),
          ),
        );
        await tester.pump();
        expect(find.byKey(const Key('default_fb')), findsOneWidget);
        expect(find.byType(Image), findsNothing);

        // 2. Opt-in allowPublicHttps == true -> renders Image.network for public HTTPS
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: KijijiBlossomImage(
                facade: facade,
                imageUrl: publicUrl,
                allowPublicHttps: true,
                width: 48,
                height: 48,
                fallbackBuilder: (_) =>
                    const Text('FB', key: Key('public_fb')),
              ),
            ),
          ),
        );
        await tester.pump();
        final Image netImg = tester.widget<Image>(find.byType(Image));
        expect(netImg.image, isA<NetworkImage>());

        // 3. Even with allowPublicHttps == true, malformed URL on private community Blossom host is STILL blocked!
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: KijijiBlossomImage(
                facade: facade,
                imageUrl: 'https://media.kijiji.example/evil-unauth.png',
                allowPublicHttps: true,
                width: 48,
                height: 48,
                fallbackBuilder: (_) =>
                    const Text('FB', key: Key('blocked_priv_fb')),
              ),
            ),
          ),
        );
        await tester.pump();
        expect(find.byKey(const Key('blocked_priv_fb')), findsOneWidget);
        expect(find.byType(Image), findsNothing);
      },
    );
  });

  group('Sprint D3 #1 — Reset Device 200ms Modal-Close Zero-StateError Fix', () {
    testWidgets(
      'Disposing facade immediately inside onResetToOnboarding throws ZERO StateError during 200ms Privacy & Safety sheet dismiss animation',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _StrictDisposingResetFacade facade = _StrictDisposingResetFacade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);
        // Seed a muted pubkey so _SettingsPrivacySafetySheetState caches muted entries too!
        facade.toggleMutePubkey(
          pubkey:
              'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
          muted: true,
        );

        bool resetCallbackInvoked = false;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Builder(
              builder: (BuildContext context) => Scaffold(
                body: Center(
                  child: FilledButton(
                    key: const Key('open_privacy_for_reset_test'),
                    onPressed: () {
                      showSettingsPrivacySafetySheet(
                        context: context,
                        facade: facade,
                        snapshot: facade.loadHomeSnapshot(),
                        isWebSurface: false,
                        onResetToOnboarding: () async {
                          resetCallbackInvoked = true;
                          // Immediately dispose facade while modal bottom sheet is mid-200ms dismiss animation!
                          facade.markDisposedForTest();
                        },
                      );
                    },
                    child: const Text('Open Privacy'),
                  ),
                ),
              ),
            ),
          ),
        );

        await tester.tap(find.byKey(const Key('open_privacy_for_reset_test')));
        await tester.pumpAndSettle();

        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_reset_device_btn')),
          220,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.ensureVisible(
          find.byKey(const Key('settings_reset_device_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_reset_device_btn')));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('settings_reset_backup_checkbox')));
        await tester.enterText(
          find.byKey(const Key('settings_reset_phrase_input')),
          'RESET',
        );
        if (find
            .byKey(const Key('reset_device_spend_pin_input'))
            .evaluate()
            .isNotEmpty) {
          await tester.enterText(
            find.byKey(const Key('reset_device_spend_pin_input')),
            '123456',
          );
        }
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_reset_confirm_btn')));

        // Pump intermediate frames across the 200ms sheet-dismiss animation!
        await tester.pump(const Duration(milliseconds: 50));
        expect(tester.takeException(), isNull);
        await tester.pump(const Duration(milliseconds: 100));
        expect(tester.takeException(), isNull);
        await tester.pumpAndSettle();

        expect(resetCallbackInvoked, isTrue);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('Sprint D3 #9 — P2 UI, RTL & A11y Polish', () {
    testWidgets(
      'SettingsTabBody mirrors trailing chevron horizontally in Urdu RTL and leaves LTR unflipped',
      (WidgetTester tester) async {
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);

        // 1. Urdu RTL -> chevronRight wrapped in horizontal Transform.flip (scaleX < 0)
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Directionality(
              textDirection: TextDirection.rtl,
              child: Scaffold(
                body: SettingsTabBody(
                  snapshot: facade.loadHomeSnapshot(),
                  showDockLabels: false,
                  language: AppLanguage.ur,
                  facade: facade,
                  onToggleDockLabels: (_) {},
                  onCompleteBackupUnlock: () {},
                  onOpenBackupQuiz: () {},
                  onOpenMerchantPos: () {},
                  onSelectLanguage: (_) {},
                  onOpenProfiles: () {},
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final Finder rtlProfileTile = find.byKey(
          const Key('settings_profiles_tile'),
        );
        final Transform rtlFlip = tester.widget<Transform>(
          find.descendant(
            of: rtlProfileTile,
            matching: find.byType(Transform),
          ),
        );
        expect(rtlFlip.transform.storage[0], lessThan(0));

        // 2. English LTR -> chevronRight unflipped (scaleX > 0)
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Directionality(
              textDirection: TextDirection.ltr,
              child: Scaffold(
                body: SettingsTabBody(
                  snapshot: facade.loadHomeSnapshot(),
                  showDockLabels: false,
                  language: AppLanguage.en,
                  facade: facade,
                  onToggleDockLabels: (_) {},
                  onCompleteBackupUnlock: () {},
                  onOpenBackupQuiz: () {},
                  onOpenMerchantPos: () {},
                  onSelectLanguage: (_) {},
                  onOpenProfiles: () {},
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final Transform ltrFlip = tester.widget<Transform>(
          find.descendant(
            of: find.byKey(const Key('settings_profiles_tile')),
            matching: find.byType(Transform),
          ),
        );
        expect(ltrFlip.transform.storage[0], greaterThan(0));
      },
    );

    testWidgets(
      'MarketAddProductSheet removes leftover EXIF photo slop copy cleanly',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MarketAddProductSheet(
                snapshot: facade.loadHomeSnapshot(),
                onPublishListing: ({
                  required String title,
                  required String description,
                  required int priceSats,
                  required String priceAmountStr,
                  required String currency,
                  String? category,
                  String? discountLabel,
                  Uint8List? photoBytes,
                  List<Uint8List>? photoBytesList,
                  List<String>? retainedImageRefs,
                  List<String>? tags,
                  MarketStockMode stockMode = MarketStockMode.singleItem,
                  MarketFulfillmentMode fulfillmentMode =
                      MarketFulfillmentMode.pickup,
                  MarketPaymentPreference paymentPreference =
                      MarketPaymentPreference.payAtPickup,
                  String? pickupArea,
                  ProfileSlot? authorSlot,
                  String? listingId,
                }) =>
                    const MarketListingPublishResult(
                      success: true,
                      message: 'Published',
                    ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('market_photo_privacy_note')), findsNothing);
        expect(
          find.textContaining('Location info is automatically removed'),
          findsNothing,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'MarketProductDetailSheet renders seller KijijiBlossomImage(allowPublicHttps: true) & initials fallback instead of static person outline icon',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        const String sellerWithPicPk =
            'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc';
        const String sellerNoPicPk =
            'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee';
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          additionalPeerProfiles: const <UserProfileModel>[
            UserProfileModel(
              pubkey: sellerWithPicPk,
              isShopProfile: false,
              displayName: 'Juma Mwangi',
              pictureUrl:
                  'https://blossom.primal.net/1111111111111111111111111111111111111111111111111111111111111111.jpg',
            ),
            UserProfileModel(
              pubkey: sellerNoPicPk,
              isShopProfile: false,
              displayName: 'Wanjiru Kamau',
            ),
          ],
        );
        addTearDown(facade.dispose);

        // 1. Seller with Public Blossom avatar -> renders KijijiBlossomImage(allowPublicHttps: true)
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MarketProductDetailSheet(
                facade: facade,
                snapshot: facade.loadHomeSnapshot(),
                item: const MarketProductItem(
                  id: 'prod_seller_pic',
                  name: 'Fresh Mangoes',
                  merchantName: 'Juma Mwangi',
                  merchantPubkey: sellerWithPicPk,
                  priceSats: 2500,
                ),
                onPayProduct: (_) {},
                onMessageSeller: (_) {},
                onOpenSellerProfile: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final Finder sellerRow = find.byKey(
          const Key('product_detail_seller_row'),
        );
        await tester.scrollUntilVisible(
          sellerRow,
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(
          find.byKey(const Key('product_detail_seller_avatar_image')),
          findsOneWidget,
        );
        expect(
          tester
              .widget<KijijiBlossomImage>(
                find.byKey(const Key('product_detail_seller_avatar_image')),
              )
              .allowPublicHttps,
          isTrue,
        );
        // No static person outline icon inside seller row
        expect(
          find.descendant(
            of: find.byKey(const Key('product_detail_seller_avatar')),
            matching: find.byWidgetPredicate(
              (Widget w) => w is KijijiStiftIcon && w.icon == StiftIconId.person,
            ),
          ),
          findsNothing,
        );

        // 2. Seller without photo -> renders clean initials fallback ("WK")
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MarketProductDetailSheet(
                facade: facade,
                snapshot: facade.loadHomeSnapshot(),
                item: const MarketProductItem(
                  id: 'prod_seller_nopic',
                  name: 'Handwoven Basket',
                  merchantName: 'Wanjiru Kamau',
                  merchantPubkey: sellerNoPicPk,
                  priceSats: 4000,
                ),
                onPayProduct: (_) {},
                onMessageSeller: (_) {},
                onOpenSellerProfile: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.scrollUntilVisible(
          find.byKey(const Key('product_detail_seller_row')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        expect(
          find.byKey(const Key('product_detail_seller_initials')),
          findsOneWidget,
        );
        expect(find.text('WK'), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'GroupChatSheet exposes Send message Semantics and Tooltip on group_chat_send_btn',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);
        final ChatGroupModel group = facade.loadChatGroups().first;

        final SemanticsHandle semHandle = tester.ensureSemantics();
        try {
          await tester.pumpWidget(
            MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: GroupChatSheet(
                  facade: facade,
                  initialGroup: group,
                  onStateChanged: () {},
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          expect(find.byKey(const Key('group_chat_send_btn')), findsOneWidget);
          expect(
            find.byWidgetPredicate(
              (Widget w) => w is Tooltip && w.message == 'Send message',
            ),
            findsOneWidget,
          );
          expect(find.bySemanticsLabel('Send message'), findsOneWidget);
          expect(tester.takeException(), isNull);
        } finally {
          semHandle.dispose();
        }
      },
    );
  });

  group('Sprint D3 — RustFfiRuntimeFacade Async Wire Contract Parity', () {
    test(
      'RustFfiRuntimeFacade.hydrateOwnProfileFromPublicRelays & refreshFiatRatesAsync dispatch exact JSON contracts',
      () async {
        final RustFfiRuntimeFacade facade =
            RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700505000,
          executeNetworkInline: true,
        );
        addTearDown(() async => facade.disposeAndDrain());

        expect(facade.provisionSovereignAccount('246810').success, isTrue);

        // 1. hydrate_own_profile_from_public_relays wire contract
        facade.workerHookForTest = (Uint8List cmdUtf8, String traceId) async {
          final Map<String, dynamic> cmd =
              jsonDecode(utf8.decode(cmdUtf8)) as Map<String, dynamic>;
          expect(cmd['command'], equals('hydrate_own_profile_from_public_relays'));
          return <String, dynamic>{
            'status': 'ok',
            'message': jsonEncode(<String, dynamic>{
              'hydrated': true,
              'display_name': 'Nostr Imported',
              'about': 'Hello from Damus & Primal!',
              'picture':
                  'https://blossom.primal.net/2222222222222222222222222222222222222222222222222222222222222222.jpg',
              'banner': null,
              'website': 'https://example.org',
              'lud16': 'imported@primal.net',
              'nip05': 'imported@primal.net',
              'applied_external_lud16': true,
            }),
            'trace_id': traceId,
          };
        };

        final ProfileHydrationResult hydRes =
            await facade.hydrateOwnProfileFromPublicRelays();
        expect(hydRes.success, isTrue);
        expect(hydRes.hydrated, isTrue);
        expect(hydRes.displayName, equals('Nostr Imported'));
        expect(hydRes.lud16, equals('imported@primal.net'));
        expect(hydRes.appliedExternalLud16, isTrue);
        expect(
          hydRes.pictureUrl,
          equals(
            'https://blossom.primal.net/2222222222222222222222222222222222222222222222222222222222222222.jpg',
          ),
        );

        // 2. refreshFiatRatesAsync wire contract via worker isolate
        facade.workerHookForTest = (Uint8List cmdUtf8, String traceId) async {
          final Map<String, dynamic> cmd =
              jsonDecode(utf8.decode(cmdUtf8)) as Map<String, dynamic>;
          expect(cmd['command'], equals('refresh_fiat_rates'));
          return <String, dynamic>{
            'status': 'ok',
            'message': jsonEncode(<String, dynamic>{
              'currency': 'KES',
              'sats_per_fiat_major_x100': 775,
              'fetched_at_unix': 1700505000,
              'source': 'public_fiat_feed',
              'rate_history': <Map<String, dynamic>>[
                <String, dynamic>{
                  'timestamp_unix': 1700505000,
                  'sats_per_fiat_major_x100': 775,
                },
              ],
            }),
            'trace_id': traceId,
          };
        };

        final FiatRateRefreshResult rateRes =
            await facade.refreshFiatRatesAsync();
        expect(rateRes.success, isTrue);
        expect(rateRes.currency, equals('KES'));
        expect(rateRes.satsPerFiatMajorX100, equals(775));
        expect(rateRes.source, equals('public_fiat_feed'));
      },
    );
  });

  group('Sprint D3 Security & Code Review Remediation Regressions', () {
    test(
      'CR-SD-B01: RustFfiRuntimeFacade Option 1 Dual-Upload dispatches BOTH Public & Community B-1 Blossom and forwards picture_url + public_picture_url (Shop & opt-out stay strictly B-1 only)',
      () async {
        final Directory tmpDir =
            _allocateSprintDTestSandboxDir('kijiji_crsdb01');

        final RustFfiRuntimeFacade facade =
            RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700506000,
          executeNetworkInline: true,
        );
        addTearDown(() async => facade.disposeAndDrain());

        final Uint8List msk = Uint8List.fromList(
          List<int>.generate(32, (int i) => (i * 7 + 3) & 0xFF),
        );
        expect(
          facade
              .configureNativeStorage(
                storageRootDir: tmpDir.path,
                dbPath: '${tmpDir.path}/vault.db',
                masterStorageKeyBytes: msk,
              )
              .success,
          isTrue,
        );
        expect(facade.provisionSovereignAccount('246810').success, isTrue);
        final List<String> words = facade.fetchBackupWords().words;
        final List<int> quizIdx = facade.generateBackupQuizIndices();
        expect(
          facade
              .submitBackupQuiz(
                quizIdx,
                <String>[words[quizIdx[0]], words[quizIdx[1]], words[quizIdx[2]]],
              )
              .success,
          isTrue,
        );
        expect(facade.provisionShopAccount('654321')['status'], equals('ok'));
        expect(
          facade.activeBlossomOriginUrl,
          equals('https://media.kijiji.example'),
        );
        facade.setLiveNetworkEnabledForTest(true);

        final PickedProfileImage picked = sanitizePickedImageBytes(_kValid1x1Png);
        final String digest = sha256Hex(picked.bytes);
        final String expectedPublicUrl =
            'https://blossom.primal.net/$digest.png';
        final String expectedCommunityUrl =
            'https://media.kijiji.example/blossom/$digest';

        // 1. Personal with syncProfileToPublicNostr == true -> Dual-Upload BOTH Public & Community B-1!
        final List<String> dispatchedUploads = <String>[];
        final List<String> stagedPathsSeen = <String>[];
        Map<String, dynamic>? capturedPublishCmd;

        facade.workerHookForTest = (Uint8List cmdUtf8, String traceId) async {
          final Map<String, dynamic> cmd =
              jsonDecode(utf8.decode(cmdUtf8)) as Map<String, dynamic>;
          final String command = cmd['command'] as String;
          dispatchedUploads.add(command);
          final String stagedPath = cmd['staged_file_path'] as String;
          stagedPathsSeen.add(stagedPath);
          // Simulate Rust RAII guard unlinking each staged file on read!
          final File f = File(stagedPath);
          expect(f.existsSync(), isTrue);
          f.deleteSync();
          if (command == 'upload_public_blossom_image_file') {
            return <String, dynamic>{
              'status': 'ok',
              'message': jsonEncode(<String, dynamic>{
                'sha256': digest,
                'full_url': expectedPublicUrl,
                'mime': 'image/png',
                'size_bytes': picked.bytes.length,
                'storage_class': 'B-2',
              }),
              'trace_id': traceId,
            };
          }
          expect(command, equals('upload_blossom_image_file'));
          expect(cmd['storage_class'], equals('B-1'));
          return <String, dynamic>{
            'status': 'ok',
            'message': jsonEncode(<String, dynamic>{
              'sha256': digest,
              'full_url': expectedCommunityUrl,
              'mime': 'image/png',
              'size_bytes': picked.bytes.length,
              'storage_class': 'B-1',
            }),
            'trace_id': traceId,
          };
        };
        facade.syncDispatchHookForTest =
            (Map<String, dynamic> cmd, String traceId) {
          if (cmd['command'] == 'publish_profile_metadata') {
            capturedPublishCmd = Map<String, dynamic>.from(cmd);
            return <String, dynamic>{
              'status': 'ok',
              'message': '{"kind":0}',
              'trace_id': traceId,
            };
          }
          return null;
        };

        // 0. P1-7 / QA-SJ-01: Default newly provisioned account has syncProfileToPublicNostr == false
        //    and routes strictly to private Community B-1 Blossom only!
        expect(
          facade.loadOwnProfile(isShop: false).syncProfileToPublicNostr,
          isFalse,
        );
        final ProfileOperationResult defaultPrivateRes =
            await facade.uploadAndSaveOwnProfilePhoto(
          isShop: false,
          image: picked,
          isBanner: false,
        );
        expect(
          defaultPrivateRes.success,
          isTrue,
          reason: defaultPrivateRes.message,
        );
        expect(dispatchedUploads, equals(<String>['upload_blossom_image_file']));
        expect(capturedPublishCmd!['picture_url'], equals(expectedCommunityUrl));
        expect(capturedPublishCmd!.containsKey('public_picture_url'), isFalse);

        // 1. Explicitly opt in via setSyncProfileToPublicNostr(true) -> Dual-Upload BOTH Public & Community B-1!
        expect(facade.setSyncProfileToPublicNostr(true).success, isTrue);
        expect(
          facade.loadOwnProfile(isShop: false).syncProfileToPublicNostr,
          isTrue,
        );
        dispatchedUploads.clear();
        stagedPathsSeen.clear();
        capturedPublishCmd = null;

        final ProfileOperationResult dualAvatarRes =
            await facade.uploadAndSaveOwnProfilePhoto(
          isShop: false,
          image: picked,
          isBanner: false,
        );
        expect(dualAvatarRes.success, isTrue, reason: dualAvatarRes.message);
        expect(
          dispatchedUploads,
          equals(<String>[
            'upload_public_blossom_image_file',
            'upload_blossom_image_file',
          ]),
        );
        expect(stagedPathsSeen.toSet().length, equals(2));
        expect(capturedPublishCmd, isNotNull);
        expect(capturedPublishCmd!['picture_url'], equals(expectedCommunityUrl));
        expect(
          capturedPublishCmd!['public_picture_url'],
          equals(expectedPublicUrl),
        );
        expect(capturedPublishCmd!.containsKey('public_banner_url'), isFalse);

        // Banner Dual-Upload forwards BOTH banner_url and public_banner_url
        dispatchedUploads.clear();
        capturedPublishCmd = null;
        final ProfileOperationResult dualBannerRes =
            await facade.uploadAndSaveOwnProfilePhoto(
          isShop: false,
          image: picked,
          isBanner: true,
        );
        expect(dualBannerRes.success, isTrue, reason: dualBannerRes.message);
        expect(
          dispatchedUploads,
          equals(<String>[
            'upload_public_blossom_image_file',
            'upload_blossom_image_file',
          ]),
        );
        expect(capturedPublishCmd!['banner_url'], equals(expectedCommunityUrl));
        expect(
          capturedPublishCmd!['public_banner_url'],
          equals(expectedPublicUrl),
        );

        // 2. Shop upload stays STRICTLY private Community B-1 only (ZERO public upload or public_*_url!)
        dispatchedUploads.clear();
        capturedPublishCmd = null;
        final ProfileOperationResult shopUploadRes =
            await facade.uploadAndSaveOwnProfilePhoto(
          isShop: true,
          image: picked,
          isBanner: false,
        );
        expect(shopUploadRes.success, isTrue, reason: shopUploadRes.message);
        expect(dispatchedUploads, equals(<String>['upload_blossom_image_file']));
        expect(capturedPublishCmd!['picture_url'], equals(expectedCommunityUrl));
        expect(capturedPublishCmd!.containsKey('public_picture_url'), isFalse);
        expect(capturedPublishCmd!.containsKey('public_banner_url'), isFalse);

        // 3. Personal with syncProfileToPublicNostr == false stays STRICTLY private Community B-1 only!
        facade.setSyncProfileToPublicNostrForTest(false);
        dispatchedUploads.clear();
        capturedPublishCmd = null;
        final ProfileOperationResult optOutRes =
            await facade.uploadAndSaveOwnProfilePhoto(
          isShop: false,
          image: picked,
          isBanner: false,
        );
        expect(optOutRes.success, isTrue, reason: optOutRes.message);
        expect(dispatchedUploads, equals(<String>['upload_blossom_image_file']));
        expect(capturedPublishCmd!['picture_url'], equals(expectedCommunityUrl));
        expect(capturedPublishCmd!.containsKey('public_picture_url'), isFalse);

        final Directory stagingDir = Directory('${tmpDir.path}/media_staging');
        if (stagingDir.existsSync()) {
          expect(stagingDir.listSync(), isEmpty);
        }
      },
    );

    testWidgets(
      'CR-SD-B02: PublicProfileSheet & TownsquareThreadSheet render Personal public HTTPS avatars/banners while keeping Shop & attachments strictly Blossom-pinned',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        const String personalPk =
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        const String shopPk =
            'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        const String publicAvatarUrl =
            'https://blossom.primal.net/3333333333333333333333333333333333333333333333333333333333333333.png';
        const String publicBannerUrl =
            'https://blossom.primal.net/4444444444444444444444444444444444444444444444444444444444444444.jpg';

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          additionalPeerProfiles: const <UserProfileModel>[
            UserProfileModel(
              pubkey: personalPk,
              isShopProfile: false,
              displayName: 'Zuri Primal',
              about: 'Personal public HTTPS avatar & banner.',
              pictureUrl: publicAvatarUrl,
              bannerUrl: publicBannerUrl,
            ),
            UserProfileModel(
              pubkey: shopPk,
              isShopProfile: true,
              displayName: 'Kilifi Bakery',
              about: 'Shop profile MUST stay Blossom-pinned.',
              pictureUrl: publicAvatarUrl,
              bannerUrl: publicBannerUrl,
            ),
          ],
        );
        addTearDown(facade.dispose);

        // 1. PublicProfileSheet: Personal profile renders BOTH public HTTPS avatar & banner
        String targetPk = personalPk;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: Builder(
                builder: (BuildContext context) => Center(
                  child: FilledButton(
                    key: const Key('crsdb02_open_profile_btn'),
                    onPressed: () {
                      showPublicProfileSheet(
                        context: context,
                        facade: facade,
                        initialPubkey: targetPk,
                        zapScope: 'LOCAL_COMMUNITY',
                        onMessageProfile: (_) {},
                        onReportProfile: (_) {},
                        onFollowChanged: () {},
                      );
                    },
                    child: const Text('Open'),
                  ),
                ),
              ),
            ),
          ),
        );

        await tester.tap(find.byKey(const Key('crsdb02_open_profile_btn')));
        await tester.pumpAndSettle();
        final KijijiBlossomImage personalAvatarImg =
            tester.widget<KijijiBlossomImage>(
          find.byKey(const Key('public_profile_avatar_network_image')),
        );
        final KijijiBlossomImage personalBannerImg =
            tester.widget<KijijiBlossomImage>(
          find.byKey(const Key('public_profile_banner_network_image')),
        );
        expect(personalAvatarImg.allowPublicHttps, isTrue);
        expect(personalBannerImg.allowPublicHttps, isTrue);
        await tester.tap(find.byKey(const Key('public_profile_close_btn')));
        await tester.pumpAndSettle();

        // 2. PublicProfileSheet: Shop profile rejects off-origin public HTTPS (stays Blossom-pinned!)
        targetPk = shopPk;
        await tester.tap(find.byKey(const Key('crsdb02_open_profile_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('public_profile_avatar_network_image')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('public_profile_banner_network_image')),
          findsNothing,
        );
        expect(find.text('KB'), findsOneWidget);
        await tester.tap(find.byKey(const Key('public_profile_close_btn')));
        await tester.pumpAndSettle();

        // 3. TownsquareThreadSheet: Personal author renders public HTTPS avatar; Shop author stays pinned!
        const TownsquarePostItem personalPost = TownsquarePostItem(
          id: 'post_personal_pub_avatar',
          kind: TownsquarePostKind.note,
          authorSlot: ProfileSlot.personal,
          authorPubkey: personalPk,
          authorName: 'Zuri Primal',
          authorInitials: 'ZP',
          authorPictureUrl: publicAvatarUrl,
          timestampLabel: '2m ago',
          body: 'Checking public HTTPS avatar in thread sheet.',
          repliesCount: 0,
          repostsCount: 0,
          zapsSats: 0,
          isInternational: false,
        );
        const TownsquarePostItem shopPost = TownsquarePostItem(
          id: 'post_shop_off_origin_avatar',
          kind: TownsquarePostKind.note,
          authorSlot: ProfileSlot.shop,
          authorPubkey: shopPk,
          authorName: 'Kilifi Bakery',
          authorInitials: 'KB',
          authorPictureUrl: publicAvatarUrl,
          timestampLabel: '3m ago',
          body: 'Shop author avatar stays strictly Blossom-pinned.',
          repliesCount: 0,
          repostsCount: 0,
          zapsSats: 0,
          isInternational: false,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareThreadSheet(
                facade: facade,
                initialPost: personalPost,
                scope: TownsquareScope.community,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final KijijiBlossomImage threadPersonalAvatar =
            tester.widget<KijijiBlossomImage>(
          find.byKey(
            const Key('thread_post_author_avatar_post_personal_pub_avatar'),
          ),
        );
        expect(threadPersonalAvatar.allowPublicHttps, isTrue);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareThreadSheet(
                facade: facade,
                initialPost: shopPost,
                scope: TownsquareScope.community,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(
            const Key('thread_post_author_avatar_post_shop_off_origin_avatar'),
          ),
          findsNothing,
        );
        expect(find.text('KB'), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'SEC-D-06: KijijiBlossomImage strictly unions widget.privateCommunityHosts AND facade.privateCommunityHosts so subset overrides never leak other private hosts',
      (WidgetTester tester) async {
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        addTearDown(facade.dispose);
        // Facade privateCommunityHosts includes relay.kijiji.example & media.kijiji.example
        expect(facade.privateCommunityHosts, contains('relay.kijiji.example'));

        // Caller passes a disjoint subset in widget.privateCommunityHosts
        const Set<String> callerSubset = <String>{'other-private.community.example'};

        // 1. Local allowPublicHttps: true -> blocks facade private host EVEN WHEN widget.privateCommunityHosts is non-empty!
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: KijijiBlossomImage(
                facade: facade,
                imageUrl: 'https://relay.kijiji.example/leak.png',
                privateCommunityHosts: callerSubset,
                allowPublicHttps: true,
                width: 48,
                height: 48,
                fallbackBuilder: (_) =>
                    const Text('FB', key: Key('secd06_facade_blocked')),
              ),
            ),
          ),
        );
        await tester.pump();
        expect(find.byKey(const Key('secd06_facade_blocked')), findsOneWidget);
        expect(find.byType(Image), findsNothing);

        // 2. Local allowPublicHttps: true -> ALSO blocks callerSubset host!
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: KijijiBlossomImage(
                facade: facade,
                imageUrl: 'https://other-private.community.example/leak.png',
                privateCommunityHosts: callerSubset,
                allowPublicHttps: true,
                width: 48,
                height: 48,
                fallbackBuilder: (_) =>
                    const Text('FB', key: Key('secd06_widget_blocked')),
              ),
            ),
          ),
        );
        await tester.pump();
        expect(find.byKey(const Key('secd06_widget_blocked')), findsOneWidget);
        expect(find.byType(Image), findsNothing);

        // 3. International showInternationalImages: true -> ALSO unions BOTH sets!
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: KijijiBlossomImage(
                facade: facade,
                imageUrl: 'https://relay.kijiji.example/intl-leak.png',
                isInternational: true,
                showInternationalImages: true,
                privateCommunityHosts: callerSubset,
                width: 48,
                height: 48,
                fallbackBuilder: (_) =>
                    const Text('FB', key: Key('secd06_intl_union_blocked')),
              ),
            ),
          ),
        );
        await tester.pump();
        expect(
          find.byKey(const Key('secd06_intl_union_blocked')),
          findsOneWidget,
        );
        expect(find.byType(Image), findsNothing);
      },
    );

    testWidgets(
      'CR-SD-NB01 & CR-SD-DELTA-B01: RELAY_CHANNEL_ACL_DENIED with revokedOrClosed=false stays Offline, while WS CLOSED (revokedOrClosed=true) OR RELAY_MEMBERSHIP_DENIED shows Disconnected',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. Per-event channel ACL denial (revokedOrClosed == false) -> Offline (NOT Disconnected!)
        final _AuthoritativeSyncStatusFacade aclFacade =
            _AuthoritativeSyncStatusFacade(
          walletBackupState: WalletBackupState.active,
          isLiveCommunityMode: true,
          initialSyncStatus: const SyncStatusDto(
            connectivity: SyncConnectivityState.online,
            activeRelayUrl: 'wss://relay.yourcommunity.org',
            activeBlossomUrl: 'https://media.yourcommunity.org',
            pendingOutboxCount: 0,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
          syncOverride: ({
            required bool includePublicInternational,
            required bool flushOutboxFirst,
          }) async {
            throw const RuntimeCommandException(
              errorCode: 'RELAY_CHANNEL_ACL_DENIED',
              message: 'Channel ACL denied for a single scoped lane.',
              traceId: 't-crsdnb01-acl',
            );
          },
        );
        addTearDown(aclFacade.dispose);

        await tester.pumpWidget(SovereignCommunityApp(facade: aclFacade));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('kijiji_sync_status_pill')), findsNothing);
        expect(find.byKey(const Key('header_offline_dot_btn')), findsOneWidget);
        expect(
          tester
              .widget<EspressoMasterHeader>(find.byType(EspressoMasterHeader))
              .syncStatus
              ?.connectivity,
          equals(SyncConnectivityState.offline),
        );

        // 2. CR-SD-DELTA-B01: WS CLOSED revocation returning RELAY_CHANNEL_ACL_DENIED while
        //    authoritative querySyncStatus() latches revokedOrClosed=true -> Disconnected (`NEG-13`)!
        late _AuthoritativeSyncStatusFacade wsClosedFacade;
        wsClosedFacade = _AuthoritativeSyncStatusFacade(
          walletBackupState: WalletBackupState.active,
          isLiveCommunityMode: true,
          initialSyncStatus: const SyncStatusDto(
            connectivity: SyncConnectivityState.online,
            activeRelayUrl: 'wss://relay.yourcommunity.org',
            activeBlossomUrl: 'https://media.yourcommunity.org',
            pendingOutboxCount: 0,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
          syncOverride: ({
            required bool includePublicInternational,
            required bool flushOutboxFirst,
          }) async {
            wsClosedFacade.authoritativeAfterSync = const SyncStatusDto(
              connectivity: SyncConnectivityState.disconnected,
              activeRelayUrl: 'wss://relay.yourcommunity.org',
              activeBlossomUrl: 'https://media.yourcommunity.org',
              pendingOutboxCount: 0,
              revokedOrClosed: true,
              isLiveNetworkEnabled: true,
              lastErrorCode: 'RELAY_CHANNEL_ACL_DENIED',
            );
            throw const RuntimeCommandException(
              errorCode: 'RELAY_CHANNEL_ACL_DENIED',
              message: 'Relay closed connection after membership revocation.',
              traceId: 't-crsddelta-closed',
            );
          },
        );
        addTearDown(wsClosedFacade.dispose);

        await tester.pumpWidget(SovereignCommunityApp(facade: wsClosedFacade));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('kijiji_sync_status_pill')), findsNothing);
        expect(
          tester
              .widget<EspressoMasterHeader>(find.byType(EspressoMasterHeader))
              .syncStatus
              ?.connectivity,
          equals(SyncConnectivityState.disconnected),
        );

        // 3. Joined device throwing RELAY_MEMBERSHIP_DENIED -> Disconnected (full revocation!)
        final FakeAppRuntimeFacade revokedFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isLiveCommunityMode: true,
          initialSyncStatus: const SyncStatusDto(
            connectivity: SyncConnectivityState.online,
            activeRelayUrl: 'wss://relay.yourcommunity.org',
            activeBlossomUrl: 'https://media.yourcommunity.org',
            pendingOutboxCount: 0,
            revokedOrClosed: false,
            isLiveNetworkEnabled: true,
          ),
          syncOverride: ({
            required bool includePublicInternational,
            required bool flushOutboxFirst,
          }) async {
            throw const RuntimeCommandException(
              errorCode: 'RELAY_MEMBERSHIP_DENIED',
              message: 'Membership revoked.',
              traceId: 't-crsdnb01-revoked',
            );
          },
        );
        addTearDown(revokedFacade.dispose);

        await tester.pumpWidget(SovereignCommunityApp(facade: revokedFacade));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<EspressoMasterHeader>(find.byType(EspressoMasterHeader))
              .syncStatus
              ?.connectivity,
          equals(SyncConnectivityState.disconnected),
        );
        expect(tester.takeException(), isNull);
      },
    );

    test(
      'CR-SD-NB01, CR-SD-DELTA-B01 & CR-SD-NB04: RustFfiRuntimeFacade preserves caches on non-revoked RELAY_CHANNEL_ACL_DENIED, tears down caches on WS CLOSED revoked_or_closed=true, and blocks joined Blossom hosts in configureInternationalMedia',
      () async {
        final RustFfiRuntimeFacade facade =
            RustFfiRuntimeFacade.openVirtualForTest(
          initialUnix: 1700507000,
          executeNetworkInline: true,
        );
        addTearDown(() async => facade.disposeAndDrain());
        expect(facade.provisionSovereignAccount('246810').success, isTrue);

        // Join Kilifi community so its Blossom host (`media.kilifi.circular.example`) is in privateCommunityHosts
        expect(
          facade
              .joinCommunityWithInvite(
                relayUrl: 'wss://kilifi.circular.example',
                inviteCode: 'KIJIJI-KILIFI-2026',
              )
              .success,
          isTrue,
        );

        // CR-SD-NB04: configureInternationalMedia rejects non-active joined community Blossom host via privateCommunityHosts!
        final TownsquareActionResult blossomBlock =
            facade.configureInternationalMedia(
          publicBlossomServerUrl: 'https://media.kilifi.circular.example',
        );
        expect(blossomBlock.success, isFalse);
        expect(blossomBlock.errorCode, equals('RELAY_SCOPE_LEAK_BLOCKED'));

        // Seed Class B-1 community Blossom RAM cache (`_blossomImageCache`) to directly observe `_teardownRevokedCommunityCaches()`!
        final Directory tmpDir =
            _allocateSprintDTestSandboxDir('kijiji_crsddelta');
        final String cachedSha = sha256Hex(_kValid1x1Png);
        final File cachedImgFile = File('${tmpDir.path}/$cachedSha.png');
        cachedImgFile.writeAsBytesSync(_kValid1x1Png, flush: true);

        // Case (b): syncActiveCommunity & flushOutbox returning RELAY_CHANNEL_ACL_DENIED with
        //           authoritative `revoked_or_closed: false` MUST NOT wipe community caches!
        bool authoritativeRevoked = false;
        facade.workerHookForTest = (Uint8List cmdUtf8, String traceId) async {
          final Map<String, dynamic> cmd =
              jsonDecode(utf8.decode(cmdUtf8)) as Map<String, dynamic>;
          if (cmd['command'] == 'fetch_blossom_image_file') {
            return <String, dynamic>{
              'status': 'ok',
              'message': jsonEncode(<String, dynamic>{
                'sha256': cachedSha,
                'cached_file_path': cachedImgFile.path,
                'mime': 'image/png',
                'size_bytes': _kValid1x1Png.length,
                'storage_class': 'B-1',
              }),
              'trace_id': traceId,
            };
          }
          if (cmd['command'] == 'sync_active_community' ||
              cmd['command'] == 'flush_outbox') {
            return <String, dynamic>{
              'status': 'err',
              'error': <String, dynamic>{
                'code': 'RELAY_CHANNEL_ACL_DENIED',
                'message': 'Channel ACL rejected.',
                'trace_id': traceId,
              },
            };
          }
          if (cmd['command'] == 'query_sync_status') {
            return <String, dynamic>{
              'status': 'ok',
              'message': jsonEncode(<String, dynamic>{
                'connectivity': authoritativeRevoked ? 'disconnected' : 'offline',
                'active_relay_url': 'wss://relay.kijiji.example',
                'active_blossom_url': 'https://media.kijiji.example',
                'pending_outbox_count': 0,
                'revoked_or_closed': authoritativeRevoked,
                'is_live_network_enabled': true,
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

        expect(
          await facade.fetchAuthenticatedBlossomImage(cachedSha),
          isNotNull,
        );
        expect(facade.peekCachedBlossomImageBytes(cachedSha), isNotNull);

        await expectLater(
          () => facade.syncActiveCommunity(),
          throwsA(
            isA<RuntimeCommandException>().having(
              (RuntimeCommandException e) => e.errorCode,
              'errorCode',
              equals('RELAY_CHANNEL_ACL_DENIED'),
            ),
          ),
        );
        expect(
          facade.peekCachedBlossomImageBytes(cachedSha),
          isNotNull,
          reason:
              'Per-event RELAY_CHANNEL_ACL_DENIED with revoked_or_closed=false MUST NOT tear down caches',
        );

        await expectLater(
          () => facade.flushOutbox(),
          throwsA(
            isA<RuntimeCommandException>().having(
              (RuntimeCommandException e) => e.errorCode,
              'errorCode',
              equals('RELAY_CHANNEL_ACL_DENIED'),
            ),
          ),
        );
        expect(
          facade.peekCachedBlossomImageBytes(cachedSha),
          isNotNull,
          reason: 'flushOutbox per-event RELAY_CHANNEL_ACL_DENIED MUST NOT tear down caches',
        );

        // Case (a): CR-SD-DELTA-B01 — syncActiveCommunity returning RELAY_CHANNEL_ACL_DENIED
        //           while Rust query_sync_status latches `revoked_or_closed: true` (WS CLOSED)
        //           MUST immediately tear down community caches (`NEG-13` / `SEC-SB-05`)!
        authoritativeRevoked = true;
        await expectLater(
          () => facade.syncActiveCommunity(),
          throwsA(
            isA<RuntimeCommandException>().having(
              (RuntimeCommandException e) => e.errorCode,
              'errorCode',
              equals('RELAY_CHANNEL_ACL_DENIED'),
            ),
          ),
        );
        expect(
          facade.peekCachedBlossomImageBytes(cachedSha),
          isNull,
          reason:
              'WS CLOSED revocation (revoked_or_closed=true) MUST trigger immediate community cache teardown',
        );
      },
    );
  });
}
