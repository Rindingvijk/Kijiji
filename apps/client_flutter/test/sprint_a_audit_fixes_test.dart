/// Sprint A Audit Remediation Regression Suite (`kijiji_full_team_audit_22c690f.md`).
///
/// Covers all Sprint A Workstream A4 presentation, security UI, and UX fixes:
/// - `CRIT-01`: Zero hardcoded burn-address fallback (`bc1qw508...`) & fail-closed
///   error state (no QR, no Copy) when `createReceiveAddress` fails or throws.
/// - `C2`: `KijijiBlossomImage` authenticated fetch (`fetchAuthenticatedBlossomImage`),
///   zero unauthenticated `Image.network` against Class `B-1` private Blossom,
///   and synchronous RAM cache hit (`peekCachedBlossomImageBytes`).
/// - `C3`: `EditProfilePage` photo upload preserves unsaved form text, catches
///   `ImagePickerException` with friendly banner, and Remove passes `clearPicture: true`.
/// - `HIGH-01` & `LOW-03`: Synchronous `FLAG_SECURE` acquisition & clean release on
///   `BitcoinAmountSheet`, `MerchantPosSheet`, `_ChangeSpendPinDialog`,
///   `_ResetDeviceDialog`, and `GroupChatSheet(roleChannel)`; serialized
///   `ScreenSecurityController` rapid acquire/release ordering.
/// - `HIGH-02`: `PublicProfileSheet` International scope isolation + strict
///   canonical 64-hex `pubkey` matching (rejects display-name spoofing).
/// - `HIGH-04`: `_ResetDeviceDialog` Spend PIN verification gate.
/// - `HIGH-05`: `KijijiRootBootstrapHost` `WidgetsBindingObserver` background
///   `FLAG_SECURE` lock + auto-lock timeout -> `KijijiLockedSessionScreen`.
/// - `MED-02` & `MED-05`: `SovereignBackupSheet` NIP-49 export uses
///   `copySensitiveToClipboard`; Tourist DM peer picker uses
///   `isAuthoritativeMerchantOrSteward`.
/// - `P0-1`, `P0-2`, `P0-3`, `P0-4`, `P0-8`, `M1`: `theme.dart` `chipTheme`,
///   borderless `switchTheme`, AA ink tokens, Market CTA contrast, Onboarding
///   Spend PIN eye toggle + distinct errors + Quiz Back button + bare hostname
///   normalization, and destructive confirm dialogs (Market Delete / Leave Group).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/runtime_bootstrap.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/main.dart';
import 'package:project_communty_app/presentation/screens/bitcoin_amount_sheet.dart';
import 'package:project_communty_app/presentation/screens/group_chat_sheet.dart';
import 'package:project_communty_app/presentation/screens/locked_session_screen.dart';
import 'package:project_communty_app/presentation/screens/market_product_detail_sheet.dart';
import 'package:project_communty_app/presentation/screens/merchant_pos_sheet.dart';
import 'package:project_communty_app/presentation/screens/onboarding_flow_screen.dart';
import 'package:project_communty_app/presentation/screens/profiles_settings_sheet.dart';
import 'package:project_communty_app/presentation/screens/public_profile_sheet.dart';
import 'package:project_communty_app/presentation/screens/settings_sheets.dart';
import 'package:project_communty_app/presentation/screens/sovereign_backup_sheet.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/blossom_image.dart';
import 'package:project_communty_app/presentation/widgets/stift_icon.dart';

// Minimal valid 1x1 transparent PNG (67 bytes, offline-hermetic).
final Uint8List _kValid1x1Png = base64Decode(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=',
);

class _RecordingSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];
  final List<Completer<void>> pending = <Completer<void>>[];
  bool delayCalls = false;

  @override
  Future<void> setFlagSecure(bool enabled) async {
    if (delayCalls) {
      final Completer<void> c = Completer<void>();
      pending.add(c);
      await c.future;
    }
    calls.add(enabled);
  }
}

class _FailingOnChainFacade extends FakeAppRuntimeFacade {
  _FailingOnChainFacade() : super(walletBackupState: WalletBackupState.active);

  bool throwOnCreateAddress = false;

  @override
  ReceiveAddressResult createReceiveAddress({
    required ProfileSlot slot,
    required String rail,
  }) {
    if (rail.toLowerCase() == 'bitcoin_l1' ||
        rail.toLowerCase() == 'onchain' ||
        rail.toLowerCase() == 'l1') {
      if (throwOnCreateAddress) {
        throw StateError('Simulated live wallet offline error');
      }
      return ReceiveAddressResult(
        success: false,
        slot: slot,
        rail: 'onchain',
        address: null,
        errorCode: 'WALLET_SSP_UNREACHABLE',
        message: 'Live wallet offline — receive address unavailable.',
      );
    }
    return super.createReceiveAddress(slot: slot, rail: rail);
  }
}

class _BlossomTrackingFacade extends FakeAppRuntimeFacade {
  _BlossomTrackingFacade({
    required this.authenticatedBytesByDigest,
    this.fetchCompleter,
  }) : super(walletBackupState: WalletBackupState.active);

  final Map<String, Uint8List> authenticatedBytesByDigest;
  final Map<String, Uint8List> _ramCache = <String, Uint8List>{};
  Completer<void>? fetchCompleter;
  int fetchCalls = 0;

  @override
  String get activeBlossomOriginUrl => 'https://blossom.community.test';

  @override
  Uint8List? peekCachedBlossomImageBytes(String urlOrSha256) {
    final String? digest = AppRuntimeFacade.extractPinnedBlossomSha256(
      urlOrSha256,
      allowedBlossomOriginUrl: activeBlossomOriginUrl,
    );
    if (digest == null) return null;
    return _ramCache[digest];
  }

  @override
  Future<Uint8List?> fetchAuthenticatedBlossomImage(String urlOrSha256) async {
    fetchCalls += 1;
    final String? digest = AppRuntimeFacade.extractPinnedBlossomSha256(
      urlOrSha256,
      allowedBlossomOriginUrl: activeBlossomOriginUrl,
    );
    if (digest == null) return null;
    if (fetchCompleter != null && !fetchCompleter!.isCompleted) {
      await fetchCompleter!.future;
    }
    final Uint8List? bytes = authenticatedBytesByDigest[digest];
    if (bytes != null) {
      _ramCache[digest] = bytes;
    }
    return bytes;
  }
}

class _ProfileTrackingFacade extends FakeAppRuntimeFacade {
  _ProfileTrackingFacade() : super(walletBackupState: WalletBackupState.active);

  String? lastUploadedDisplayName;
  String? lastUploadedAbout;
  bool? lastClearPicture;
  bool? lastClearBanner;
  int sensitiveClipboardCalls = 0;
  int? lastAutoClearSeconds;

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
    lastUploadedDisplayName = displayName;
    lastUploadedAbout = about;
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
  ProfileOperationResult updateOwnProfile({
    required bool isShop,
    required String displayName,
    required String about,
    String? website,
    String? neighborhoodLabel,
    String? pictureAssetPath,
    String? bannerAssetPath,
    String? publicPictureUrl,
    String? publicBannerUrl,
    String? linkedShopPubkey,
    String? linkedOwnerPubkey,
    bool clearPicture = false,
    bool clearBanner = false,
  }) {
    lastClearPicture = clearPicture;
    lastClearBanner = clearBanner;
    return super.updateOwnProfile(
      isShop: isShop,
      displayName: displayName,
      about: about,
      website: website,
      neighborhoodLabel: neighborhoodLabel,
      pictureAssetPath: pictureAssetPath,
      bannerAssetPath: bannerAssetPath,
      publicPictureUrl: publicPictureUrl,
      publicBannerUrl: publicBannerUrl,
      linkedShopPubkey: linkedShopPubkey,
      linkedOwnerPubkey: linkedOwnerPubkey,
      clearPicture: clearPicture,
      clearBanner: clearBanner,
    );
  }

  @override
  Future<bool> copySensitiveToClipboard(
    String text, {
    int autoClearSeconds = 60,
  }) async {
    sensitiveClipboardCalls += 1;
    lastAutoClearSeconds = autoClearSeconds;
    return true;
  }
}

class _ScopeIsolationFacade extends FakeAppRuntimeFacade {
  _ScopeIsolationFacade({
    required this.targetProfile,
    required this.communityPosts,
    required this.internationalPosts,
    required this.listings,
  }) : super(walletBackupState: WalletBackupState.active);

  final UserProfileModel targetProfile;
  final List<TownsquarePostItem> communityPosts;
  final List<TownsquarePostItem> internationalPosts;
  final List<MarketProductItem> listings;
  final List<TownsquareScope?> requestedProfileScopes = <TownsquareScope?>[];

  @override
  UserProfileModel? loadPublicProfile(
    String pubkeyOrNpub, {
    TownsquareScope? scope,
  }) {
    requestedProfileScopes.add(scope);
    if (pubkeyOrNpub.toLowerCase() == targetProfile.pubkey.toLowerCase()) {
      return targetProfile;
    }
    return super.loadPublicProfile(pubkeyOrNpub, scope: scope);
  }

  @override
  List<TownsquarePostItem> loadTownsquareFeed({
    required TownsquareScope scope,
  }) {
    if (scope == TownsquareScope.international) {
      return internationalPosts;
    }
    if (scope == TownsquareScope.community) {
      return communityPosts;
    }
    return const <TownsquarePostItem>[];
  }

  @override
  List<MarketProductItem> loadMarketListings() => listings;
}

class _TouristRoleFacade extends FakeAppRuntimeFacade {
  _TouristRoleFacade({
    required this.peers,
    required this.authoritativePubkeys,
  }) : super(walletBackupState: WalletBackupState.active);

  final List<UserProfileModel> peers;
  final Set<String> authoritativePubkeys;

  @override
  bool get isActiveMemberTourist => true;

  @override
  List<UserProfileModel> loadKnownProfiles() => peers;

  @override
  bool isAuthoritativeMerchantOrSteward(UserProfileModel profile) {
    return authoritativePubkeys.contains(profile.pubkey.toLowerCase());
  }
}

void main() {
  group('CRIT-01 — Zero Burn-Address Fallback', () {
    test('Static audit: lib/presentation/ contains ZERO hardcoded bc1qw508 burn address', () {
      final Directory dir = Directory('lib/presentation');
      expect(dir.existsSync(), isTrue);
      final List<File> files = dir
          .listSync(recursive: true)
          .whereType<File>()
          .where((File f) => f.path.endsWith('.dart'))
          .toList();
      for (final File f in files) {
        final String content = f.readAsStringSync();
        expect(
          content.contains('bc1qw508'),
          isFalse,
          reason: '${f.path} must NEVER contain hardcoded burn address bc1qw508...',
        );
      }
    });

    testWidgets(
      'BitcoinAmountSheet On-Chain receive fails closed with error card (ZERO burn address, ZERO QR, ZERO Copy) when createReceiveAddress fails or throws',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _FailingOnChainFacade facade = _FailingOnChainFacade();

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: Builder(
                builder: (BuildContext context) => Center(
                  child: FilledButton(
                    key: const Key('open_receive_btn'),
                    onPressed: () {
                      showBitcoinAmountSheet(
                        context: context,
                        mode: BitcoinAmountSheetMode.receive,
                        facade: facade,
                        snapshot: facade.loadHomeSnapshot(),
                        initialOnChainTab: true,
                        onStateChanged: () {},
                      );
                    },
                    child: const Text('Receive'),
                  ),
                ),
              ),
            ),
          ),
        );

        // Case 1: createReceiveAddress returns failure result
        await tester.tap(find.byKey(const Key('open_receive_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('receive_onchain_error_card')), findsOneWidget);
        expect(find.textContaining('bc1qw508'), findsNothing);
        expect(find.byKey(const Key('chunked_l1_address_ltr')), findsNothing);
        expect(find.byKey(const Key('receive_onchain_copy_btn')), findsNothing);
        expect(find.byKey(const Key('receive_onchain_qr_card')), findsNothing);
        await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
        await tester.pumpAndSettle();

        // Case 2: createReceiveAddress throws synchronously
        facade.throwOnCreateAddress = true;
        await tester.tap(find.byKey(const Key('open_receive_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('receive_onchain_error_card')), findsOneWidget);
        expect(find.textContaining('bc1qw508'), findsNothing);
        expect(find.byKey(const Key('receive_onchain_copy_btn')), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('C2 — Authenticated KijijiBlossomImage Widget', () {
    testWidgets(
      'Fetches Class B-1 Blossom image via fetchAuthenticatedBlossomImage (ZERO Image.network), renders Image.memory, and hits synchronous RAM cache on rebuild',
      (WidgetTester tester) async {
        const String digest =
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        const String pinnedUrl =
            'https://blossom.community.test/blossom/$digest';
        final Completer<void> gate = Completer<void>();
        final _BlossomTrackingFacade facade = _BlossomTrackingFacade(
          authenticatedBytesByDigest: <String, Uint8List>{
            digest: _kValid1x1Png,
          },
          fetchCompleter: gate,
        );

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: KijijiBlossomImage(
                key: const Key('test_blossom_img'),
                facade: facade,
                imageUrl: pinnedUrl,
                width: 64,
                height: 64,
                fallbackBuilder: (_) =>
                    const Text('FALLBACK', key: Key('blossom_fallback')),
              ),
            ),
          ),
        );

        // While fetch is in-flight: fallback rendered, ZERO unauthenticated Image.network!
        expect(find.byKey(const Key('blossom_fallback')), findsOneWidget);
        expect(find.byType(Image), findsNothing);
        expect(facade.fetchCalls, equals(1));

        // Complete authenticated fetch -> switches to Image.memory!
        gate.complete();
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('blossom_fallback')), findsNothing);
        final Image img = tester.widget<Image>(find.byType(Image));
        expect(img.image, isA<MemoryImage>());

        // Rebuild new widget instance -> hits synchronous RAM cache (zero extra fetch!)
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: KijijiBlossomImage(
                key: const Key('test_blossom_img_cached'),
                facade: facade,
                imageUrl: pinnedUrl,
                width: 64,
                height: 64,
                fallbackBuilder: (_) =>
                    const Text('FALLBACK', key: Key('blossom_fallback')),
              ),
            ),
          ),
        );
        expect(find.byKey(const Key('blossom_fallback')), findsNothing);
        expect(find.byType(Image), findsOneWidget);
        expect(facade.fetchCalls, equals(1));

        // Off-origin URL on Community scope fails closed to fallback with ZERO fetch
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: KijijiBlossomImage(
                facade: facade,
                imageUrl: 'https://evil.tracker.example/$digest.png',
                width: 64,
                height: 64,
                fallbackBuilder: (_) =>
                    const Text('FALLBACK', key: Key('blossom_fallback')),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('blossom_fallback')), findsOneWidget);
        expect(find.byType(Image), findsNothing);
        expect(facade.fetchCalls, equals(1));
      },
    );
  });

  group('C3 — EditProfilePage Photo Upload Preserves Form Text & Clear/Error Hygiene', () {
    tearDown(() {
      ProfileImagePicker.testPickerOverride = null;
    });

    testWidgets(
      'Uploading photo preserves unsaved typed fields, catching ImagePickerException renders friendly banner, and Remove passes clearPicture: true',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _ProfileTrackingFacade facade = _ProfileTrackingFacade();
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: EditProfilePage(
              facade: facade,
              onStateChanged: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Type unsaved display name & bio BEFORE uploading a photo
        await tester.enterText(
          find.byKey(const Key('profile_display_name_input')),
          'Unsaved Neighbor Name',
        );
        await tester.enterText(
          find.byKey(const Key('profile_about_input')),
          'Unsaved bio text preserved across photo upload',
        );

        // 1. Picker throws ImagePickerException -> clear user-friendly banner, typed text untouched
        ProfileImagePicker.testPickerOverride = () async {
          throw const ImagePickerException(
            'IMAGE_PICKER_DENIED',
            'Photo picker permission denied.',
          );
        };
        await tester.ensureVisible(
          find.byKey(const Key('profile_upload_avatar_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('profile_upload_avatar_btn')));
        await tester.pumpAndSettle();
        expect(find.textContaining('Photo picker permission denied'), findsOneWidget);
        expect(
          tester
              .widget<TextField>(
                find.byKey(const Key('profile_display_name_input')),
              )
              .controller!
              .text,
          equals('Unsaved Neighbor Name'),
        );

        // 2. Valid upload -> passes unsaved displayName/about into uploadAndSaveOwnProfilePhoto AND keeps typed text intact!
        ProfileImagePicker.testPickerOverride = () async => _kValid1x1Png;
        await tester.ensureVisible(
          find.byKey(const Key('profile_upload_avatar_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('profile_upload_avatar_btn')));
        await tester.pumpAndSettle();
        expect(facade.lastUploadedDisplayName, equals('Unsaved Neighbor Name'));
        expect(
          facade.lastUploadedAbout,
          equals('Unsaved bio text preserved across photo upload'),
        );
        expect(
          tester
              .widget<TextField>(
                find.byKey(const Key('profile_display_name_input')),
              )
              .controller!
              .text,
          equals('Unsaved Neighbor Name'),
        );

        // 3. Remove photo -> calls updateOwnProfile with clearPicture: true!
        await tester.ensureVisible(
          find.byKey(const Key('profile_remove_avatar_btn')),
        );
        await tester.tap(find.byKey(const Key('profile_remove_avatar_btn')));
        await tester.pumpAndSettle();
        expect(facade.lastClearPicture, isTrue);
        expect(facade.lastClearBanner, isFalse);

        // 4. Saving profile preserves existing pictures (clearPicture: false, clearBanner: false)
        await tester.ensureVisible(find.byKey(const Key('profile_save_btn')));
        await tester.tap(find.byKey(const Key('profile_save_btn')));
        await tester.pumpAndSettle();
        expect(facade.lastClearPicture, isFalse);
        expect(facade.lastClearBanner, isFalse);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('HIGH-01, LOW-03 & HIGH-05 — Synchronous FLAG_SECURE, Serialized Controller & Lifecycle Auto-Lock', () {
    test('LOW-03: ScreenSecurityController serializes rapid acquire/release calls deterministically', () async {
      final _RecordingSecurityTransport transport =
          _RecordingSecurityTransport()..delayCalls = true;
      final ScreenSecurityController controller = ScreenSecurityController(
        transport: transport,
        defaultSecure: false,
      );
      addTearDown(controller.dispose);

      Future<void> drainSerializedQueue() async {
        for (int step = 0; step < 12; step++) {
          await Future<void>.delayed(Duration.zero);
          while (transport.pending.isNotEmpty) {
            transport.pending.removeAt(0).complete();
            await Future<void>.delayed(Duration.zero);
          }
        }
      }

      // Fire rapid back-to-back acquire -> release -> acquire before first transport completes
      final Future<void> f1 = controller.acquireSensitiveLock();
      final Future<void> f2 = controller.releaseSensitiveLock();
      final Future<void> f3 = controller.acquireSensitiveLock();

      await drainSerializedQueue();
      await Future.wait(<Future<void>>[f1, f2, f3]);

      expect(controller.activeSensitiveLocks, equals(1));
      expect(controller.isFlagSecureExpected, isTrue);
      expect(transport.calls.last, isTrue);

      final Future<void> f4 = controller.releaseSensitiveLock();
      await drainSerializedQueue();
      await f4;
      expect(controller.activeSensitiveLocks, equals(0));
      expect(transport.calls.last, isFalse);
    });

    testWidgets(
      'HIGH-01: BitcoinAmountSheet, MerchantPosSheet, ChangeSpendPinDialog, ResetDeviceDialog & GroupChatSheet(roleChannel) acquire FLAG_SECURE synchronously and release cleanly',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingSecurityTransport transport =
            _RecordingSecurityTransport();
        final ScreenSecurityController security = ScreenSecurityController(
          transport: transport,
          defaultSecure: false,
        );
        addTearDown(security.dispose);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: true,
        );
        const ChatGroupModel roleGroup = ChatGroupModel(
          id: 'grp_stewards_role',
          name: 'Stewards Room',
          kind: ChatGroupKind.roleChannel,
          visibility: ChatGroupVisibility.roleGated,
          isJoined: true,
        );

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: Builder(
                  builder: (BuildContext context) => Column(
                    children: <Widget>[
                      FilledButton(
                        key: const Key('open_amount'),
                        onPressed: () => showBitcoinAmountSheet(
                          context: context,
                          mode: BitcoinAmountSheetMode.send,
                          facade: facade,
                          snapshot: facade.loadHomeSnapshot(),
                          onStateChanged: () {},
                        ),
                        child: const Text('Amount'),
                      ),
                      FilledButton(
                        key: const Key('open_pos'),
                        onPressed: () => showMerchantPosSheet(
                          context: context,
                          facade: facade,
                          snapshot: facade.loadHomeSnapshot(),
                          onStateChanged: () {},
                        ),
                        child: const Text('POS'),
                      ),
                      FilledButton(
                        key: const Key('open_privacy'),
                        onPressed: () => showSettingsPrivacySafetySheet(
                          context: context,
                          facade: facade,
                          snapshot: facade.loadHomeSnapshot(),
                          isWebSurface: false,
                          onStateChanged: () {},
                        ),
                        child: const Text('Privacy'),
                      ),
                      FilledButton(
                        key: const Key('open_role_group'),
                        onPressed: () => showGroupChatSheet(
                          context: context,
                          facade: facade,
                          initialGroup: roleGroup,
                          onStateChanged: () {},
                        ),
                        child: const Text('RoleGroup'),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        );
        expect(security.activeSensitiveLocks, equals(0));

        // 1. BitcoinAmountSheet
        await tester.tap(find.byKey(const Key('open_amount')));
        await tester.pump();
        await tester.pump();
        expect(security.activeSensitiveLocks, greaterThanOrEqualTo(1));
        expect(transport.calls.last, isTrue);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // 2. MerchantPosSheet
        await tester.tap(find.byKey(const Key('open_pos')));
        await tester.pump();
        await tester.pump();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);
        await tester.pumpAndSettle();
        Navigator.of(
          tester.element(find.byKey(const Key('merchant_pos_sheet'))),
        ).pop();
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // 3. GroupChatSheet on roleChannel
        await tester.tap(find.byKey(const Key('open_role_group')));
        await tester.pump();
        await tester.pump();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('group_chat_close_btn')));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // 4. Change Spend PIN dialog & Reset Device dialog (synchronous initState!)
        await tester.tap(find.byKey(const Key('open_privacy')));
        await tester.pumpAndSettle();
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_change_pin_btn')),
          180,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.ensureVisible(
          find.byKey(const Key('settings_change_pin_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_change_pin_btn')));
        await tester.pump();
        await tester.pump();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));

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
        await tester.pump();
        await tester.pump();
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);
      },
    );

    testWidgets(
      'HIGH-05: KijijiRootBootstrapHost acquires FLAG_SECURE on background/inactive and auto-locks into KijijiLockedSessionScreen when resumed past autoLockSeconds',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingSecurityTransport transport =
            _RecordingSecurityTransport();
        final ScreenSecurityController security = ScreenSecurityController(
          transport: transport,
          defaultSecure: false,
        );
        addTearDown(security.dispose);

        DateTime fakeNow = DateTime.utc(2026, 6, 1, 12, 0, 0);
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        facade.updateSettingsPreferences(autoLockSeconds: 60);

        await tester.pumpWidget(
          KijijiRootBootstrapHost(
            baseUri: Uri.parse('https://app.kijiji.local'),
            isWeb: false,
            screenSecurityController: security,
            nowProvider: () => fakeNow,
            bootstrapLoader: () async => RuntimeBootstrapResult.ready(
              facade: facade,
              isNativeAndroidRuntime: true,
              hasPersonalVaultOverride: true,
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));

        // Backgrounding immediately acquires FLAG_SECURE lock
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
        await tester.pump();
        expect(security.activeSensitiveLocks, greaterThanOrEqualTo(1));
        expect(transport.calls.last, isTrue);

        // Resuming within 30s (< 60s autoLockSeconds) releases lock and stays unlocked
        fakeNow = fakeNow.add(const Duration(seconds: 30));
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await tester.pumpAndSettle();
        expect(find.byType(KijijiLockedSessionScreen), findsNothing);
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);

        // Backgrounding again & resuming after 120s (>= 60s) locks into KijijiLockedSessionScreen!
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
        await tester.pump();
        expect(security.activeSensitiveLocks, greaterThanOrEqualTo(1));
        fakeNow = fakeNow.add(const Duration(seconds: 120));
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await tester.pumpAndSettle();

        expect(find.byType(KijijiLockedSessionScreen), findsOneWidget);
        expect(security.activeSensitiveLocks, greaterThanOrEqualTo(1));
        expect(transport.calls.last, isTrue);
      },
    );
  });

  group('HIGH-02 — PublicProfileSheet Scope Isolation & Canonical Pubkey Matching', () {
    testWidgets(
      'International scope shows ONLY International posts matching canonical 64-hex pubkey, hides local listings/posts, and rejects display-name spoofing',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        const String realPubkey =
            '1111111111111111111111111111111111111111111111111111111111111111';
        const String spoofingPubkey =
            '2222222222222222222222222222222222222222222222222222222222222222';

        const UserProfileModel target = UserProfileModel(
          pubkey: realPubkey,
          isShopProfile: false,
          displayName: 'Amina Builder',
          about: 'Global Bitcoin educator',
          isVerifiedMerchant: true,
        );

        final _ScopeIsolationFacade facade = _ScopeIsolationFacade(
          targetProfile: target,
          communityPosts: const <TownsquarePostItem>[
            TownsquarePostItem(
              id: 'local_secret_post',
              kind: TownsquarePostKind.note,
              authorName: 'Amina Builder',
              authorInitials: 'AB',
              authorPubkey: realPubkey,
              timestampLabel: '1h',
              body: 'SECRET LOCAL COMMUNITY MEETING AT GATE B',
              repliesCount: 0,
              repostsCount: 0,
              zapsSats: 0,
            ),
          ],
          internationalPosts: const <TownsquarePostItem>[
            TownsquarePostItem(
              id: 'intl_real_post',
              kind: TownsquarePostKind.note,
              authorName: 'Amina Builder',
              authorInitials: 'AB',
              authorPubkey: realPubkey,
              timestampLabel: '2h',
              body: 'Authentic Worldwide Nostr Note',
              repliesCount: 0,
              repostsCount: 0,
              zapsSats: 0,
              isInternational: true,
            ),
            TownsquarePostItem(
              id: 'intl_spoof_post',
              kind: TownsquarePostKind.note,
              authorName: 'Amina Builder',
              authorInitials: 'AB',
              authorPubkey: spoofingPubkey,
              timestampLabel: '3h',
              body: 'SPOOFED IMPERSONATOR POST SHOULD NEVER APPEAR',
              repliesCount: 0,
              repostsCount: 0,
              zapsSats: 0,
              isInternational: true,
            ),
          ],
          listings: const <MarketProductItem>[
            MarketProductItem(
              id: 'local_listing_1',
              name: 'LOCAL PRIVATE HONEY JAR',
              merchantName: 'Amina Builder',
              merchantPubkey: realPubkey,
              priceSats: 5000,
            ),
          ],
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: PublicProfileSheet(
                facade: facade,
                initialPubkey: realPubkey,
                scope: TownsquareScope.international,
                zapScope: 'PUBLIC_INTERNATIONAL',
                zapOriginScope: 'PUBLIC_INTERNATIONAL',
                onMessageProfile: (_) {},
                onReportProfile: (_) {},
                onFollowChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Tap Posts tab inside International profile
        await tester.tap(find.byKey(const Key('public_profile_tab_posts')));
        await tester.pumpAndSettle();

        expect(find.text('Authentic Worldwide Nostr Note'), findsOneWidget);
        expect(
          find.textContaining('SECRET LOCAL COMMUNITY MEETING'),
          findsNothing,
        );
        expect(
          find.textContaining('SPOOFED IMPERSONATOR POST'),
          findsNothing,
        );
        // Local Shop / Listings tab MUST be hidden in International scope!
        expect(find.byKey(const Key('public_profile_tab_listings')), findsNothing);
        expect(find.textContaining('LOCAL PRIVATE HONEY JAR'), findsNothing);
        // SEC-SA-07: loadPublicProfile MUST receive explicit TownsquareScope.international!
        expect(
          facade.requestedProfileScopes,
          contains(TownsquareScope.international),
        );
      },
    );
  });

  group('MED-02 & MED-05 — Sensitive Clipboard & Authoritative Tourist DM Peers', () {
    testWidgets(
      'MED-02: SovereignBackupSheet NIP-49 copy invokes facade.copySensitiveToClipboard',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _ProfileTrackingFacade facade = _ProfileTrackingFacade();
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: SovereignBackupSheet(
                facade: facade,
                initiallyUnlocked: true,
                onWalletUnlocked: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.scrollUntilVisible(
          find.byKey(const Key('nip49_passphrase_input')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        if (find.byKey(const Key('nip49_spend_pin_input')).evaluate().isNotEmpty) {
          await tester.enterText(
            find.byKey(const Key('nip49_spend_pin_input')),
            '123456',
          );
        }
        await tester.enterText(
          find.byKey(const Key('nip49_passphrase_input')),
          'StrongPassphrase!2026',
        );
        await tester.ensureVisible(find.byKey(const Key('nip49_export_btn')));
        await tester.tap(find.byKey(const Key('nip49_export_btn')));
        await tester.pumpAndSettle();
        final Finder copyBtn = find.text('Copy Recovery Code');
        await tester.scrollUntilVisible(
          copyBtn,
          160,
          scrollable: find.byType(Scrollable).first,
        );
        await tester.tap(copyBtn);
        await tester.pumpAndSettle();

        expect(facade.sensitiveClipboardCalls, equals(1));
        expect(facade.lastAutoClearSeconds, equals(60));
      },
    );

    testWidgets(
      'MED-05: BitcoinAmountSheet DM peer picker filters peers via isAuthoritativeMerchantOrSteward for Tourists',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        const String realMerchantPk =
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        const String spoofedSelfClaimPk =
            'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

        final _TouristRoleFacade facade = _TouristRoleFacade(
          peers: const <UserProfileModel>[
            UserProfileModel(
              pubkey: realMerchantPk,
              isShopProfile: true,
              displayName: 'Verified Roastery',
              isVerifiedMerchant: true,
            ),
            UserProfileModel(
              pubkey: spoofedSelfClaimPk,
              isShopProfile: false,
              displayName: 'Self-Claimed Fake Shop',
              // Malicious client flag set true, but authoritative role check returns false!
              isVerifiedMerchant: true,
            ),
          ],
          authoritativePubkeys: <String>{realMerchantPk},
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: Builder(
                builder: (BuildContext context) => Center(
                  child: FilledButton(
                    key: const Key('open_receive_dm_btn'),
                    onPressed: () {
                      showBitcoinAmountSheet(
                        context: context,
                        mode: BitcoinAmountSheetMode.receive,
                        facade: facade,
                        snapshot: facade.loadHomeSnapshot(),
                        onStateChanged: () {},
                      );
                    },
                    child: const Text('Receive'),
                  ),
                ),
              ),
            ),
          ),
        );

        await tester.tap(find.byKey(const Key('open_receive_dm_btn')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('receive_set_amount_btn')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('keypad_digit_5')));
        await tester.tap(find.byKey(const Key('keypad_digit_0')));
        await tester.tap(find.byKey(const Key('keypad_digit_0')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
        await tester.pumpAndSettle();

        await tester.ensureVisible(
          find.byKey(const Key('receive_send_dm_request_btn')),
        );
        await tester.tap(find.byKey(const Key('receive_send_dm_request_btn')));
        await tester.pumpAndSettle();

        expect(find.text('Verified Roastery'), findsOneWidget);
        expect(find.text('Self-Claimed Fake Shop'), findsNothing);
      },
    );
  });

  group('P0-1, P0-2, P0-3, P0-8 & M1 — Theme, Contrast, Onboarding & Destructive Confirmations', () {
    test('P0-1 & P0-5: buildKijijiTheme defines canonical chipTheme, borderless switchTheme & WCAG AA ink tokens', () {
      final ThemeData theme = buildKijijiTheme();
      expect(theme.chipTheme.selectedColor, equals(KijijiTokens.surfaceSunGold));
      expect(theme.chipTheme.backgroundColor, equals(KijijiTokens.surfacePaper));
      expect(
        theme.chipTheme.checkmarkColor,
        equals(KijijiTokens.surfaceEspresso),
      );
      expect(theme.chipTheme.side, equals(BorderSide.none));
      expect(theme.chipTheme.labelStyle?.color, equals(KijijiTokens.inkPrimary));
      expect(
        theme.chipTheme.secondaryLabelStyle?.color,
        equals(KijijiTokens.inkPrimary),
      );

      expect(
        theme.switchTheme.trackOutlineColor?.resolve(<WidgetState>{}),
        equals(Colors.transparent),
      );
      expect(
        theme.switchTheme.trackColor?.resolve(<WidgetState>{WidgetState.selected}),
        equals(KijijiTokens.accentBitcoin),
      );
      expect(
        theme.switchTheme.thumbColor?.resolve(<WidgetState>{WidgetState.selected}),
        equals(KijijiTokens.surfaceCardWhite),
      );

      expect(KijijiTokens.statusPositiveInk, equals(const Color(0xFF0A6E63)));
      expect(KijijiTokens.accentBitcoinInk, equals(const Color(0xFFB45309)));
    });

    testWidgets(
      'P0-2 & P0-8: MarketProductDetailSheet CTA icon contrast (zero espresso-on-espresso) + Delete confirmation dialog',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        const MarketProductItem buyerItem = MarketProductItem(
          id: 'item_buyer_1',
          name: 'Artisan Coffee Beans',
          merchantName: 'Kijiji Roasters',
          merchantPubkey:
              'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          priceSats: 2500,
          paymentPreference: MarketPaymentPreference.instantBitcoin,
          isOwnListing: false,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MarketProductDetailSheet(
                item: buyerItem,
                snapshot: facade.loadHomeSnapshot(),
                facade: facade,
                onPayProduct: (_) {},
                onMessageSeller: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final KijijiStiftIcon payIcon = tester.widget<KijijiStiftIcon>(
          find.descendant(
            of: find.byKey(const Key('product_detail_pay_btn')),
            matching: find.byType(KijijiStiftIcon),
          ),
        );
        expect(payIcon.color, equals(KijijiTokens.surfaceEspresso));
        final ButtonStyle? payStyle = tester
            .widget<FilledButton>(
              find.byKey(const Key('product_detail_pay_btn')),
            )
            .style;
        expect(
          payStyle?.backgroundColor?.resolve(<WidgetState>{}),
          equals(KijijiTokens.accentBitcoin),
        );

        // Pay-at-pickup mode: Message is primary FilledButton (white icon on Espresso, NOT dark-on-dark!)
        const MarketProductItem pickupItem = MarketProductItem(
          id: 'item_buyer_2',
          name: 'Fresh Mangoes',
          merchantName: 'Kijiji Stall',
          merchantPubkey:
              'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          priceSats: 1500,
          paymentPreference: MarketPaymentPreference.payAtPickup,
          isOwnListing: false,
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MarketProductDetailSheet(
                item: pickupItem,
                snapshot: facade.loadHomeSnapshot(),
                facade: facade,
                onPayProduct: (_) {},
                onMessageSeller: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final KijijiStiftIcon msgIcon = tester.widget<KijijiStiftIcon>(
          find.descendant(
            of: find.byKey(const Key('product_detail_message_btn')),
            matching: find.byType(KijijiStiftIcon),
          ),
        );
        expect(msgIcon.color, equals(const Color(0xFFFFFFFF)));

        // Own listing -> Delete requires confirmation dialog before calling onDeleteListing!
        bool deleteCalled = false;
        const MarketProductItem ownItem = MarketProductItem(
          id: 'item_own_1',
          name: 'My Solar Lamp',
          merchantName: 'Me',
          priceSats: 4000,
          isOwnListing: true,
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MarketProductDetailSheet(
                item: ownItem,
                snapshot: facade.loadHomeSnapshot(),
                facade: facade,
                onPayProduct: (_) {},
                onMessageSeller: (_) {},
                onDeleteListing: (_) {
                  deleteCalled = true;
                  return const MarketListingPublishResult(
                    success: true,
                    message: 'Deleted',
                  );
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.scrollUntilVisible(
          find.byKey(const Key('product_detail_delete_btn')),
          180,
          scrollable: find.byType(Scrollable).first,
        );
        await tester.tap(find.byKey(const Key('product_detail_delete_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('product_detail_delete_confirm_dialog')),
          findsOneWidget,
        );
        expect(deleteCalled, isFalse);

        await tester.tap(
          find.byKey(const Key('product_detail_delete_confirm_btn')),
        );
        await tester.pumpAndSettle();
        expect(deleteCalled, isTrue);
      },
    );

    testWidgets(
      'P0-8: GroupChatSheet Leave Group requires confirmation dialog before leaving',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        final ChatGroupModel joinedGroup = facade.loadChatGroups().firstWhere(
          (ChatGroupModel g) =>
              g.isJoined && g.kind != ChatGroupKind.roleChannel,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: GroupChatSheet(
                facade: facade,
                initialGroup: joinedGroup,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('group_chat_more_btn')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('group_chat_leave_item')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('group_chat_leave_confirm_dialog')),
          findsOneWidget,
        );
        // Still joined until confirmed!
        expect(
          facade
              .loadChatGroups()
              .firstWhere((ChatGroupModel g) => g.id == joinedGroup.id)
              .isJoined,
          isTrue,
        );

        await tester.tap(find.byKey(const Key('group_chat_leave_confirm_btn')));
        await tester.pumpAndSettle();
        expect(
          facade
              .loadChatGroups()
              .firstWhere((ChatGroupModel g) => g.id == joinedGroup.id)
              .isJoined,
          isFalse,
        );
      },
    );

    testWidgets(
      'P0-3 & M1: Onboarding Spend PIN eye toggle, distinct PIN errors, Quiz Back to 12 Words, Step 3 bare hostname normalization & no dead QR button',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.lockedUnbacked,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: KijijiOnboardingFlow(
              facade: facade,
              onOnboardingComplete: () {},
              onScanQrUri: null,
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Step 0 -> Step 1 (Create New Account -> Spend PIN)
        await tester.tap(find.byKey(const Key('kijiji_onboard_create_btn')));
        await tester.pumpAndSettle();

        // Eye toggle un-obscures Spend PIN field
        expect(
          tester
              .widget<TextField>(
                find.byKey(const Key('kijiji_onboard_spend_pin_input')),
              )
              .obscureText,
          isTrue,
        );
        await tester.tap(
          find.byKey(const Key('kijiji_onboard_spend_pin_visibility_btn')),
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<TextField>(
                find.byKey(const Key('kijiji_onboard_spend_pin_input')),
              )
              .obscureText,
          isFalse,
        );

        // Distinct error #1: too short -> 'PIN must be 4 to 12 digits'
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_spend_pin_input')),
          '12',
        );
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_spend_pin_confirm_input')),
          '12',
        );
        await tester.tap(
          find.byKey(const Key('kijiji_onboard_spend_pin_confirm_btn')),
        );
        await tester.pumpAndSettle();
        expect(find.text('PIN must be 4 to 12 digits'), findsOneWidget);

        // Distinct error #2: mismatch -> "PINs don't match"
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_spend_pin_input')),
          '246810',
        );
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_spend_pin_confirm_input')),
          '111111',
        );
        await tester.tap(
          find.byKey(const Key('kijiji_onboard_spend_pin_confirm_btn')),
        );
        await tester.pumpAndSettle();
        expect(find.text("PINs don't match"), findsOneWidget);

        // Valid Spend PIN -> Step 2 (Join Community): no dead QR button when onScanQrUri == null,
        // explicit Skip copy, and bare hostname 'community.example' normalizes cleanly to 'wss://community.example'!
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_spend_pin_confirm_input')),
          '246810',
        );
        await tester.tap(
          find.byKey(const Key('kijiji_onboard_spend_pin_confirm_btn')),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('kijiji_onboard_scan_qr_btn')), findsNothing);
        expect(find.byKey(const Key('kijiji_onboard_skip_join_btn')), findsNothing);
        await tester.tap(find.byKey(const Key('kijiji_onboard_enter_code_btn')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_community_address_input')),
          'community.example',
        );
        await tester.tap(
          find.byKey(const Key('kijiji_onboard_check_community_btn')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_onboard_preview_card')),
          findsOneWidget,
        );

        // CR-A-C2 + Sprint L Mandatory Gate: Join previewed community -> Step 3 (Backup Words) ->
        // Quiz substep -> Back to 12 Words (ZERO skip button & ZERO dead conditional branches)!
        await tester.ensureVisible(
          find.byKey(const Key('kijiji_onboard_join_confirm_btn')),
        );
        await tester.tap(find.byKey(const Key('kijiji_onboard_join_confirm_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_onboard_start_quiz_btn')),
          findsOneWidget,
        );
        await tester.ensureVisible(
          find.byKey(const Key('kijiji_onboard_start_quiz_btn')),
        );
        await tester.tap(
          find.byKey(const Key('kijiji_onboard_start_quiz_btn')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_onboard_quiz_back_btn')),
          findsOneWidget,
        );
        await tester.ensureVisible(
          find.byKey(const Key('kijiji_onboard_quiz_back_btn')),
        );
        await tester.tap(
          find.byKey(const Key('kijiji_onboard_quiz_back_btn')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_onboard_start_quiz_btn')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('CR-A-04, SEC-SA-01/02 & SEC-SA-06 — Blossom Retry/LRU Isolation, Ordered Reset Wipe & Shop Profile FLAG_SECURE', () {
    testWidgets(
      'CR-A-04: KijijiBlossomImage retries cleanly after transient null failure on rebuild and survives LRU cache eviction without zeroed-buffer corruption',
      (WidgetTester tester) async {
        const String digest =
            'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc';
        const String pinnedUrl =
            'https://blossom.community.test/blossom/$digest';

        final BoundedBlossomImageCache lruCache = BoundedBlossomImageCache();
        bool simulateOfflineNull = true;
        int fetchCount = 0;

        final _TransientBlossomFacade facade = _TransientBlossomFacade(
          cache: lruCache,
          onFetch: (String url) async {
            fetchCount += 1;
            if (simulateOfflineNull) {
              return null;
            }
            return lruCache.putOwnedCopy(digest, _kValid1x1Png);
          },
        );

        // 1. Initial mount while offline -> fetch returns null -> renders fallback, does NOT latch permanently!
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: KijijiBlossomImage(
                key: const Key('retry_blossom_img'),
                facade: facade,
                imageUrl: pinnedUrl,
                width: 48,
                height: 48,
                fallbackBuilder: (_) =>
                    const Text('OFFLINE', key: Key('retry_fallback')),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(fetchCount, equals(1));
        expect(find.byKey(const Key('retry_fallback')), findsOneWidget);
        expect(find.byType(Image), findsNothing);

        // 2. Reconnect & rebuild SAME widget instance -> retries cleanly & renders Image.memory!
        simulateOfflineNull = false;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: KijijiBlossomImage(
                key: const Key('retry_blossom_img'),
                facade: facade,
                imageUrl: pinnedUrl,
                width: 48,
                height: 48,
                fallbackBuilder: (_) =>
                    const Text('OFFLINE', key: Key('retry_fallback')),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(fetchCount, equals(2));
        expect(find.byKey(const Key('retry_fallback')), findsNothing);
        final Image renderedImg = tester.widget<Image>(find.byType(Image));
        expect(renderedImg.image, isA<MemoryImage>());
        final MemoryImage memProvider = renderedImg.image as MemoryImage;
        final Uint8List widgetOwnedBytes = memProvider.bytes;
        // PNG magic header intact before eviction
        expect(
          widgetOwnedBytes.sublist(0, 4),
          equals(<int>[0x89, 0x50, 0x4E, 0x47]),
        );

        // 3. Evict & zeroize the underlying LRU cache -> mounted widget's isolated copy MUST stay intact!
        lruCache.clearAndZeroize();
        await tester.pump();
        expect(
          widgetOwnedBytes.sublist(0, 4),
          equals(<int>[0x89, 0x50, 0x4E, 0x47]),
        );

        // 4. Unmounting widget zeroizes its owned defensive buffer cleanly!
        await tester.pumpWidget(const MaterialApp(home: Scaffold()));
        await tester.pumpAndSettle();
        expect(widgetOwnedBytes.every((int b) => b == 0), isTrue);
      },
    );

    testWidgets(
      'SEC-SA-06: EditProfilePage(initialShopTab: true) acquires FLAG_SECURE synchronously in initState() and releases cleanly on dispose()',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingSecurityTransport transport =
            _RecordingSecurityTransport();
        final ScreenSecurityController security = ScreenSecurityController(
          transport: transport,
          defaultSecure: false,
        );
        addTearDown(security.dispose);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: true,
        );

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: MaterialApp(
              theme: buildKijijiTheme(),
              home: EditProfilePage(
                facade: facade,
                initialShopTab: true,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        // Synchronous in initState() — before even settling animations!
        expect(security.activeSensitiveLocks, equals(1));
        expect(transport.calls.last, isTrue);

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: security,
            child: const MaterialApp(home: Scaffold()),
          ),
        );
        await tester.pumpAndSettle();
        expect(security.activeSensitiveLocks, equals(0));
        expect(transport.calls.last, isFalse);
      },
    );

    testWidgets(
      'SEC-SA-01 & SEC-SA-02: KijijiRootBootstrapHost awaits completeNativeDeviceResetStorageWipe() strictly AFTER disposeAndDrain(), and fails closed when wipe returns false',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingSecurityTransport transport =
            _RecordingSecurityTransport();
        final ScreenSecurityController security = ScreenSecurityController(
          transport: transport,
          defaultSecure: false,
        );
        addTearDown(security.dispose);

        final List<String> orderLog = <String>[];
        final _OrderedResetFacade failingWipeFacade = _OrderedResetFacade(
          orderLog: orderLog,
          wipeSucceeds: false,
        );
        int bootstrapCalls = 0;

        await tester.pumpWidget(
          KijijiRootBootstrapHost(
            baseUri: Uri.parse('https://app.kijiji.local'),
            isWeb: false,
            screenSecurityController: security,
            bootstrapLoader: () async {
              bootstrapCalls += 1;
              return RuntimeBootstrapResult.ready(
                facade: failingWipeFacade,
                isNativeAndroidRuntime: true,
                hasPersonalVaultOverride: true,
              );
            },
          ),
        );
        await tester.pumpAndSettle();
        expect(bootstrapCalls, equals(1));

        // Open Settings -> Privacy & Safety -> Reset Device -> complete confirmation with Spend PIN '123456'
        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();
        await tester.drag(find.byType(ListView).first, const Offset(0, -320));
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('settings_privacy_safety_tile')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
        await tester.pumpAndSettle();
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_reset_device_btn')),
          240,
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
        await tester.enterText(
          find.byKey(const Key('reset_device_spend_pin_input')),
          '123456',
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_reset_confirm_btn')));
        await tester.pumpAndSettle();

        // 1. Strict teardown order: disposeAndDrain BEFORE completeNativeDeviceResetStorageWipe!
        expect(
          orderLog,
          equals(<String>['disposeAndDrain', 'completeNativeDeviceResetStorageWipe']),
        );
        // 2. Wipe returned false -> MUST fail closed to KijijiRuntimeErrorApp WITHOUT calling _loadBootstrap()!
        expect(bootstrapCalls, equals(1));
        expect(
          find.byKey(const Key('runtime_bootstrap_error_screen')),
          findsOneWidget,
        );
        expect(
          find.textContaining('Device storage wipe did not complete cleanly'),
          findsOneWidget,
        );
        expect(security.activeSensitiveLocks, greaterThanOrEqualTo(1));

        // 3. Success path: when completeNativeDeviceResetStorageWipe() returns true,
        //    strict order holds AND _loadBootstrap() runs cleanly to restart onboarding!
        final List<String> okOrderLog = <String>[];
        final _OrderedResetFacade okWipeFacade = _OrderedResetFacade(
          orderLog: okOrderLog,
          wipeSucceeds: true,
        );
        int okBootstrapCalls = 0;

        await tester.pumpWidget(
          KijijiRootBootstrapHost(
            key: const ValueKey<String>('reset_wipe_ok_host'),
            baseUri: Uri.parse('https://app.kijiji.local'),
            isWeb: false,
            screenSecurityController: security,
            bootstrapLoader: () async {
              okBootstrapCalls += 1;
              return RuntimeBootstrapResult.ready(
                facade: okBootstrapCalls == 1
                    ? okWipeFacade
                    : FakeAppRuntimeFacade(
                        walletBackupState: WalletBackupState.lockedUnbacked,
                      ),
                isNativeAndroidRuntime: true,
                hasPersonalVaultOverride: okBootstrapCalls == 1,
              );
            },
          ),
        );
        await tester.pumpAndSettle();
        expect(okBootstrapCalls, equals(1));

        await tester.tap(find.byKey(const Key('dock_tab_settings')));
        await tester.pumpAndSettle();
        await tester.drag(find.byType(ListView).first, const Offset(0, -320));
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('settings_privacy_safety_tile')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_privacy_safety_tile')));
        await tester.pumpAndSettle();
        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_reset_device_btn')),
          240,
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
        await tester.enterText(
          find.byKey(const Key('reset_device_spend_pin_input')),
          '123456',
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_reset_confirm_btn')));
        await tester.pumpAndSettle();

        expect(
          okOrderLog,
          equals(<String>['disposeAndDrain', 'completeNativeDeviceResetStorageWipe']),
        );
        expect(okBootstrapCalls, equals(2));
        expect(
          find.byKey(const Key('runtime_bootstrap_error_screen')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('kijiji_onboard_create_btn')),
          findsOneWidget,
        );
      },
    );
  });
}

class _TransientBlossomFacade extends FakeAppRuntimeFacade {
  _TransientBlossomFacade({
    required this.cache,
    required this.onFetch,
  }) : super(walletBackupState: WalletBackupState.active);

  final BoundedBlossomImageCache cache;
  final Future<Uint8List?> Function(String url) onFetch;

  @override
  String get activeBlossomOriginUrl => 'https://blossom.community.test';

  @override
  Uint8List? peekCachedBlossomImageBytes(String urlOrSha256) {
    final String? digest = AppRuntimeFacade.extractPinnedBlossomSha256(
      urlOrSha256,
      allowedBlossomOriginUrl: activeBlossomOriginUrl,
    );
    if (digest == null) return null;
    return cache.get(digest);
  }

  @override
  Future<Uint8List?> fetchAuthenticatedBlossomImage(String urlOrSha256) {
    return onFetch(urlOrSha256);
  }
}

class _OrderedResetFacade extends FakeAppRuntimeFacade {
  _OrderedResetFacade({
    required this.orderLog,
    required this.wipeSucceeds,
  }) : super(walletBackupState: WalletBackupState.active);

  final List<String> orderLog;
  final bool wipeSucceeds;

  @override
  Future<void> disposeAndDrain() async {
    orderLog.add('disposeAndDrain');
    await super.disposeAndDrain();
  }

  @override
  Future<bool> completeNativeDeviceResetStorageWipe() async {
    orderLog.add('completeNativeDeviceResetStorageWipe');
    return wipeSucceeds;
  }
}
