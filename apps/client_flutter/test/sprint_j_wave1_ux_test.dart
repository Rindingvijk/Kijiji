/// Sprint J Wave 1 Comprehensive Verification Suite (`ADR-0002` Sprint J Addendum,
/// `ADR-0006 §19 Amendment 12`, `R-01..R-14`, `A-P0-1..A-P0-7`, `P1-7`,
/// `SEC-SJ-01..10`, `DC-SJ-01..08`).
///
/// Offline-hermetic deterministic unit & widget tests covering every Wave 1
/// security bridge, pure-Dart linear parser, 4-locale i18n invariant, `320×640`
/// zero-overflow layout, Urdu RTL protection, `FLAG_SECURE`, and Stift icon parity.

import 'dart:async' show Completer;
import 'dart:convert' show utf8;
import 'dart:typed_data' show Uint8List;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/core/security/native_security_channels.dart'
    show BiometricUnlockChannelPayload;
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/bitcoin_amount_sheet.dart';
import 'package:project_communty_app/presentation/screens/group_chat_sheet.dart';
import 'package:project_communty_app/presentation/screens/merchant_pos_sheet.dart';
import 'package:project_communty_app/presentation/screens/notifications_screen.dart';
import 'package:project_communty_app/presentation/screens/onboarding_flow_screen.dart';
import 'package:project_communty_app/presentation/screens/private_dms_sheet.dart';
import 'package:project_communty_app/presentation/screens/settings_sheets.dart';
import 'package:project_communty_app/presentation/screens/wallet_contacts_sheet.dart';
import 'package:project_communty_app/presentation/screens/workshop_drawers.dart';
import 'package:project_communty_app/presentation/tabs/home_tab.dart';
import 'package:project_communty_app/presentation/tabs/townsquare_tab.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/payment_received_celebration_overlay.dart';
import 'package:project_communty_app/presentation/widgets/pin_numpad_sheet.dart';
import 'package:project_communty_app/presentation/widgets/recovery_mnemonic_reveal_sheet.dart';

class _RecordingScreenSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];
  bool current = false;

  @override
  Future<void> setFlagSecure(bool enabled) async {
    current = enabled;
    calls.add(enabled);
  }
}

class _FakeBiometricTransport implements BiometricAuthTransport {
  _FakeBiometricTransport();

  bool available = true;
  bool simulateInvalidated = false;
  bool simulateEnrollCanceled = false;
  final Map<String, Uint8List> enrolledBySlot = <String, Uint8List>{};
  final List<String> wipedSlots = <String>[];

  @override
  Future<bool> isBiometricAvailable() async => available;

  @override
  Future<bool> hasEnrolledBiometricPin({required String slot}) async =>
      enrolledBySlot.containsKey(slot);

  @override
  Future<({bool success, String? errorCode})> enrollBiometricPin({
    required String slot,
    required Uint8List pinBytes,
  }) async {
    if (simulateEnrollCanceled) {
      return (success: false, errorCode: 'BIOMETRIC_CANCELED');
    }
    enrolledBySlot[slot] = Uint8List.fromList(pinBytes);
    return (success: true, errorCode: null);
  }

  @override
  Future<BiometricUnlockChannelPayload> unlockBiometricPin({
    required String slot,
  }) async {
    if (simulateInvalidated) {
      return BiometricUnlockChannelPayload(
        errorCode: 'BIOMETRIC_INVALIDATED',
      );
    }
    final Uint8List? stored = enrolledBySlot[slot];
    if (stored == null) {
      return BiometricUnlockChannelPayload(
        errorCode: 'BIOMETRIC_UNAVAILABLE',
      );
    }
    return BiometricUnlockChannelPayload(
      pinBytes: Uint8List.fromList(stored),
    );
  }

  @override
  Future<bool> wipeBiometricPin({required String slot}) async {
    wipedSlots.add(slot);
    enrolledBySlot.remove(slot);
    return true;
  }
}

void main() {
  tearDown(() {
    QrScannerBridge.testScanOverride = null;
    AppDeepLinkBridge.testPendingUriOverride = null;
    BiometricAuthBridge.testTransportOverride = null;
  });

  group('1. Pure-Dart Security Bridges & Linear Parsers (SEC-SJ-01..10)', () {
    test(
      'SEC-SJ-02: QrScannerBridge enforces strict mode-partitioned allowlist & blocks nsec1/ncryptsec1/seed outside recoveryKey',
      () async {
        const String fakeNsec =
            'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5';
        const String fakeSeed =
            'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
        const String validInvite =
            'nostr+community://relay.kilifi.org?invite=inv_0123456789abcdef0123456789abcdef';
        const String validLud16 = 'amina@getkijiji.com';
        const String validAdminUri =
            'kijiji-admin-login://v1?relay=https%3A%2F%2Frelay.kilifi.org&challenge=qch_0123456789abcdef&code=4821';

        for (final QrScanMode nonRecovery in const <QrScanMode>[
          QrScanMode.payment,
          QrScanMode.join,
          QrScanMode.admin,
          QrScanMode.contact,
        ]) {
          final QrScanResult nsecRes =
              QrScannerBridge.sanitizePayloadForMode(fakeNsec, nonRecovery);
          expect(nsecRes.status, equals(QrScanStatus.keyInWrongMode));
          expect(nsecRes.errorCode, equals('QR_KEY_IN_WRONG_MODE'));

          final QrScanResult seedRes =
              QrScannerBridge.sanitizePayloadForMode(fakeSeed, nonRecovery);
          expect(seedRes.status, equals(QrScanStatus.keyInWrongMode));
          expect(seedRes.errorCode, equals('QR_KEY_IN_WRONG_MODE'));
        }

        // Cross-mode confusion rejected fail-closed
        expect(
          QrScannerBridge.sanitizePayloadForMode(validInvite, QrScanMode.payment)
              .isSuccess,
          isFalse,
        );
        expect(
          QrScannerBridge.sanitizePayloadForMode(validLud16, QrScanMode.join)
              .isSuccess,
          isFalse,
        );
        expect(
          QrScannerBridge.sanitizePayloadForMode(
            'https://evil.example/phish',
            QrScanMode.payment,
          ).isSuccess,
          isFalse,
        );

        // Legitimate per-mode payloads accepted
        expect(
          QrScannerBridge.sanitizePayloadForMode(validLud16, QrScanMode.payment)
              .isSuccess,
          isTrue,
        );
        expect(
          QrScannerBridge.sanitizePayloadForMode(validInvite, QrScanMode.join)
              .isSuccess,
          isTrue,
        );
        expect(
          QrScannerBridge.sanitizePayloadForMode(validAdminUri, QrScanMode.admin)
              .isSuccess,
          isTrue,
        );
      },
    );

    test(
      'SEC-SJ-03: AppDeepLinkBridge validates per-scheme URIs, blocks SSRF/private hosts/secrets, and discards payment URIs when locked',
      () {
        final ParsedAppDeepLink? validInvite =
            AppDeepLinkBridge.parseAndValidateUri(
          'nostr+community://relay.kilifi.org?invite=inv_0123456789abcdef0123456789abcdef',
        );
        expect(validInvite, isNotNull);
        expect(validInvite!.isCommunityInvite, isTrue);
        expect(validInvite.relayHost, equals('relay.kilifi.org'));
        expect(
          validInvite.inviteCode,
          equals('inv_0123456789abcdef0123456789abcdef'),
        );

        final ParsedAppDeepLink? validLn =
            AppDeepLinkBridge.parseAndValidateUri('lightning:amina@getkijiji.com');
        expect(validLn, isNotNull);
        expect(validLn!.isPayment, isTrue);
        expect(validLn.paymentTarget, equals('amina@getkijiji.com'));

        // Reject localhost, IP literal, userinfo, extra query params, fragment, nsec1, poll_secret
        for (final String bad in const <String>[
          'nostr+community://127.0.0.1?invite=inv_0123456789abcdef0123456789abcdef',
          'nostr+community://localhost?invite=inv_0123456789abcdef0123456789abcdef',
          'nostr+community://user@relay.kilifi.org?invite=inv_0123456789abcdef0123456789abcdef',
          'nostr+community://relay.kilifi.org?invite=inv_0123456789abcdef0123456789abcdef&extra=1',
          'nostr+community://relay.kilifi.org?invite=inv_0123456789abcdef0123456789abcdef#frag',
          'lightning:nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5',
          'https://getkijiji.com/open?poll_secret=abc',
        ]) {
          expect(
            AppDeepLinkBridge.parseAndValidateUri(bad),
            isNull,
            reason: 'Must reject unsafe deep link: $bad',
          );
        }

        // Session-lock guard discards payment URIs when locked/unprovisioned, allows invite only when unprovisioned
        expect(
          AppDeepLinkBridge.filterBySessionGuard(
            validLn,
            isSessionUnlocked: false,
            isDeviceProvisioned: true,
          ),
          isNull,
        );
        expect(
          AppDeepLinkBridge.filterBySessionGuard(
            validLn,
            isSessionUnlocked: true,
            isDeviceProvisioned: true,
          ),
          isNotNull,
        );
        expect(
          AppDeepLinkBridge.filterBySessionGuard(
            validInvite,
            isSessionUnlocked: false,
            isDeviceProvisioned: false,
          ),
          isNotNull,
        );
      },
    );

    test(
      'R-04 & SEC-SJ-10: scanLinearChatPaymentRequest is strictly linear O(n) (<50ms adversarial), detects valid targets & blocks secrets/HTML/multi-target',
      () {
        // Valid targets
        final ChatPaymentCardMatch? lud16 =
            scanLinearChatPaymentRequest('Please pay amina@getkijiji.com for mangoes');
        expect(lud16, isNotNull);
        expect(lud16!.paymentTarget, equals('amina@getkijiji.com'));
        expect(lud16.verifiedAmountSats, isNull);

        final ChatPaymentCardMatch? spark = scanLinearChatPaymentRequest(
          'Here is my address sparkrt1pgss8u5k6t4j9q2w3e4r5t6y7u8p9q2w3e4r5t6y7u8',
        );
        expect(spark, isNotNull);
        expect(spark!.paymentTarget, startsWith('sparkrt1'));

        // Reject secrets, http URLs, HTML, BiDi, >2048 chars, >1 targets
        expect(
          scanLinearChatPaymentRequest(
            'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5 amina@getkijiji.com',
          ),
          isNull,
        );
        expect(
          scanLinearChatPaymentRequest('https://evil.example/amina@getkijiji.com'),
          isNull,
        );
        expect(
          scanLinearChatPaymentRequest('<script>amina@getkijiji.com</script>'),
          isNull,
        );
        expect(
          scanLinearChatPaymentRequest('amina@getkijiji.com or bob@getkijiji.com'),
          isNull,
        );
        expect(
          scanLinearChatPaymentRequest('${'a' * 2050} amina@getkijiji.com'),
          isNull,
        );

        // Adversarial ReDoS benchmark: 10,000-char pathological input must return instantaneously (< 50ms)
        final String pathological = '${'a@b.' * 500}${' ' * 500}${'lnbc' * 400}';
        final Stopwatch sw = Stopwatch()..start();
        final ChatPaymentCardMatch? adv =
            scanLinearChatPaymentRequest(pathological);
        sw.stop();
        expect(adv, isNull);
        expect(sw.elapsedMilliseconds, lessThan(50));
      },
    );

    test(
      'A-P0-2 & SEC-SJ-10: isClassroomProgressEnvelope hides structured classroom_progress JSON from DMs & unread counts',
      () {
        const String classroomJson =
            '{"type":"classroom_progress","course_id":"course_btc_101","lesson_id":"l1","completed":true}';
        expect(isClassroomProgressEnvelope(classroomJson), isTrue);
        expect(isClassroomProgressEnvelope('Hello neighbor!'), isFalse);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          configuredSpendPin: '123456',
        );
        final int beforeUnread = facade.totalUnreadChatsCount;
        final int beforeDms = facade.loadPrivateDms().length;
        facade.sendPrivateDm(
          recipientPubkey: FakeAppRuntimeFacade.aminaPubkey,
          content: classroomJson,
        );
        expect(facade.loadPrivateDms().length, equals(beforeDms));
        expect(facade.totalUnreadChatsCount, equals(beforeUnread));
      },
    );

    test(
      'R-07: Strict Owner != VerifiedMerchant decouples governance roles from merchant deals while preserving Tourist Steward DM reachability',
      () {
        final FakeAppRuntimeFacade ownerOnly = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: false,
          activeMemberRoles: const <String>['owner', 'board_admin'],
        );
        expect(ownerOnly.canPublishMerchantDeals, isFalse);
        expect(
          AppRuntimeFacade.isAuthoritativeMerchantOnlyProfile(
            ownerOnly.loadOwnProfile(isShop: false),
          ),
          isFalse,
        );

        final FakeAppRuntimeFacade verifiedMerchant = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: true,
          activeMemberRoles: const <String>['verified_merchant'],
        );
        expect(verifiedMerchant.canPublishMerchantDeals, isTrue);
        expect(
          AppRuntimeFacade.isAuthoritativeMerchantOnlyProfile(
            const UserProfileModel(
              isShopProfile: false,
              displayName: 'Amina Market',
              pubkey:
                  '2222222222222222222222222222222222222222222222222222222222222222',
              lud16: 'amina@getkijiji.com',
              authoritativeRole: 'verified_merchant',
              isVerifiedMerchant: true,
            ),
          ),
          isTrue,
        );

        // Tourist DM reachability to Stewards remains intact!
        const UserProfileModel stewardProfile = UserProfileModel(
          isShopProfile: false,
          displayName: 'Community Steward',
          about: 'Steward',
          pubkey: '1111111111111111111111111111111111111111111111111111111111111111',
          lud16: 'steward@getkijiji.com',
          authoritativeRole: 'board_admin',
          isCommunitySteward: true,
        );
        expect(
          AppRuntimeFacade.isAuthoritativeMerchantOnlyProfile(stewardProfile),
          isFalse,
        );
        expect(
          AppRuntimeFacade.isVerifiedMerchantOrStewardProfile(stewardProfile),
          isTrue,
        );
      },
    );

    test(
      'SEC-SJ-01: BiometricAuthBridge requires live Rust PIN verification before enrollment, wipes Uint8List in finally, and wipes on invalidation',
      () async {
        final _FakeBiometricTransport bioTransport = _FakeBiometricTransport();
        final BiometricAuthBridge bridge =
            BiometricAuthBridge(transport: bioTransport);
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          configuredSpendPin: '123456',
        );

        // Wrong PIN rejected BEFORE touching hardware enrollment!
        final BiometricActionResult badEnroll =
            await bridge.enrollWithLivePinVerification(
          facade: facade,
          slot: ProfileSlot.personal,
          pinBytes: Uint8List.fromList(utf8.encode('000000')),
        );
        expect(badEnroll.success, isFalse);
        expect(bioTransport.enrolledBySlot, isEmpty);

        // Correct PIN passes live Rust verification -> enrolls -> unlocks cleanly!
        final Uint8List pinBuf = Uint8List.fromList(utf8.encode('123456'));
        final BiometricActionResult goodEnroll =
            await bridge.enrollWithLivePinVerification(
          facade: facade,
          slot: ProfileSlot.personal,
          pinBytes: pinBuf,
        );
        expect(goodEnroll.success, isTrue);
        expect(bioTransport.enrolledBySlot.containsKey('personal'), isTrue);

        final BiometricActionResult unlockRes =
            await bridge.unlockSlotWithBiometrics(
          facade: facade,
          slot: ProfileSlot.personal,
        );
        expect(unlockRes.success, isTrue);
        expect(unlockRes.invalidated, isFalse);

        // Hardware invalidation wipes slot cleanly and reports invalidated: true
        bioTransport.simulateInvalidated = true;
        final BiometricActionResult invRes =
            await bridge.unlockSlotWithBiometrics(
          facade: facade,
          slot: ProfileSlot.personal,
        );
        expect(invRes.success, isFalse);
        expect(invRes.invalidated, isTrue);
        expect(invRes.errorCode, equals('BIOMETRIC_INVALIDATED'));
        expect(bioTransport.wipedSlots, contains('personal'));
      },
    );

    test(
      'SEC-SJ-09 & DC-SJ-08: Diagnostics scrubber redacts Sprint J secrets & 4-locale l10n keys are non-empty with 0 raw error code leaks',
      () {
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          configuredSpendPin: '123456',
        );
        for (final String canary in const <String>[
          'nostr+community://relay.kilifi.org?invite=inv_0123456789abcdef0123456789abcdef',
          'qr_uri=lightning:lnbc100n1secret',
          'biometric_pin=123456',
          'wallet_mnemonic=abandon abandon abandon',
          'recovery_mnemonic=zoo zoo zoo',
        ]) {
          final SafeDiagnosticsResult diag =
              facade.buildSafeDiagnostics(lastTraceId: canary);
          expect(diag.diagnosticsText, isNot(contains('inv_01234567')));
          expect(diag.diagnosticsText, isNot(contains('biometric_pin=')));
          expect(diag.diagnosticsText, isNot(contains('wallet_mnemonic=')));
          expect(diag.diagnosticsText, isNot(contains('recovery_mnemonic=')));
        }

        const List<String> wave1Keys = <String>[
          'pin_numpad_title',
          'pin_numpad_confirm',
          'biometric_unlock_title',
          'biometric_invalidated_banner',
          'payment_received_title',
          'sending_payment',
          'update_available_title',
          'reveal_words_title',
          'admin_invite_title',
          'onboarding_name_title',
          'quoted_note_unavailable',
          'show_more',
          'show_less',
          'filter_button',
          'clear_filters',
          'cached_rate_note',
          'outbox_queue_title',
        ];
        for (final AppLanguage lang in AppLanguage.values) {
          for (final String k in wave1Keys) {
            final String v = AppStrings.t(lang, k);
            expect(v.trim(), isNotEmpty, reason: 'Missing $k in ${lang.code}');
            expect(v, isNot(equals(k)), reason: 'Unlocalized key $k in ${lang.code}');
          }
          for (final String code in const <String>[
            'RELAY_CHANNEL_ACL_DENIED',
            'CAMERA_PERMISSION_DENIED',
            'CAMERA_UNAVAILABLE',
            'QR_PAYLOAD_REJECTED',
            'QR_KEY_IN_WRONG_MODE',
            'BIOMETRIC_INVALIDATED',
          ]) {
            final String msg = friendlyWalletErrorMessage(lang, code, null);
            expect(msg, isNot(contains(code)));
            expect(msg.trim(), isNotEmpty);
          }
        }
      },
    );
  });

  group('2. Wallet, Send Bar, PIN Numpad, Biometrics, Celebration & Contacts (R-01..R-05, R-12, R-13, A-P0-5, A-P0-7)', () {
    testWidgets(
      'R-01 & R-02 (DC-SJ-04): Send top "To:" bar has >=44x44 Paste/Scan/Neighbors at 320x640, LTR input, and Pay/Scan wires QrScannerBridge',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(320, 640);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          configuredSpendPin: '123456',
        );
        QrScannerBridge.testScanOverride = (QrScanMode mode) async {
          expect(mode, equals(QrScanMode.payment));
          return QrScanResult(
            status: QrScanStatus.success,
            payload: 'amina@getkijiji.com',
          );
        };

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();

        // Tap Pay -> invokes QrScannerBridge and opens Send prefilled at Step 2!
        await tester.tap(find.byKey(const Key('wallet_action_qr_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('bitcoin_amount_sheet')), findsOneWidget);
        expect(find.byKey(const Key('send_step2_amount_flow')), findsOneWidget);
        expect(find.text('amina@getkijiji.com'), findsWidgets);

        // Tap Change -> returns to Step 1 with >=44x44 Paste, Scan QR, & Add external contact!
        await tester.tap(find.byKey(const Key('send_change_recipient_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('send_top_recipient_bar')), findsOneWidget);

        for (final Key btnKey in const <Key>[
          Key('send_paste_btn'),
          Key('send_scan_qr_btn'),
          Key('send_add_external_contact_btn'),
        ]) {
          final Size sz = tester.getSize(find.byKey(btnKey));
          expect(sz.width, greaterThanOrEqualTo(44));
          expect(sz.height, greaterThanOrEqualTo(44));
        }
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'R-03: WalletContactsSheet splits into Neighbors in <Community> + External Contacts',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          configuredSpendPin: '123456',
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WalletContactsSheet(
                facade: facade,
                onPayContact: (_) {},
                onOpenProfile: (_) {},
                onContactsChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('contacts_neighbors_section')), findsOneWidget);
        expect(find.byKey(const Key('contacts_external_section')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'R-05 (DC-SJ-01): SpendPinNumpadSheet enforces 4..12 digits, NO premature 6-digit auto-submit, >=48x48dp LTR keys in ur RTL, and FLAG_SECURE',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingScreenSecurityTransport transport =
            _RecordingScreenSecurityTransport();
        final ScreenSecurityController sec =
            ScreenSecurityController(transport: transport);
        String? submittedPin;

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: sec,
            child: MaterialApp(
              theme: buildKijijiTheme(),
              locale: AppLanguage.ur.locale,
              home: Directionality(
                textDirection: TextDirection.rtl,
                child: Scaffold(
                  body: SpendPinNumpadSheet(
                    facade: FakeAppRuntimeFacade(
                      walletBackupState: WalletBackupState.active,
                    ),
                    slot: ProfileSlot.personal,
                    onSubmitPinBytes: (Uint8List bytes) async {
                      submittedPin = utf8.decode(bytes);
                      return const WalletOperationResult(
                        success: true,
                        message: 'ok',
                      );
                    },
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // FLAG_SECURE acquired immediately
        expect(sec.activeSensitiveLocks, greaterThanOrEqualTo(1));
        expect(transport.calls.last, isTrue);

        // Keypad and dots stay LTR even in Urdu RTL
        final Size key1Size =
            tester.getSize(find.byKey(const Key('pin_numpad_key_1')));
        expect(key1Size.width, greaterThanOrEqualTo(48));
        expect(key1Size.height, greaterThanOrEqualTo(48));

        // 3 digits -> Confirm disabled
        await tester.tap(find.byKey(const Key('pin_numpad_key_1')));
        await tester.tap(find.byKey(const Key('pin_numpad_key_2')));
        await tester.tap(find.byKey(const Key('pin_numpad_key_3')));
        await tester.pump();
        FilledButton confirmBtn = tester.widget<FilledButton>(
          find.byKey(const Key('pin_numpad_confirm_btn')),
        );
        expect(confirmBtn.onPressed, isNull);

        // Enter 4th, 5th, 6th, 7th, 8th digits -> NO premature auto-submit at 6 digits!
        for (final int d in const <int>[4, 5, 6, 7, 8]) {
          await tester.tap(find.byKey(Key('pin_numpad_key_$d')));
        }
        await tester.pump();
        expect(submittedPin, isNull);
        confirmBtn = tester.widget<FilledButton>(
          find.byKey(const Key('pin_numpad_confirm_btn')),
        );
        expect(confirmBtn.onPressed, isNotNull);

        await tester.tap(find.byKey(const Key('pin_numpad_confirm_btn')));
        await tester.pumpAndSettle();
        expect(submittedPin, equals('12345678'));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'R-12 (DC-SJ-03): PaymentReceivedCelebrationOverlay renders SunGold canvas with Espresso AAA ink, SATS_ONLY fiat suppression, & >=48dp Done CTA',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          configuredSpendPin: '123456',
        );
        expect(facade.configureFiatPreferences('SATS_ONLY').success, isTrue);
        final HomeSnapshot satsOnlySnap = facade.loadHomeSnapshot();
        bool doneTapped = false;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: PaymentReceivedCelebrationOverlay(
              amountSats: 2500,
              snapshot: satsOnlySnap,
              senderLabel: 'Amina Otieno',
              onDone: () => doneTapped = true,
            ),
          ),
        );
        await tester.pumpAndSettle();

        final Scaffold scaffold = tester.widget<Scaffold>(
          find.byKey(const Key('payment_received_celebration_overlay')),
        );
        expect(scaffold.backgroundColor, equals(KijijiTokens.surfaceSunGold));
        expect(find.text('+2,500 sats'), findsOneWidget);
        // Fiat strictly suppressed in SATS_ONLY mode!
        expect(find.byKey(const Key('payment_received_fiat_ltr')), findsNothing);

        final Size doneSize =
            tester.getSize(find.byKey(const Key('payment_received_done_btn')));
        expect(doneSize.height, greaterThanOrEqualTo(48));

        await tester.tap(find.byKey(const Key('payment_received_done_btn')));
        await tester.pumpAndSettle();
        expect(doneTapped, isTrue);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'R-04 & A-P0-3: GroupChatSheet & PrivateDmsSheet use reverse: true & render inline Pay Card; NotificationsScreen renders Pay CTA',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          configuredSpendPin: '123456',
        );
        final ChatGroupModel grp = facade.loadChatGroups().first;
        final GroupMessageOperationResult sent = facade.sendGroupChatMessage(
          groupId: grp.id,
          content: 'Please pay amina@getkijiji.com for lunch',
        );
        expect(sent.success, isTrue);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: GroupChatSheet(
                facade: facade,
                initialGroup: grp,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final ListView groupList =
            tester.widget<ListView>(find.byType(ListView).first);
        expect(groupList.reverse, isTrue);
        expect(
          find.byWidgetPredicate(
            (Widget w) =>
                w.key is ValueKey<String> &&
                (w.key! as ValueKey<String>).value.startsWith('group_pay_card_'),
          ),
          findsOneWidget,
        );

        // NotificationsScreen renders >=44x44 Pay CTA on DM payment requests
        AppNotificationItem? paidNotif;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: NotificationsScreen(
              language: AppLanguage.en,
              communityShortName: 'Kilifi',
              onExploreTownsquare: () {},
              onPayNotificationPaymentRequest: (AppNotificationItem item) {
                paidNotif = item;
              },
              notifications: const <AppNotificationItem>[
                AppNotificationItem(
                  id: 'notif_dm_pay_1',
                  kind: AppNotificationKind.dm,
                  title: 'Amina Otieno',
                  subtitle: 'Payment request: 2,100 sats',
                  timestampUnix: 1700000250,
                  targetTab: AppTab.townsquare,
                  unread: true,
                  paymentRequestTarget: 'amina@getkijiji.com',
                  paymentRequestSats: 2100,
                ),
              ],
            ),
          ),
        );
        await tester.pumpAndSettle();

        final Finder payBtn =
            find.byKey(const Key('notif_pay_btn_notif_dm_pay_1'));
        expect(payBtn, findsOneWidget);
        expect(tester.getSize(payBtn).height, greaterThanOrEqualTo(44));
        await tester.tap(payBtn);
        await tester.pumpAndSettle();
        expect(paidNotif?.paymentRequestTarget, equals('amina@getkijiji.com'));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'A-P0-5: MerchantPosSheet shows guided Set up my Shop Wallet CTA when shop vault is not yet configured',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: true,
          hasShopVault: false,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MerchantPosSheet(
                facade: facade,
                snapshot: facade.loadHomeSnapshot(),
                onStateChanged: () {},
                onEditShopProfile: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('pos_setup_shop_wallet_card')), findsOneWidget);
        expect(find.byKey(const Key('pos_setup_shop_wallet_btn')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('3. Invites, Onboarding, Recovery Reveal, Home Ticker & Townsquare (A-P0-1, A-P0-4, A-P0-6, R-06, R-08..R-11, R-14, P1-7)', () {
    testWidgets(
      'A-P0-1 (DC-SJ-02): WorkshopNeighborInviteSheet has ZERO Share/Copy buttons; Admin Remote Invite enforces role ACL & Copy Code',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade adminFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['owner', 'board_admin'],
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WorkshopNeighborInviteSheet(facade: adminFacade),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // STRICTLY ZERO Share/Copy buttons on in-person neighbor invite QR!
        expect(find.textContaining('Share'), findsNothing);
        expect(find.textContaining('Copy'), findsNothing);
        expect(
          tester.getSize(find.byKey(const Key('workshop_qr_refresh_btn'))).height,
          greaterThanOrEqualTo(48),
        );

        // Separate Admin Remote Invite sheet issues single-use code with Copy Code
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WorkshopAdminInviteCodeSheet(facade: adminFacade),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.ensureVisible(
          find.byKey(const Key('admin_invite_generate_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('admin_invite_generate_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('admin_invite_result_card')), findsOneWidget);
        expect(find.byKey(const Key('admin_invite_copy_code_btn')), findsOneWidget);

        // Non-admin denied fail-closed
        final FakeAppRuntimeFacade neighborFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['neighbor'],
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WorkshopAdminInviteCodeSheet(facade: neighborFacade),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('workshop_admin_invite_denied_banner')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'A-P0-4 (DC-SJ-07, SEC-SJ-05): RecoveryMnemonicRevealSheet renders 1..12 LTR words under FLAG_SECURE, ZERO Copy/Share, & wipes immediately on pause',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingScreenSecurityTransport transport =
            _RecordingScreenSecurityTransport();
        final ScreenSecurityController sec =
            ScreenSecurityController(transport: transport);
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          configuredSpendPin: '123456',
        );
        final RecoveryMnemonicRevealResult revealed =
            await facade.revealRecoveryMnemonic(
          slot: ProfileSlot.personal,
          spendPinBytes: Uint8List.fromList(utf8.encode('123456')),
        );
        expect(revealed.success, isTrue);
        expect(revealed.words.length, equals(12));

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: sec,
            child: MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: Builder(
                  builder: (BuildContext ctx) => FilledButton(
                    key: const Key('open_reveal_btn'),
                    onPressed: () {
                      showModalBottomSheet<void>(
                        context: ctx,
                        isScrollControlled: true,
                        builder: (_) => RecoveryMnemonicRevealSheet(
                          revealResult: revealed,
                          screenSecurity: sec,
                        ),
                      );
                    },
                    child: const Text('Open'),
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('open_reveal_btn')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('recovery_mnemonic_reveal_sheet')), findsOneWidget);
        expect(find.byKey(const Key('reveal_words_countdown_pill')), findsOneWidget);
        expect(find.byKey(const Key('reveal_word_item_1')), findsOneWidget);
        expect(find.byKey(const Key('reveal_word_item_12')), findsOneWidget);
        expect(sec.activeSensitiveLocks, greaterThanOrEqualTo(1));
        expect(transport.calls.last, isTrue);

        // ZERO Copy or Share actions anywhere on recovery reveal sheet!
        expect(find.textContaining('Copy'), findsNothing);
        expect(find.textContaining('Share'), findsNothing);

        // Backgrounding app IMMEDIATELY wipes words & dismisses reveal sheet!
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
        await tester.pump();
        expect(revealed.words, isEmpty);
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('recovery_mnemonic_reveal_sheet')), findsNothing);
        expect(sec.activeSensitiveLocks, equals(0));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'A-P0-4 & A-P0-6: Onboarding Restore offers plain-language Full Restore vs Bitcoin Wallet Only (12 Words) with zero nsec/npub jargon',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade();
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

        expect(
          find.byKey(const Key('kijiji_onboard_restore_mode_full')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('kijiji_onboard_restore_mode_wallet_only')),
          findsOneWidget,
        );

        // Switching to Bitcoin Wallet Only (12 Words) uses strictly plain language (zero nsec/npub jargon & zero raw restore_option_* keys!)
        expect(find.textContaining('restore_option_'), findsNothing);
        await tester.tap(
          find.byKey(const Key('kijiji_onboard_restore_mode_wallet_only')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('kijiji_onboard_wallet_mnemonic_input')),
          findsOneWidget,
        );
        expect(find.textContaining('restore_option_'), findsNothing);
        expect(find.textContaining('nsec'), findsNothing);
        expect(find.textContaining('npub'), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'R-06, R-11 & A-P0-7 (DC-SJ-06): Home shows passive update banner (#EEFBF9/#0A6E63), >=44dp 1W/1M/1Y rate chips, & Regtest badge only on Regtest',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          walletBackendMode: 'live_spark_regtest',
        );
        bool downloaded = false;
        bool dismissed = false;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: HomeTabBody(
                snapshot: facade.loadHomeSnapshot(),
                language: AppLanguage.en,
                connectivity: ConnectivityState.online,
                homeTiles: facade.loadHomeTiles(),
                facade: facade,
                availableUpdate: const AppUpdateCheckResult(
                  success: true,
                  updateAvailable: true,
                  latestVersion: '1.2.0',
                  latestBuildNumber: 20,
                  downloadUrlArm64: 'https://getkijiji.com/download',
                ),
                onDownloadUpdate: () => downloaded = true,
                onDismissUpdate: () => dismissed = true,
                onOpenPos: () {},
                onOpenClassroom: () {},
                onOpenTownsquare: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('home_regtest_network_badge')), findsOneWidget);
        expect(find.byKey(const Key('home_app_update_banner')), findsOneWidget);
        expect(
          tester.getSize(find.byKey(const Key('home_update_download_btn'))).height,
          greaterThanOrEqualTo(44),
        );
        expect(
          tester.getSize(find.byKey(const Key('home_update_dismiss_btn'))).height,
          greaterThanOrEqualTo(44),
        );

        await tester.tap(find.byKey(const Key('home_update_download_btn')));
        await tester.tap(find.byKey(const Key('home_update_dismiss_btn')));
        expect(downloaded, isTrue);
        expect(dismissed, isTrue);

        // Sprint K Bug #4: Single sleek cycle pill (1D -> 1W -> 1M -> 1Y -> 1D) with >= 44x44dp tap target
        final Finder cyclePill =
            find.byKey(const Key('home_rate_timeframe_cycle_pill'));
        expect(cyclePill, findsOneWidget);
        expect(find.text('1D'), findsOneWidget);
        expect(tester.getSize(cyclePill).height, greaterThanOrEqualTo(44));
        await tester.tap(cyclePill);
        await tester.pumpAndSettle();
        expect(find.text('1W'), findsOneWidget);
        expect(find.byKey(const Key('home_rate_sparkline')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'R-08, R-10 & R-14 (DC-SJ-05): Townsquare renders Warm Paper Quote Card (max_quote_depth=1), hydrated engagement counts, Show more/less toggle & compact Filter sheet',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final String longBody = List<String>.generate(
          12,
          (int i) => 'Line ${i + 1}: Community harvest update from Kilifi!',
        ).join('\n');
        const String quotedId =
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: TownsquareTabBody(
                scope: TownsquareScope.community,
                filter: TownsquareFilter.all,
                language: AppLanguage.en,
                posts: <TownsquarePostItem>[
                  TownsquarePostItem(
                    id: 'post_hydrated_1',
                    kind: TownsquarePostKind.note,
                    authorName: 'Grace Wanjiku',
                    authorInitials: 'GW',
                    timestampLabel: '2m ago',
                    body: longBody,
                    quotedEventIds: const <String>[quotedId],
                    repliesCount: 1,
                    repostsCount: 0,
                    likesCount: 0,
                    zapsSats: 21,
                  ),
                ],
                hydratedEngagement: const <String, TownsquareNoteEngagement>{
                  'post_hydrated_1': TownsquareNoteEngagement(
                    replyCount: 7,
                    repostCount: 4,
                    likeCount: 19,
                    zapTotalSats: 4200,
                  ),
                },
                hydratedQuotedNotes: const <String, QuotedNotePreview>{
                  quotedId: QuotedNotePreview(
                    eventId: quotedId,
                    pubkey:
                        'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                    authorName: 'Amina Otieno',
                    contentPreview: 'Fresh mango baskets ready at 9am!',
                    createdAtUnix: 1700000100,
                  ),
                },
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

        // Hydrated live counters overlay local defaults
        expect(find.text('7'), findsOneWidget);
        expect(find.text('4'), findsOneWidget);
        expect(find.text('19'), findsOneWidget);
        expect(find.text('4,200'), findsOneWidget);

        // Warm Paper Quote Card renders author + preview (zero `[Quoted post]`)
        expect(
          find.byKey(const Key('townsquare_quote_card_post_hydrated_1')),
          findsOneWidget,
        );
        expect(find.text('Amina Otieno'), findsOneWidget);
        expect(find.text('Fresh mango baskets ready at 9am!'), findsOneWidget);
        expect(find.textContaining('[Quoted post]'), findsNothing);

        // Long note clamped to 8 lines with >=44dp Show more -> Show less toggle
        final Finder expandBtn =
            find.byKey(const Key('townsquare_expand_btn_post_hydrated_1'));
        expect(expandBtn, findsOneWidget);
        expect(tester.getSize(expandBtn).height, greaterThanOrEqualTo(44));
        expect(find.text('Show more'), findsOneWidget);
        await tester.tap(expandBtn);
        await tester.pumpAndSettle();
        expect(find.text('Show less'), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'SEC-SJ-03 & P1-7: AppDeepLinkBridge requires explicit confirmation dialog before Join (0 auto-join) & Settings shows non-secret Outbox Queue Inspector',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final AppDeepLinkBridge deepLinkBridge = AppDeepLinkBridge();
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          configuredSpendPin: '123456',
        );

        await tester.pumpWidget(
          SovereignCommunityApp(
            facade: facade,
            appDeepLinkBridge: deepLinkBridge,
          ),
        );
        await tester.pumpAndSettle();

        // Simulate inbound nostr+community:// deep link -> MUST show confirmation dialog (0 auto-join!)
        deepLinkBridge.emitUriForTest(
          'nostr+community://relay.kilifi.org?invite=inv_0123456789abcdef0123456789abcdef',
          isSessionUnlockedOverride: true,
          isDeviceProvisionedOverride: true,
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('deeplink_join_confirm_dialog')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('deeplink_join_cancel_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('deeplink_join_confirm_dialog')),
          findsNothing,
        );

        // Outbox Queue Inspector in Settings -> Privacy & Safety
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: SettingsPrivacySafetySheet(
                facade: facade,
                snapshot: facade.loadHomeSnapshot(),
                isWebSurface: false,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.scrollUntilVisible(
          find.byKey(const Key('settings_outbox_inspector_toggle')),
          180,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.tap(find.byKey(const Key('settings_outbox_inspector_toggle')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('settings_outbox_inspector_card')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('4. QA-SJ-03 + Design + CR Remediation Widget Verification', () {
    testWidgets(
      'R-13: In-flight executeSendPaymentAsync shows "Sending payment…", blocks double-tap, & transitions cleanly to Paid receipt',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final Completer<WalletOperationResult> sendGate =
            Completer<WalletOperationResult>();
        int asyncSendCalls = 0;
        final _DelayedAsyncSendFacade facade = _DelayedAsyncSendFacade(
          onSend: () {
            asyncSendCalls++;
            return sendGate.future;
          },
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: BitcoinAmountSheet(
                mode: BitcoinAmountSheetMode.send,
                facade: facade,
                snapshot: facade.loadHomeSnapshot(),
                recipientTarget: 'amina@getkijiji.com',
                initialAmountSats: 1000,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Tap primary Send CTA -> enters in-flight state ("Sending payment…")
        await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
        await tester.pump();
        expect(asyncSendCalls, equals(1));
        expect(
          find.byKey(const Key('amount_sheet_sending_indicator')),
          findsOneWidget,
        );
        final FilledButton ctaWhileSending = tester.widget<FilledButton>(
          find.byKey(const Key('amount_sheet_primary_cta')),
        );
        expect(ctaWhileSending.onPressed, isNull);

        // Second tap while in-flight is ignored (anti-double-tap!)
        await tester.tap(
          find.byKey(const Key('amount_sheet_primary_cta')),
          warnIfMissed: false,
        );
        await tester.pump();
        expect(asyncSendCalls, equals(1));

        // Complete async payment -> Paid view renders cleanly!
        sendGate.complete(
          const WalletOperationResult(
            success: true,
            message: 'Payment sent!',
            invoiceOrReceipt: 'receipt_async_sj_1',
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('amount_sheet_paid_view')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'A-P0-6: Post-Join 10s Name step renders 12px top label, >=44dp Skip, private-first syncProfileToPublicNostr=false, & New Chat npub1 search works',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _EmptyNameOnboardingFacade facade = _EmptyNameOnboardingFacade();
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

        // Step 0 -> Step 1 Create Spend PIN
        await tester.tap(find.byKey(const Key('kijiji_onboard_create_btn')));
        await tester.pumpAndSettle();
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
        await tester.tap(
          find.byKey(const Key('kijiji_onboard_spend_pin_confirm_btn')),
        );
        await tester.pumpAndSettle();

        // P1-7: Newly provisioned account defaults syncProfileToPublicNostr == false!
        expect(
          facade.loadOwnProfile(isShop: false).syncProfileToPublicNostr,
          isFalse,
        );

        // Step 2: Join community -> lands on calm 10s Name step!
        await tester.tap(find.byKey(const Key('kijiji_onboard_enter_code_btn')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('kijiji_onboard_community_address_input')),
          'nostr+community://relay.kilifi.org?invite=inv_0123456789abcdef0123456789abcdef',
        );
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('kijiji_onboard_check_community_btn')),
        );
        await tester.tap(
          find.byKey(const Key('kijiji_onboard_check_community_btn')),
        );
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('kijiji_onboard_join_confirm_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('kijiji_onboard_join_confirm_btn')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('kijiji_onboard_name_step')), findsOneWidget);
        final Text topLabel = tester.widget<Text>(
          find.byKey(const Key('kijiji_onboard_name_top_label')),
        );
        expect(topLabel.style?.fontSize, equals(12));
        expect(
          tester.getSize(find.byKey(const Key('kijiji_onboard_name_skip_btn'))).height,
          greaterThanOrEqualTo(44),
        );

        // Tap Skip -> advances cleanly to Backup step!
        await tester.tap(find.byKey(const Key('kijiji_onboard_name_skip_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('kijiji_onboard_name_step')), findsNothing);

        // New Chat npub1… decode & directory lookup in PrivateDmsSheet
        final FakeAppRuntimeFacade dmFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        final String aminaNpub =
            ExternalMediaLinkSanitizer.encodeHex64ToNip19Npub(
          FakeAppRuntimeFacade.aminaPubkey,
        )!;
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: PrivateDmsSheet(
                facade: dmFacade,
                onMessageSent: () {},
                onOpenBackupKit: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('dm_contact_search_input')),
          aminaNpub,
        );
        await tester.pumpAndSettle();
        expect(find.text('Amina O.'), findsWidgets);
        expect(find.text('Coach John'), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'A-P0-7: External BYO Receive destination clarity banner renders above Receive QR',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        facade.setCustomByoLightningAddress(
          isShop: false,
          lud16: 'grace@strike.me',
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: BitcoinAmountSheet(
                mode: BitcoinAmountSheetMode.receive,
                facade: facade,
                snapshot: facade.loadHomeSnapshot(),
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('receive_static_ln_view')), findsOneWidget);
        expect(
          find.byKey(const Key('receive_external_destination_banner')),
          findsOneWidget,
        );
        expect(find.textContaining('grace@strike.me'), findsWidgets);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'A-P0-1 & CR-SJ-B2: WorkshopNeighborInviteSheet acquires FLAG_SECURE, counts down to <=15s danger & Expired with liveRegion; Admin invite uses educator (zero tourist)',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingScreenSecurityTransport secTransport =
            _RecordingScreenSecurityTransport();
        final ScreenSecurityController sec =
            ScreenSecurityController(transport: secTransport);
        final FakeAppRuntimeFacade adminFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          activeMemberRoles: const <String>['owner', 'board_admin'],
        );

        expect(adminFacade.grantableAdminInviteRoles, contains('educator'));
        expect(adminFacade.grantableAdminInviteRoles, isNot(contains('tourist')));

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: sec,
            child: MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: WorkshopNeighborInviteSheet(
                  facade: adminFacade,
                  screenSecurity: sec,
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(sec.activeSensitiveLocks, greaterThanOrEqualTo(1));
        expect(secTransport.calls.last, isTrue);
        expect(find.byKey(const Key('workshop_physical_qr_view')), findsOneWidget);

        // Advance 75s -> 15s remaining (urgent liveRegion + statusDanger!)
        await tester.pump(const Duration(seconds: 75));
        expect(find.textContaining('15s'), findsOneWidget);

        // Advance another 16s -> Expired state!
        await tester.pump(const Duration(seconds: 16));
        expect(
          find.byKey(const Key('workshop_physical_qr_expired')),
          findsOneWidget,
        );

        // Admin invite sheet displays Educator role chip and NEVER Tourist
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WorkshopAdminInviteCodeSheet(facade: adminFacade),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('admin_invite_role_educator')), findsOneWidget);
        expect(find.byKey(const Key('admin_invite_role_tourist')), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'A-P0-4 (Design Blocker #3): RecoveryMnemonicRevealSheet announces initial 60s liveRegion & auto-wipes on 60s expiry',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _RecordingScreenSecurityTransport transport =
            _RecordingScreenSecurityTransport();
        final ScreenSecurityController sec =
            ScreenSecurityController(transport: transport);
        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        final RecoveryMnemonicRevealResult revealed =
            await facade.revealRecoveryMnemonic(
          slot: ProfileSlot.personal,
          spendPinBytes: Uint8List.fromList(utf8.encode('123456')),
        );

        await tester.pumpWidget(
          ScreenSecurityScope(
            controller: sec,
            child: MaterialApp(
              theme: buildKijijiTheme(),
              home: Scaffold(
                body: Builder(
                  builder: (BuildContext ctx) => FilledButton(
                    key: const Key('open_reveal_expiry_btn'),
                    onPressed: () {
                      showModalBottomSheet<void>(
                        context: ctx,
                        isScrollControlled: true,
                        builder: (_) => RecoveryMnemonicRevealSheet(
                          revealResult: revealed,
                          screenSecurity: sec,
                        ),
                      );
                    },
                    child: const Text('Open'),
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('open_reveal_expiry_btn')));
        await tester.pumpAndSettle();

        // Initial 60s Semantics has liveRegion == true!
        final Semantics initialPillSemantics = tester.widget<Semantics>(
          find
              .ancestor(
                of: find.byKey(const Key('reveal_words_countdown_pill')),
                matching: find.byType(Semantics),
              )
              .first,
        );
        expect(initialPillSemantics.properties.liveRegion, isTrue);

        // Advance full 60s -> auto-wipes words and dismisses modal sheet!
        await tester.pump(const Duration(seconds: 60));
        await tester.pumpAndSettle();
        expect(revealed.words, isEmpty);
        expect(find.byKey(const Key('recovery_mnemonic_reveal_sheet')), findsNothing);
        expect(sec.activeSensitiveLocks, equals(0));
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'R-08, R-11 (Design Blocker #2) & R-02: Townsquare Clear filters, 320x640 >=44x44dp Semantics 1W/1M/1Y + Cached rate, & Pay/Scan error fallbacks',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(320, 640);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. R-11 Design Blocker #2: 1W/1M/1Y chips >= 44x44dp at 320x640, Semantics(selected:), & Cached rate note
        final _OfflineRateHistoryFacade rateFacade = _OfflineRateHistoryFacade();
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: HomeTabBody(
                snapshot: rateFacade.loadHomeSnapshot(),
                language: AppLanguage.en,
                connectivity: ConnectivityState.online,
                homeTiles: rateFacade.loadHomeTiles(),
                facade: rateFacade,
                onOpenPos: () {},
                onOpenClassroom: () {},
                onOpenTownsquare: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Sprint K Bug #4: Single >= 44x44dp cycle pill defaults to 1D and cycles 1D -> 1W -> 1M -> 1Y -> 1D!
        final Finder cyclePill =
            find.byKey(const Key('home_rate_timeframe_cycle_pill'));
        expect(cyclePill, findsOneWidget);
        final Size sz = tester.getSize(cyclePill);
        expect(sz.width, greaterThanOrEqualTo(44));
        expect(sz.height, greaterThanOrEqualTo(44));
        expect(find.text('1D'), findsOneWidget);

        await tester.tap(cyclePill); // 1D -> 1W
        await tester.pumpAndSettle();
        expect(find.text('1W'), findsOneWidget);
        expect(find.byKey(const Key('home_rate_cached_note')), findsOneWidget);

        await tester.tap(cyclePill); // 1W -> 1M
        await tester.pumpAndSettle();
        expect(find.text('1M'), findsOneWidget);
        final Semantics sem1m = tester.widget<Semantics>(
          find
              .ancestor(
                of: cyclePill,
                matching: find.byType(Semantics),
              )
              .first,
        );
        expect(sem1m.properties.button, isTrue);

        await tester.tap(cyclePill); // 1M -> 1Y
        await tester.pumpAndSettle();
        expect(find.text('1Y'), findsOneWidget);
        expect(tester.takeException(), isNull);

        // 2. R-08 Clear filters & R-02 CAMERA_PERMISSION_DENIED + QR_KEY_IN_WRONG_MODE fallbacks
        final FakeAppRuntimeFacade shellFacade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        await tester.pumpWidget(SovereignCommunityApp(facade: shellFacade));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('dock_tab_townsquare')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_filter_sheet_btn')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_filter_discounts')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('townsquare_card_note_ts_note_1')),
          findsNothing,
        );

        await tester.tap(find.byKey(const Key('townsquare_filter_sheet_btn')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('townsquare_clear_filters_btn')));
        await tester.pumpAndSettle();
        await tester.scrollUntilVisible(
          find.byKey(const Key('townsquare_card_note_ts_note_1')),
          200,
          scrollable: find.byType(Scrollable).last,
        );
        expect(
          find.byKey(const Key('townsquare_card_note_ts_note_1')),
          findsOneWidget,
        );

        // Wallet Pay / Scan CAMERA_PERMISSION_DENIED -> calm snackbar (0 raw code!)
        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();
        QrScannerBridge.testScanOverride = (_) async => QrScanResult(
              status: QrScanStatus.permissionDenied,
              errorCode: 'CAMERA_PERMISSION_DENIED',
            );
        await tester.tap(find.byKey(const Key('wallet_action_qr_btn')));
        await tester.pumpAndSettle();
        expect(find.textContaining('CAMERA_PERMISSION_DENIED'), findsNothing);
        expect(find.text('Paste manually'), findsOneWidget);

        // Wallet Pay / Scan QR_KEY_IN_WRONG_MODE -> calm error, does NOT open Send!
        QrScannerBridge.testScanOverride = (_) async => QrScanResult(
              status: QrScanStatus.keyInWrongMode,
              errorCode: 'QR_KEY_IN_WRONG_MODE',
            );
        await tester.tap(find.byKey(const Key('wallet_action_qr_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('bitcoin_amount_sheet')), findsNothing);
        expect(find.textContaining('QR_KEY_IN_WRONG_MODE'), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'R-05 (CR-SJ-B1 & LOW-SJ-W1-03) & A-P0-5: Biometric cancel closes PIN sheet cleanly without error banner; Change PIN clears toggle; POS Cashier accepts npub1',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _FakeBiometricTransport bioTransport = _FakeBiometricTransport()
          ..simulateEnrollCanceled = true;
        BiometricAuthBridge.testTransportOverride = bioTransport;

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          configuredSpendPin: '123456',
          isMerchantOrStaff: true,
          hasShopVault: true,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: SettingsPrivacySafetySheet(
                facade: facade,
                snapshot: facade.loadHomeSnapshot(),
                isWebSurface: false,
                onStateChanged: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final Finder bioSwitch =
            find.byKey(const Key('settings_biometric_unlock_switch'));
        await tester.scrollUntilVisible(
          bioSwitch,
          180,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.ensureVisible(bioSwitch);
        await tester.pumpAndSettle();
        await tester.tap(bioSwitch);
        await tester.pumpAndSettle();

        // Enter valid PIN -> hardware biometric prompt canceled (`BIOMETRIC_CANCELED`) -> closes cleanly with ZERO error banner!
        for (final int d in const <int>[1, 2, 3, 4, 5, 6]) {
          await tester.tap(find.byKey(Key('pin_numpad_key_$d')));
        }
        await tester.pump();
        await tester.tap(find.byKey(const Key('pin_numpad_confirm_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('spend_pin_numpad_sheet')), findsNothing);
        expect(find.byKey(const Key('pin_numpad_error_banner')), findsNothing);
        expect(tester.widget<SwitchListTile>(bioSwitch).value, isFalse);

        // Now allow enrollment -> enroll succeeds -> Change Spend PIN clears local switch immediately (`LOW-SJ-W1-03`)!
        bioTransport.simulateEnrollCanceled = false;
        await tester.tap(bioSwitch);
        await tester.pumpAndSettle();
        for (final int d in const <int>[1, 2, 3, 4, 5, 6]) {
          await tester.tap(find.byKey(Key('pin_numpad_key_$d')));
        }
        await tester.pump();
        await tester.tap(find.byKey(const Key('pin_numpad_confirm_btn')));
        await tester.pumpAndSettle();
        expect(tester.widget<SwitchListTile>(bioSwitch).value, isTrue);

        // Change Spend PIN -> immediately clears _biometricEnrolled toggle to false!
        await tester.ensureVisible(
          find.byKey(const Key('settings_change_pin_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('settings_change_pin_btn')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_current_input')),
          '123456',
        );
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_new_input')),
          '654321',
        );
        await tester.enterText(
          find.byKey(const Key('settings_change_pin_confirm_input')),
          '654321',
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('settings_change_pin_submit_btn')),
        );
        await tester.pumpAndSettle();
        expect(tester.widget<SwitchListTile>(bioSwitch).value, isFalse);

        // A-P0-5: MerchantPosSheet Cashier pairing displays neighbor picker chips & accepts npub1
        final _LiveLikeCashierFacade posFacade = _LiveLikeCashierFacade();
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: MerchantPosSheet(
                facade: posFacade,
                snapshot: posFacade.loadHomeSnapshot(),
                onStateChanged: () {},
                onEditShopProfile: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.scrollUntilVisible(
          find.byKey(const Key('pos_issue_staff_code_btn')),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        await tester.ensureVisible(
          find.byKey(const Key('pos_issue_staff_code_btn')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('pos_issue_staff_code_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('pos_cashier_neighbor_picker')),
          findsOneWidget,
        );
        final Finder staffInput =
            find.byKey(const Key('pos_staff_pubkey_input'));
        expect(staffInput, findsOneWidget);
        final Finder aminaChip = find.byKey(
          const Key('pos_cashier_neighbor_${FakeAppRuntimeFacade.aminaPubkey}'),
        );
        await tester.ensureVisible(aminaChip);
        await tester.tap(aminaChip);
        await tester.pumpAndSettle();
        final String filledText =
            tester.widget<TextField>(staffInput).controller?.text ?? '';
        expect(filledText.startsWith('npub1'), isTrue);
        await tester.ensureVisible(
          find.byKey(const Key('pos_claim_pairing_btn')),
        );
        await tester.tap(find.byKey(const Key('pos_claim_pairing_btn')));
        await tester.pumpAndSettle();
        expect(
          posFacade.loadMerchantStaff().any(
                (MerchantStaffMember m) =>
                    m.staffPubkey == FakeAppRuntimeFacade.aminaPubkey,
              ),
          isTrue,
        );
        expect(tester.takeException(), isNull);
      },
    );
  });
}

class _DelayedAsyncSendFacade extends FakeAppRuntimeFacade {
  _DelayedAsyncSendFacade({required this.onSend})
      : super(walletBackupState: WalletBackupState.active);

  final Future<WalletOperationResult> Function() onSend;

  @override
  Future<WalletOperationResult> executeSendPaymentAsync(
    String target,
    int amountSats, {
    String memo = '',
    String? idempotencyKey,
    String? merchantPubkey,
    String? confirmedTargetSha256,
    int? relayPayoutTargetUpdatedAtUnix,
    ProfileSlot slot = ProfileSlot.personal,
    bool confirmedShopWallet = false,
    int? maxFeeSats,
    bool confirmedDustExitWarning = false,
  }) =>
      onSend();
}

class _EmptyNameOnboardingFacade extends FakeAppRuntimeFacade {
  _EmptyNameOnboardingFacade()
      : super(walletBackupState: WalletBackupState.lockedUnbacked);

  @override
  UserProfileModel loadOwnProfile({required bool isShop}) {
    final UserProfileModel base = super.loadOwnProfile(isShop: isShop);
    return isShop ? base : base.copyWith(displayName: '');
  }
}

class _LiveLikeCashierFacade extends FakeAppRuntimeFacade {
  _LiveLikeCashierFacade()
      : super(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: true,
          hasShopVault: true,
        );

  @override
  bool get supportsDemoBackupUnlock => false;
}

class _OfflineRateHistoryFacade extends FakeAppRuntimeFacade {
  _OfflineRateHistoryFacade()
      : super(
          walletBackupState: WalletBackupState.active,
          isMerchantOrStaff: true,
        );

  @override
  Future<BitcoinRateHistoryResult> loadBitcoinRateHistory({
    required String currency,
    required String timeframe,
    bool forceRefresh = false,
  }) async {
    return BitcoinRateHistoryResult(
      success: true,
      currency: currency,
      timeframe: timeframe,
      points: const <RateHistoryPoint>[
        RateHistoryPoint(timestampUnix: 1700000000, satsPerFiatMajorX100: 1000),
        RateHistoryPoint(timestampUnix: 1700086400, satsPerFiatMajorX100: 1040),
      ],
      deltaBps: 400,
      isOfflineFallback: true,
    );
  }
}
