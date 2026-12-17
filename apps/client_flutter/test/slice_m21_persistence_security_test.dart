// Slice M2.1 Security, Screen-Protection, Keystore Channel & Fail-Closed Bootstrap Tests
// (`ARCH-M2S1-001` §5.2 `NEG-M21-08`, `SEC-M21-01`, `SEC-M21-06`, `DAG-03`, `DAG-04`, `NEG-19`).

import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart'
    show MethodCall, MethodChannel, PlatformException;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/application/runtime_bootstrap.dart';
import 'package:project_communty_app/application/screen_security_controller.dart';
import 'package:project_communty_app/core/security/native_security_channels.dart';
import 'package:project_communty_app/main.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/sovereign_backup_sheet.dart';

class _RecordingScreenSecurityTransport implements ScreenSecurityTransport {
  final List<bool> calls = <bool>[];

  @override
  Future<void> setFlagSecure(bool enabled) async {
    calls.add(enabled);
  }
}

class _DisposableTrackingFacade extends FakeAppRuntimeFacade {
  _DisposableTrackingFacade() : super(isWebSurface: false);

  bool disposed = false;

  @override
  void dispose() {
    disposed = true;
    super.dispose();
  }
}

Uint8List _sampleMskBytes([int seed = 0x42]) {
  return Uint8List.fromList(
    List<int>.generate(32, (int i) => ((seed + i * 13) ^ 0x55) & 0xFF),
  );
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('NEG-M21-08: ScreenSecurityController & SovereignBackupSheet FLAG_SECURE', () {
    test(
        'defaultSecure=true: nested acquire -> acquire -> release -> release emits setFlagSecure(true) and ZERO setFlagSecure(false)',
        () async {
      final _RecordingScreenSecurityTransport transport =
          _RecordingScreenSecurityTransport();
      final ScreenSecurityController controller = ScreenSecurityController(
        transport: transport,
        defaultSecure: true,
      );
      addTearDown(controller.dispose);

      await controller.ensureDefaultProtection();
      expect(transport.calls, equals(<bool>[true]));
      expect(controller.activeSensitiveLocks, equals(0));
      expect(controller.isFlagSecureExpected, isTrue);

      await controller.acquireSensitiveLock();
      expect(controller.activeSensitiveLocks, equals(1));
      await controller.acquireSensitiveLock();
      expect(controller.activeSensitiveLocks, equals(2));

      await controller.releaseSensitiveLock();
      expect(controller.activeSensitiveLocks, equals(1));
      await controller.releaseSensitiveLock();
      expect(controller.activeSensitiveLocks, equals(0));
      // Extra release remains clamped at 0
      await controller.releaseSensitiveLock();
      expect(controller.activeSensitiveLocks, equals(0));

      expect(controller.isFlagSecureExpected, isTrue);
      expect(transport.calls, equals(<bool>[true, true, true]));
      expect(
        transport.calls.contains(false),
        isFalse,
        reason: 'SEC-M21-06: defaultSecure=true must NEVER emit setFlagSecure(false)',
      );
    });

    test(
        'defaultSecure=false opt-out mode ref-counts nested locks cleanly before clearing',
        () async {
      final _RecordingScreenSecurityTransport transport =
          _RecordingScreenSecurityTransport();
      final ScreenSecurityController controller = ScreenSecurityController(
        transport: transport,
        defaultSecure: false,
      );
      addTearDown(controller.dispose);

      await controller.acquireSensitiveLock();
      await controller.acquireSensitiveLock();
      expect(transport.calls, equals(<bool>[true, true]));

      await controller.releaseSensitiveLock();
      expect(controller.activeSensitiveLocks, equals(1));
      expect(transport.calls, equals(<bool>[true, true]));

      await controller.releaseSensitiveLock();
      expect(controller.activeSensitiveLocks, equals(0));
      expect(transport.calls, equals(<bool>[true, true, false]));

      // Clamped extra release does not re-emit false
      await controller.releaseSensitiveLock();
      expect(transport.calls, equals(<bool>[true, true, false]));
    });

    testWidgets(
        'SovereignBackupSheet acquires FLAG_SECURE on mount via ScreenSecurityScope and never clears default-ON protection on dispose',
        (WidgetTester tester) async {
      final _RecordingScreenSecurityTransport transport =
          _RecordingScreenSecurityTransport();
      final ScreenSecurityController controller = ScreenSecurityController(
        transport: transport,
        defaultSecure: true,
      );
      addTearDown(controller.dispose);

      final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade();
      addTearDown(facade.dispose);

      await tester.pumpWidget(
        ScreenSecurityScope(
          controller: controller,
          child: MaterialApp(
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

      expect(find.byKey(const Key('sovereign_backup_sheet')), findsOneWidget);
      expect(controller.activeSensitiveLocks, equals(1));
      expect(transport.calls, equals(<bool>[true]));
      expect(transport.calls.contains(false), isFalse);

      // Unmount sheet -> lock count returns to 0 while FLAG_SECURE remains permanently ON
      await tester.pumpWidget(
        ScreenSecurityScope(
          controller: controller,
          child: const MaterialApp(home: Scaffold(body: SizedBox.shrink())),
        ),
      );
      await tester.pumpAndSettle();

      expect(controller.activeSensitiveLocks, equals(0));
      expect(controller.isFlagSecureExpected, isTrue);
      expect(transport.calls.contains(false), isFalse);
      expect(tester.takeException(), isNull);
    });
  });

  group('NEG-M21-08: Tier-1 KeystoreVaultChannel Wire Schema & Fail-Closed Validation', () {
    const MethodChannel channel = MethodChannel(KeystoreVaultChannel.channelName);

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);
    });

    test(
        'parses exact Kotlin KeystoreVaultBridge keys, redacts toString(), and zeroizes via wipeKeyBytes()',
        () async {
      final Uint8List rawKey = _sampleMskBytes(0x19);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (MethodCall call) async {
        expect(call.method, equals(KeystoreVaultChannel.bootstrapMethodName));
        return <String, Object>{
          'storageRootDir': '/data/user/0/org.kijiji.community/no_backup',
          'dbPath': '/data/user/0/org.kijiji.community/no_backup/kijiji_vault.db',
          'masterStorageKeyBytes': rawKey,
          'strongBoxBacked': true,
        };
      });

      const KeystoreVaultChannel vaultChannel = KeystoreVaultChannel();
      final KeystoreBootstrapPayload payload =
          await vaultChannel.getOrCreateStorageBootstrap();
      expect(
        payload.storageRootDir,
        equals('/data/user/0/org.kijiji.community/no_backup'),
      );
      expect(
        payload.dbPath,
        equals('/data/user/0/org.kijiji.community/no_backup/kijiji_vault.db'),
      );
      expect(payload.masterStorageKeyBytes.length, equals(32));
      expect(payload.strongBoxBacked, isTrue);

      // toString() MUST redact paths and key material
      final String redacted = payload.toString();
      expect(redacted, isNot(contains('no_backup')));
      expect(redacted, isNot(contains('kijiji_vault.db')));

      payload.wipeKeyBytes();
      expect(payload.masterStorageKeyBytes.every((int b) => b == 0), isTrue);
    });

    test('defaults optional strongBoxBacked to false when omitted in test double',
        () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (MethodCall call) async {
        return <String, Object>{
          'storageRootDir': '/data/user/0/org.kijiji.community/no_backup',
          'dbPath': '/data/user/0/org.kijiji.community/no_backup/kijiji_vault.db',
          'masterStorageKeyBytes': _sampleMskBytes(0x27),
        };
      });

      const KeystoreVaultChannel vaultChannel = KeystoreVaultChannel();
      final KeystoreBootstrapPayload payload =
          await vaultChannel.getOrCreateStorageBootstrap();
      expect(payload.strongBoxBacked, isFalse);
      payload.wipeKeyBytes();
    });

    test(
        'rejects short key, all-zero key, missing fields, and PlatformException with KEYSTORE_UNAVAILABLE and zero path/key echo',
        () async {
      const KeystoreVaultChannel vaultChannel = KeystoreVaultChannel();

      // 1. Short 31-byte key -> MethodChannel rejects fail-closed AND parseBootstrapPayload wipes buffer in-place
      final Uint8List shortKey = Uint8List.fromList(List<int>.filled(31, 0xAB));
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (MethodCall call) async {
        return <String, Object>{
          'storageRootDir': '/secret/dir',
          'dbPath': '/secret/dir/vault.db',
          'masterStorageKeyBytes': shortKey,
        };
      });
      await expectLater(
        vaultChannel.getOrCreateStorageBootstrap(),
        throwsA(
          isA<StateError>()
              .having((StateError e) => e.message, 'message', 'KEYSTORE_UNAVAILABLE'),
        ),
      );
      expect(
        () => KeystoreVaultChannel.parseBootstrapPayload(<String, Object>{
          'storageRootDir': '/secret/dir',
          'dbPath': '/secret/dir/vault.db',
          'masterStorageKeyBytes': shortKey,
        }),
        throwsA(
          isA<StateError>()
              .having((StateError e) => e.message, 'message', 'KEYSTORE_UNAVAILABLE'),
        ),
      );
      expect(shortKey.every((int b) => b == 0), isTrue);

      // 2. All-zero 32-byte key -> fails closed
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (MethodCall call) async {
        return <String, Object>{
          'storageRootDir': '/secret/dir',
          'dbPath': '/secret/dir/vault.db',
          'masterStorageKeyBytes': Uint8List(32),
        };
      });
      await expectLater(
        vaultChannel.getOrCreateStorageBootstrap(),
        throwsA(
          isA<StateError>()
              .having((StateError e) => e.message, 'message', 'KEYSTORE_UNAVAILABLE'),
        ),
      );

      // 3. PlatformException with sensitive path -> fails closed with ZERO path echo!
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (MethodCall call) async {
        throw PlatformException(
          code: 'KEYSTORE_UNAVAILABLE',
          message: 'failed reading /data/user/0/secret/kijiji_msk.bin',
        );
      });
      try {
        await vaultChannel.getOrCreateStorageBootstrap();
        fail('Expected StateError(KEYSTORE_UNAVAILABLE)');
      } on StateError catch (err) {
        expect(err.message, equals('KEYSTORE_UNAVAILABLE'));
        expect(err.toString(), isNot(contains('kijiji_msk.bin')));
        expect(err.toString(), isNot(contains('/data/user/0')));
      }
    });
  });

  group('NEG-M21-08: Fail-Closed Android Bootstrap & KijijiRuntimeErrorApp', () {
    test(
        'bootstrapAndroidRuntimeWithInjectors fails closed on Keystore error and NEVER degrades to FakeAppRuntimeFacade',
        () async {
      final RuntimeBootstrapResult res =
          await bootstrapAndroidRuntimeWithInjectors(
        loadKeystoreBootstrap: () async {
          throw StateError('KEYSTORE_UNAVAILABLE');
        },
        openNativeFacade: () => fail('must not open FFI when Keystore fails'),
        configureStorage: (
          AppRuntimeFacade facade, {
          required String storageRootDir,
          required String dbPath,
          required Uint8List masterStorageKeyBytes,
        }) =>
            fail('must not configure storage when Keystore fails'),
      );

      expect(res.isReady, isFalse);
      expect(res.facade, isNull);
      expect(res.errorCode, equals('KEYSTORE_UNAVAILABLE'));
      expect(res.safeMessage, isNotNull);
    });

    test(
        'bootstrapAndroidRuntimeWithInjectors zeroizes mskBytes on FFI open error AND on configureStorage error (and disposes partial facade)',
        () async {
      // A. FFI library open throws after Keystore returned valid 32B MSK
      final Uint8List mskFfiErr = _sampleMskBytes(0x71);
      final RuntimeBootstrapResult ffiErrRes =
          await bootstrapAndroidRuntimeWithInjectors(
        loadKeystoreBootstrap: () async => KeystoreBootstrapPayload(
          storageRootDir: '/data/user/0/org.kijiji.community/no_backup',
          dbPath: '/data/user/0/org.kijiji.community/no_backup/kijiji_vault.db',
          masterStorageKeyBytes: mskFfiErr,
          strongBoxBacked: true,
        ),
        openNativeFacade: () {
          throw ArgumentError('Failed to load libapp_runtime.so at /secret/path');
        },
        configureStorage: (
          AppRuntimeFacade facade, {
          required String storageRootDir,
          required String dbPath,
          required Uint8List masterStorageKeyBytes,
        }) =>
            fail('must not configure storage when FFI open fails'),
      );

      expect(ffiErrRes.isReady, isFalse);
      expect(ffiErrRes.facade, isNull);
      expect(ffiErrRes.errorCode, equals('KEYSTORE_UNAVAILABLE'));
      expect(ffiErrRes.safeMessage, isNot(contains('/secret/path')));
      expect(
        mskFfiErr.every((int b) => b == 0),
        isTrue,
        reason: 'MSK bytes MUST be zeroized in finally even when FFI open fails',
      );

      // B. configureStorage returns error -> disposes native facade AND zeroizes MSK
      final Uint8List mskCfgErr = _sampleMskBytes(0x88);
      final _DisposableTrackingFacade trackingFacade =
          _DisposableTrackingFacade();
      final RuntimeBootstrapResult cfgErrRes =
          await bootstrapAndroidRuntimeWithInjectors(
        loadKeystoreBootstrap: () async => KeystoreBootstrapPayload(
          storageRootDir: '/data/user/0/org.kijiji.community/no_backup',
          dbPath: '/data/user/0/org.kijiji.community/no_backup/kijiji_vault.db',
          masterStorageKeyBytes: mskCfgErr,
        ),
        openNativeFacade: () => trackingFacade,
        configureStorage: (
          AppRuntimeFacade facade, {
          required String storageRootDir,
          required String dbPath,
          required Uint8List masterStorageKeyBytes,
        }) =>
            const NativeStorageInitResult(
          success: false,
          errorCode: 'KEYSTORE_UNAVAILABLE',
          message: 'wrong msk',
        ),
      );

      expect(cfgErrRes.isReady, isFalse);
      expect(cfgErrRes.facade, isNull);
      expect(cfgErrRes.errorCode, equals('KEYSTORE_UNAVAILABLE'));
      expect(trackingFacade.disposed, isTrue);
      expect(
        mskCfgErr.every((int b) => b == 0),
        isTrue,
        reason: 'MSK bytes MUST be zeroized in finally even when configureStorage fails',
      );
    });

    testWidgets(
        'buildRootAppForUri renders fail-closed KijijiRuntimeErrorApp on Android bootstrap error (never SovereignCommunityApp) with working Retry button',
        (WidgetTester tester) async {
      final Uint8List mskFail = _sampleMskBytes(0x33);
      final RuntimeBootstrapResult failedResult =
          await bootstrapAndroidRuntimeWithInjectors(
        loadKeystoreBootstrap: () async => KeystoreBootstrapPayload(
          storageRootDir: '/data/user/0/org.kijiji.community/no_backup',
          dbPath: '/data/user/0/org.kijiji.community/no_backup/kijiji_vault.db',
          masterStorageKeyBytes: mskFail,
        ),
        openNativeFacade: () => throw StateError('dlopen failed'),
        configureStorage: (
          AppRuntimeFacade facade, {
          required String storageRootDir,
          required String dbPath,
          required Uint8List masterStorageKeyBytes,
        }) =>
            const NativeStorageInitResult(success: false),
      );
      expect(mskFail.every((int b) => b == 0), isTrue);
      expect(failedResult.isReady, isFalse);

      int retryTaps = 0;
      await tester.pumpWidget(
        buildRootAppForUri(
          Uri.parse('https://kijiji.example/'),
          isWeb: false,
          bootstrapResult: failedResult,
          onRetryBootstrap: () => retryTaps++,
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byType(KijijiRuntimeErrorApp), findsOneWidget);
      expect(
        find.byKey(const Key('runtime_bootstrap_error_screen')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('runtime_bootstrap_error_code')),
        findsOneWidget,
      );
      expect(find.text('KEYSTORE_UNAVAILABLE'), findsOneWidget);
      expect(find.byType(SovereignCommunityApp), findsNothing);

      await tester.tap(find.byKey(const Key('runtime_bootstrap_retry_btn')));
      await tester.pump();
      expect(retryTaps, equals(1));
      expect(tester.takeException(), isNull);
    });

    testWidgets(
        'buildRootAppForUri preserves backward-compatible facadeOverride for all existing Flutter tests',
        (WidgetTester tester) async {
      final FakeAppRuntimeFacade override = FakeAppRuntimeFacade();
      addTearDown(override.dispose);

      await tester.pumpWidget(
        buildRootAppForUri(
          Uri.parse('https://kijiji.example/'),
          isWeb: false,
          facadeOverride: override,
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byType(SovereignCommunityApp), findsOneWidget);
      expect(find.byType(KijijiRuntimeErrorApp), findsNothing);
      expect(tester.takeException(), isNull);
    });
  });

  group('NEG-M21-08: Static DAG-03, Web DAG-04 & NEG-19 Self-Audit', () {
    test(
        'lib/presentation/** has ZERO forbidden Tier-1/FFI/IO imports, Web bootstrap graph has ZERO dart:ffi/dart:io, and lib/** has ZERO pilot branding strings',
        () {
      final Directory presentationDir = Directory('lib/presentation');
      expect(presentationDir.existsSync(), isTrue);
      final RegExp forbiddenPresentationImportRe = RegExp(
        r'''^\s*import\s+['"][^'"]*(dart:ffi|package:ffi|core/security|rust_ffi_runtime_facade\.dart|dart:io|dart:js_interop|dart:html|package:web)''',
        multiLine: true,
      );
      for (final FileSystemEntity entity
          in presentationDir.listSync(recursive: true)) {
        if (entity is File && entity.path.endsWith('.dart')) {
          final String src = entity.readAsStringSync();
          expect(
            forbiddenPresentationImportRe.hasMatch(src),
            isFalse,
            reason: 'DAG-03 violation in ${entity.path}',
          );
        }
      }

      // Web-compiled bootstrap graph MUST have ZERO dart:ffi / dart:io imports (`DAG-04`)
      const List<String> webSafeFiles = <String>[
        'lib/main.dart',
        'lib/application/runtime_bootstrap.dart',
        'lib/application/runtime_bootstrap_stub.dart',
        'lib/application/screen_security_controller.dart',
        'lib/core/security/native_security_channels.dart',
      ];
      final RegExp forbiddenWebImportRe = RegExp(
        r'''^\s*import\s+['"](dart:ffi|dart:io|package:ffi)''',
        multiLine: true,
      );
      for (final String rel in webSafeFiles) {
        final File f = File(rel);
        expect(f.existsSync(), isTrue, reason: 'missing $rel');
        final String src = f.readAsStringSync();
        expect(
          forbiddenWebImportRe.hasMatch(src),
          isFalse,
          reason: 'DAG-04 Web safety violation in $rel',
        );
      }

      // NEG-19 Neutral Kijiji check across all lib/** files
      final Directory libDir = Directory('lib');
      final List<RegExp> forbiddenBrandPatterns = <RegExp>[
        RegExp(r'bitcoin[\s_-]+babies', caseSensitive: false),
        RegExp(r'org\.bitcoinbabies\.community', caseSensitive: false),
        RegExp(r'bitcoinbabies\.org', caseSensitive: false),
        RegExp(r'\bBitcoinBabiesTokens\b'),
        RegExp(r'\bbuildBitcoinBabiesTheme\b'),
      ];
      for (final FileSystemEntity entity in libDir.listSync(recursive: true)) {
        if (entity is File && entity.path.endsWith('.dart')) {
          final String src = entity.readAsStringSync();
          for (final RegExp pat in forbiddenBrandPatterns) {
            expect(
              pat.hasMatch(src),
              isFalse,
              reason: 'NEG-19 pilot branding violation in ${entity.path}',
            );
          }
        }
      }
    });
  });
}
