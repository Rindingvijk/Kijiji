/// Tier-2 Replaceable Dart Application Facade (`ADR-0002` §4 #1, `QA-P3-02`, `CR-S0-02`).
///
/// Decouples 100% of Tier-3 Flutter Presentation (`lib/presentation/**`) from BOTH
/// Tier-1 Security Guards (`lib/core/security/**`) AND future generated `flutter_rust_bridge` v2
/// `crates/app-runtime` bindings so Presentation has ZERO direct Tier-1 imports (`DAG-03`).

import '../core/security/security_guards.dart';

export '../core/security/security_guards.dart'
    show RateFreshnessBand, WalletBackupState, WebAuthMode;

enum ViewState {
  normal,
  loading,
  empty,
  error,
  permissionDenied,
  rateLimited,
  pendingVerification,
}

enum ConnectivityState { online, degraded, offline }

enum AppTab { home, market, classroom, townsquare, wallet, settings }

enum TownsquareScope { community, international, dms }

class HomeSnapshot {
  const HomeSnapshot({
    required this.communityName,
    required this.walletBackupState,
    required this.balanceSats,
    required this.fiatCurrency,
    required this.satsPerFiatMajorX100,
    required this.rateFetchedAtUnix,
    required this.nowUnix,
    required this.isMerchantOrStaff,
    required this.shopName,
    required this.nextEventTitle,
    required this.latestNewsTitle,
  });

  final String communityName;
  final WalletBackupState walletBackupState;
  final int balanceSats;
  final String fiatCurrency;
  /// Fixed-point integer: `sats per 1.00 fiat major unit * 100` (zero floating-point drift).
  final int satsPerFiatMajorX100;
  final int rateFetchedAtUnix;
  final int nowUnix;
  final bool isMerchantOrStaff;
  final String shopName;
  final String nextEventTitle;
  final String latestNewsTitle;

  RateFreshnessBand get rateFreshness => classifyRateFreshness(
        fetchedAtUnix: rateFetchedAtUnix,
        nowUnix: nowUnix,
      );

  bool get isWalletUnlocked =>
      WalletActivationGuard.canReceiveOrSend(walletBackupState);

  /// Pure integer fiat major estimate for 1,000 sats (returns null when >24h suppressed).
  int? get fiatMajorFor1000Sats {
    if (rateFreshness == RateFreshnessBand.suppressedSatsOnly24h ||
        satsPerFiatMajorX100 <= 0) {
      return null;
    }
    return (1000 * 100) ~/ satsPerFiatMajorX100;
  }
}

class DirectoryCard7Fields {
  const DirectoryCard7Fields({
    required this.name,
    required this.welcomeSummary,
    required this.approxMemberCount,
    required this.verifiedMerchantCount,
    required this.supportedLanguages,
    required this.localCurrency,
    this.hasPublicClassroomPreview = false,
  });

  final String name;
  final String welcomeSummary;
  final int approxMemberCount;
  final int verifiedMerchantCount;
  final List<String> supportedLanguages;
  final String localCurrency;
  final bool hasPublicClassroomPreview;
}

/// Replaceable abstract facade backed by `crates/app-runtime` in production and
/// `FakeAppRuntimeFacade` in offline headless `flutter test`.
abstract class AppRuntimeFacade {
  bool get isWebSurface;
  WebAuthMode get webAuthMode;

  HomeSnapshot loadHomeSnapshot();
  List<DirectoryCard7Fields> loadPublicDirectory();
  String? tryRequestReceiveInvoice(int amountSats);
  String? tryRequestSendPayment(String target, int amountSats);
  String formatL1AddressChunks(String address);

  /// `OQ-EXP-04` Web Companion Session methods routed cleanly through Tier-2 Application layer.
  void pairWebViaNip46({required String encryptionScheme});
  void connectWebNip07({required bool extensionPresent});
  void lockAndWipeWebSession();
}

/// Deterministic offline fake runtime used in Slice 0 Walking Skeleton & headless tests.
class FakeAppRuntimeFacade implements AppRuntimeFacade {
  FakeAppRuntimeFacade({
    this.walletBackupState = WalletBackupState.lockedUnbacked,
    this.balanceSats = 124500,
    this.satsPerFiatMajorX100 = 1000, // 10.00 sats per 1 KES => 1,000 sats ≈ 100 KES
    this.rateFetchedAtUnix = 1700000000,
    this.nowUnix = 1700000300,
    this.isMerchantOrStaff = true,
    this.isWebSurface = false,
  }) : _webGuard = WebCompanionSecurityGuard(isWebSurface: isWebSurface);

  WalletBackupState walletBackupState;
  int balanceSats;
  int satsPerFiatMajorX100;
  int rateFetchedAtUnix;
  int nowUnix;
  bool isMerchantOrStaff;

  @override
  final bool isWebSurface;

  final WebCompanionSecurityGuard _webGuard;

  @override
  WebAuthMode get webAuthMode => _webGuard.authMode;

  @override
  HomeSnapshot loadHomeSnapshot() => HomeSnapshot(
        communityName: 'Kibera Neighbors Circular Economy',
        walletBackupState: walletBackupState,
        balanceSats: balanceSats,
        fiatCurrency: 'KES',
        satsPerFiatMajorX100: satsPerFiatMajorX100,
        rateFetchedAtUnix: rateFetchedAtUnix,
        nowUnix: nowUnix,
        isMerchantOrStaff: isMerchantOrStaff,
        shopName: 'Mama Grace Groceries',
        nextEventTitle: 'Saturday Sats Market Meetup',
        latestNewsTitle: 'New Swahili Backup Guide Live',
      );

  @override
  List<DirectoryCard7Fields> loadPublicDirectory() =>
      const <DirectoryCard7Fields>[
        DirectoryCard7Fields(
          name: 'Kibera Neighbors Circular Economy',
          welcomeSummary:
              'Daily sats for fresh produce, tailoring & solar savings.',
          approxMemberCount: 420,
          verifiedMerchantCount: 34,
          supportedLanguages: <String>['en', 'sw'],
          localCurrency: 'KES',
          hasPublicClassroomPreview: true,
        ),
        DirectoryCard7Fields(
          name: 'Karachi Makers Circle',
          welcomeSummary:
              'Artisans, repair shops & neighborhood Bitcoin circular trade.',
          approxMemberCount: 280,
          verifiedMerchantCount: 21,
          supportedLanguages: <String>['en', 'ur'],
          localCurrency: 'PKR',
          hasPublicClassroomPreview: true,
        ),
      ];

  @override
  String? tryRequestReceiveInvoice(int amountSats) =>
      WalletActivationGuard.blockReasonCode(walletBackupState);

  @override
  String? tryRequestSendPayment(String target, int amountSats) =>
      WalletActivationGuard.blockReasonCode(walletBackupState);

  @override
  String formatL1AddressChunks(String address) =>
      formatChunkedL1Address(address);

  @override
  void pairWebViaNip46({required String encryptionScheme}) =>
      _webGuard.pairViaNip46(encryptionScheme: encryptionScheme);

  @override
  void connectWebNip07({required bool extensionPresent}) =>
      _webGuard.connectNip07(extensionPresent: extensionPresent);

  @override
  void lockAndWipeWebSession() => _webGuard.lockAndWipeWebSession();
}
