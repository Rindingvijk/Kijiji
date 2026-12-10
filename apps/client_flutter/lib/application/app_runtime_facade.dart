/// Tier-2 Replaceable Dart Application Facade (`ADR-0002` §4 #1, `QA-P3-02`, `CR-S0-02`).
///
/// Decouples 100% of Tier-3 Flutter Presentation (`lib/presentation/**`) from BOTH
/// Tier-1 Security Guards (`lib/core/security/**`) AND future generated `flutter_rust_bridge` v2
/// `crates/app-runtime` bindings so Presentation has ZERO direct Tier-1 imports (`DAG-03`).

import '../core/security/security_guards.dart';
import 'community_models.dart';

export '../core/security/security_guards.dart'
    show RateFreshnessBand, WalletBackupState, WebAuthMode;
export 'community_models.dart';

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

enum AppTab { home, market, classroom, townsquare, workshop, wallet, settings }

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
    this.communityShortName = 'Kimbo, Ruiru',
    this.cityWeatherCode = 'rainy',
    this.memberDisplayName = 'Grace Wanjiku',
    this.memberNpubShort = 'npub1q8x…9k4m',
    this.completedLessons = 3,
    this.totalLessons = 8,
  });

  final String communityName;
  final String communityShortName;

  /// City-level Zero-GPS weather code sourced strictly from Community Relay (`SEC-P1-002`).
  final String cityWeatherCode;
  final String memberDisplayName;
  final String memberNpubShort;
  final int completedLessons;
  final int totalLessons;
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

  /// Pure integer fiat major estimate for the current wallet balance (null when >24h suppressed).
  int? get balanceFiatMajor {
    if (rateFreshness == RateFreshnessBand.suppressedSatsOnly24h ||
        satsPerFiatMajorX100 <= 0) {
      return null;
    }
    return (balanceSats * 100) ~/ satsPerFiatMajorX100;
  }

  /// Pure integer fiat major estimate for any sats amount (null when >24h suppressed).
  int? fiatMajorForSats(int sats) {
    if (rateFreshness == RateFreshnessBand.suppressedSatsOnly24h ||
        satsPerFiatMajorX100 <= 0) {
      return null;
    }
    return (sats * 100) ~/ satsPerFiatMajorX100;
  }

  double get classroomProgress =>
      totalLessons <= 0 ? 0.0 : (completedLessons / totalLessons).clamp(0.0, 1.0);

  int get classroomProgressPercent => (classroomProgress * 100).round();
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

  /// Interactive Wallet & Sovereign Backup Kit actions routed cleanly via Tier-2 Facade.
  List<WalletActivityItem> loadWalletActivities();
  WalletOperationResult createReceiveInvoice(int amountSats, {String memo = ''});
  WalletOperationResult executeSendPayment(
    String target,
    int amountSats, {
    String memo = '',
  });
  /// Whether one-tap demo backup unlock is permitted (`true` for offline fake only; `false` on live Rust FFI).
  bool get supportsDemoBackupUnlock => false;
  void completeDemoBackupUnlock();

  /// Read/write community feed, market, and classroom projections.
  List<TownsquarePostItem> loadTownsquareFeed({required TownsquareScope scope});
  void zapTownsquarePost(String postId, int sats);
  List<MarketProductItem> loadMarketProducts();
  List<MarketMerchantItem> loadMarketMerchants();
  List<ClassroomTrackItem> loadClassroomTracks();

  /// `OQ-EXP-04` Web Companion Session methods routed cleanly through Tier-2 Application layer.
  void pairWebViaNip46({required String encryptionScheme});
  void connectWebNip07({required bool extensionPresent});
  void lockAndWipeWebSession();
}

/// Deterministic offline fake runtime used in Walking Skeleton, Master-Shell v2 & headless tests.
class FakeAppRuntimeFacade implements AppRuntimeFacade {
  FakeAppRuntimeFacade({
    this.walletBackupState = WalletBackupState.lockedUnbacked,
    this.balanceSats = 124500,
    this.satsPerFiatMajorX100 = 1000, // 10.00 sats per 1 KES => 1,000 sats ≈ 100 KES
    this.rateFetchedAtUnix = 1700000000,
    this.nowUnix = 1700000300,
    this.isMerchantOrStaff = true,
    this.isWebSurface = false,
    this.communityName = 'Bitcoin Babies · Kimbo, Ruiru',
    this.communityShortName = 'Kimbo, Ruiru',
    this.cityWeatherCode = 'rainy',
    this.shopName = 'Mama Grace',
    this.nextEventTitle = '10:00 · Saturday Market · Kimbo Center',
    this.latestNewsTitle = 'Weekly Sats Savings',
    List<WalletActivityItem>? initialActivities,
  })  : _webGuard = WebCompanionSecurityGuard(isWebSurface: isWebSurface),
        _activities = List<WalletActivityItem>.of(
          initialActivities ?? const <WalletActivityItem>[],
        ),
        _communityFeed = List<TownsquarePostItem>.of(_defaultCommunityFeed),
        _internationalFeed =
            List<TownsquarePostItem>.of(_defaultInternationalFeed);

  WalletBackupState walletBackupState;
  int balanceSats;
  int satsPerFiatMajorX100;
  int rateFetchedAtUnix;
  int nowUnix;
  bool isMerchantOrStaff;
  String communityName;
  String communityShortName;
  String cityWeatherCode;
  String shopName;
  String nextEventTitle;
  String latestNewsTitle;

  @override
  final bool isWebSurface;

  final WebCompanionSecurityGuard _webGuard;
  final List<WalletActivityItem> _activities;
  final List<TownsquarePostItem> _communityFeed;
  final List<TownsquarePostItem> _internationalFeed;
  int _txCounter = 1;

  static const List<TownsquarePostItem> _defaultCommunityFeed =
      <TownsquarePostItem>[
    TownsquarePostItem(
      id: 'ts_discount_1',
      kind: TownsquarePostKind.discount,
      authorName: 'Mama Grace',
      authorInitials: 'MG',
      timestampLabel: '12m ago',
      body:
          'Fresh sukuma wiki, mangoes, and unga bundles ready at Kimbo Center stall #4. Pay with Spark sats before 5 PM.',
      repliesCount: 4,
      repostsCount: 7,
      zapsSats: 420,
      discountBadge: '15% OFF · SATS',
      discountCtaLabel: 'Claim Deal',
    ),
    TownsquarePostItem(
      id: 'ts_note_1',
      kind: TownsquarePostKind.note,
      authorName: 'Amina Otieno',
      authorInitials: 'AO',
      timestampLabel: '45m ago',
      body:
          'Rain cleared over Kimbo just in time for the afternoon savings circle. Three new mothers verified their 12-word backups today.',
      repliesCount: 9,
      repostsCount: 5,
      zapsSats: 1250,
      hasPhoto: true,
      photoAssetPath: 'assets/illustrations/market_stall.png',
    ),
    TownsquarePostItem(
      id: 'ts_event_1',
      kind: TownsquarePostKind.event,
      authorName: 'Kimbo Stewards',
      authorInitials: 'KS',
      timestampLabel: '2h ago',
      body:
          'Weekly circular market with live POS onboarding, fresh produce stalls, and offline classroom audio sync.',
      repliesCount: 6,
      repostsCount: 11,
      zapsSats: 840,
      eventDayBadge: 'SAT 14',
      eventTitle: 'Saturday Market · Kimbo Center',
      eventMeta: '10:00 · Saturday Market · Kimbo Center',
    ),
    TownsquarePostItem(
      id: 'ts_article_1',
      kind: TownsquarePostKind.article,
      authorName: 'Educator Faith',
      authorInitials: 'EF',
      timestampLabel: '5h ago',
      body:
          'Practical tips for setting aside small daily sats from household shopping without needing a bank branch.',
      repliesCount: 12,
      repostsCount: 18,
      zapsSats: 2100,
      articleMeta: 'ARTICLE · 4 MIN READ',
      articleHeadline: 'Weekly Sats Savings for Kimbo Families',
      photoAssetPath: 'assets/illustrations/classroom_savings.jpg',
    ),
  ];

  static const List<TownsquarePostItem> _defaultInternationalFeed =
      <TownsquarePostItem>[
    TownsquarePostItem(
      id: 'ts_intl_1',
      kind: TownsquarePostKind.note,
      authorName: 'Circular Economies Network',
      authorInitials: 'CE',
      timestampLabel: '18m ago',
      body:
          'Greeting circular economy builders from Ruiru, Kampala, Dakar, and Karachi sharing open-source classroom guides over NIP-65.',
      repliesCount: 14,
      repostsCount: 22,
      zapsSats: 5400,
      isInternational: true,
    ),
    TownsquarePostItem(
      id: 'ts_intl_2',
      kind: TownsquarePostKind.article,
      authorName: 'Open Bitcoin Educators',
      authorInitials: 'OB',
      timestampLabel: '3h ago',
      body:
          'Swahili, French, and Urdu audio lessons for self-custody backup rehearsals are now mirrored across community relays.',
      repliesCount: 8,
      repostsCount: 15,
      zapsSats: 3200,
      articleMeta: 'ARTICLE · 6 MIN READ',
      articleHeadline: 'Offline-First Audio Curriculum Across 4 Languages',
      photoAssetPath: 'assets/illustrations/classroom_savings.jpg',
      isInternational: true,
    ),
  ];

  @override
  WebAuthMode get webAuthMode => _webGuard.authMode;

  @override
  HomeSnapshot loadHomeSnapshot() => HomeSnapshot(
        communityName: communityName,
        communityShortName: communityShortName,
        cityWeatherCode: cityWeatherCode,
        walletBackupState: walletBackupState,
        balanceSats: balanceSats,
        fiatCurrency: 'KES',
        satsPerFiatMajorX100: satsPerFiatMajorX100,
        rateFetchedAtUnix: rateFetchedAtUnix,
        nowUnix: nowUnix,
        isMerchantOrStaff: isMerchantOrStaff,
        shopName: shopName,
        nextEventTitle: nextEventTitle,
        latestNewsTitle: latestNewsTitle,
      );

  @override
  List<DirectoryCard7Fields> loadPublicDirectory() =>
      const <DirectoryCard7Fields>[
        DirectoryCard7Fields(
          name: 'Bitcoin Babies · Kimbo, Ruiru',
          welcomeSummary:
              'Daily sats for mothers, fresh produce, tailoring & solar savings.',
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
  List<WalletActivityItem> loadWalletActivities() =>
      List<WalletActivityItem>.unmodifiable(_activities);

  @override
  WalletOperationResult createReceiveInvoice(
    int amountSats, {
    String memo = '',
  }) {
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return WalletOperationResult(
        success: false,
        errorCode: blockCode,
        message: 'Complete Sovereign Backup Kit before receiving sats.',
      );
    }
    if (amountSats <= 0) {
      return const WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter a positive sats amount.',
      );
    }
    final int seq = _txCounter++;
    final String invoice =
        'lnbc${amountSats}0n1psparkkimbo${seq.toString().padLeft(4, '0')}';
    balanceSats += amountSats;
    _activities.insert(
      0,
      WalletActivityItem(
        id: 'rx_$seq',
        title: memo.trim().isEmpty ? 'Spark Receive' : memo.trim(),
        counterparty: 'Kimbo Spark Peer',
        amountSats: amountSats,
        timestampLabel: 'Just now',
        isIncoming: true,
      ),
    );
    return WalletOperationResult(
      success: true,
      invoiceOrReceipt: invoice,
      message: 'Received ${formatGroupedInt(amountSats)} sats via Spark',
    );
  }

  @override
  WalletOperationResult executeSendPayment(
    String target,
    int amountSats, {
    String memo = '',
  }) {
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return WalletOperationResult(
        success: false,
        errorCode: blockCode,
        message: 'Complete Sovereign Backup Kit before sending sats.',
      );
    }
    final String cleanTarget = target.trim();
    if (cleanTarget.isEmpty) {
      return const WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter a neighbor or merchant recipient.',
      );
    }
    if (amountSats <= 0) {
      return const WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter a positive sats amount.',
      );
    }
    if (amountSats > balanceSats) {
      return const WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INSUFFICIENT_BALANCE',
        message: 'Insufficient sats balance.',
      );
    }
    final int seq = _txCounter++;
    balanceSats -= amountSats;
    _activities.insert(
      0,
      WalletActivityItem(
        id: 'tx_$seq',
        title: memo.trim().isEmpty ? 'Paid $cleanTarget' : memo.trim(),
        counterparty: cleanTarget,
        amountSats: amountSats,
        timestampLabel: 'Just now',
        isIncoming: false,
      ),
    );
    return WalletOperationResult(
      success: true,
      invoiceOrReceipt: 'spark_receipt_${seq.toString().padLeft(4, '0')}',
      message: 'Sent ${formatGroupedInt(amountSats)} sats to $cleanTarget',
    );
  }

  @override
  bool get supportsDemoBackupUnlock => true;

  @override
  void completeDemoBackupUnlock() {
    walletBackupState = WalletBackupState.active;
  }

  @override
  List<TownsquarePostItem> loadTownsquareFeed({
    required TownsquareScope scope,
  }) {
    switch (scope) {
      case TownsquareScope.community:
        return List<TownsquarePostItem>.unmodifiable(_communityFeed);
      case TownsquareScope.international:
        return List<TownsquarePostItem>.unmodifiable(_internationalFeed);
      case TownsquareScope.dms:
        return const <TownsquarePostItem>[];
    }
  }

  @override
  void zapTownsquarePost(String postId, int sats) {
    if (sats <= 0) return;
    for (int i = 0; i < _communityFeed.length; i++) {
      if (_communityFeed[i].id == postId) {
        _communityFeed[i] = _communityFeed[i].copyWith(
          zapsSats: _communityFeed[i].zapsSats + sats,
        );
        return;
      }
    }
    for (int i = 0; i < _internationalFeed.length; i++) {
      if (_internationalFeed[i].id == postId) {
        _internationalFeed[i] = _internationalFeed[i].copyWith(
          zapsSats: _internationalFeed[i].zapsSats + sats,
        );
        return;
      }
    }
  }

  @override
  List<MarketProductItem> loadMarketProducts() => const <MarketProductItem>[
        MarketProductItem(
          id: 'prod_1',
          name: 'Fresh Produce Basket (Sukuma & Mangoes)',
          merchantName: 'Mama Grace',
          priceSats: 2500,
          category: 'Produce',
          discountTag: '15% OFF · SATS',
        ),
        MarketProductItem(
          id: 'prod_2',
          name: 'Organic Maize Flour (2 kg Unga)',
          merchantName: 'Ruiru Grain Mill',
          priceSats: 1800,
          category: 'Pantry',
        ),
        MarketProductItem(
          id: 'prod_3',
          name: 'Handwoven Baby Carrier Wrap',
          merchantName: 'Kimbo Tailors Collective',
          priceSats: 12000,
          category: 'Craft',
          discountTag: '10% OFF · SATS',
        ),
      ];

  @override
  List<MarketMerchantItem> loadMarketMerchants() => const <MarketMerchantItem>[
        MarketMerchantItem(
          id: 'merch_1',
          name: 'Mama Grace',
          specialty: 'Fresh Vegetables, Fruits & Daily Groceries',
          neighborhood: 'Kimbo Center · Stall #4',
          acceptsSpark: true,
          verified: true,
        ),
        MarketMerchantItem(
          id: 'merch_2',
          name: 'Ruiru Grain Mill',
          specialty: 'Stone-Ground Unga, Beans & Millet',
          neighborhood: 'Kimbo Market Road',
          acceptsSpark: true,
          verified: true,
        ),
        MarketMerchantItem(
          id: 'merch_3',
          name: 'Kimbo Tailors Collective',
          specialty: 'School Uniforms, Baby Wraps & Repairs',
          neighborhood: 'Ruiru Bypass Annex',
          acceptsSpark: true,
          verified: true,
        ),
      ];

  @override
  List<ClassroomTrackItem> loadClassroomTracks() => const <ClassroomTrackItem>[
        ClassroomTrackItem(
          id: 'lesson_1',
          title: 'Lesson 1 · Why Sats Stay Yours',
          summary: 'Self-custody fundamentals for mothers & household savers.',
          durationLabel: '6 min audio',
          formatLabel: 'Offline Audio + PDF',
          statusLabel: 'Completed',
          isCompleted: true,
          isDripLocked: false,
        ),
        ClassroomTrackItem(
          id: 'lesson_2',
          title: 'Lesson 2 · Guarding Your 12 Words',
          summary: 'Paper backup rehearsal and zero-screenshot safety habits.',
          durationLabel: '8 min audio',
          formatLabel: 'Offline Quiz',
          statusLabel: 'Completed',
          isCompleted: true,
          isDripLocked: false,
        ),
        ClassroomTrackItem(
          id: 'lesson_3',
          title: 'Lesson 3 · Paying Merchants with Spark',
          summary: 'Instant QR scans, checking sats amounts, and receipts.',
          durationLabel: '7 min audio',
          formatLabel: 'Offline Audio + PDF',
          statusLabel: 'Completed',
          isCompleted: true,
          isDripLocked: false,
        ),
        ClassroomTrackItem(
          id: 'lesson_4',
          title: 'Lesson 4 · Weekly Sats Savings Plan',
          summary: 'Building an emergency household reserve week by week.',
          durationLabel: '10 min audio',
          formatLabel: 'In Progress',
          statusLabel: 'In Progress',
          isCompleted: false,
          isDripLocked: false,
        ),
        ClassroomTrackItem(
          id: 'lesson_5',
          title: 'Lesson 5 · Merchant Till & Staff Delegation',
          summary: 'Setting cashier-only permissions without exposing seeds.',
          durationLabel: '9 min audio',
          formatLabel: 'Week 2 Drip',
          statusLabel: 'Drip · Week 2',
          isCompleted: false,
          isDripLocked: true,
        ),
      ];

  @override
  void pairWebViaNip46({required String encryptionScheme}) =>
      _webGuard.pairViaNip46(encryptionScheme: encryptionScheme);

  @override
  void connectWebNip07({required bool extensionPresent}) =>
      _webGuard.connectNip07(extensionPresent: extensionPresent);

  @override
  void lockAndWipeWebSession() => _webGuard.lockAndWipeWebSession();
}
