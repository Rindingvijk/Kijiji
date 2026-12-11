/// Tier-2 Replaceable Dart Application Facade (`ADR-0002` §4 #1, `QA-P3-02`, `CR-S0-02`).
///
/// Decouples 100% of Tier-3 Flutter Presentation (`lib/presentation/**`) from BOTH
/// Tier-1 Security Guards (`lib/core/security/**`) AND live Rust `cdylib` (`crates/app-runtime`)
/// bindings so Presentation has ZERO direct Tier-1 imports (`DAG-03`).

import 'dart:convert';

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
    this.totalLessons = 5,
    this.shopPubkey =
        'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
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
  final String shopPubkey;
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

  /// Canonical owner shop pubkey (`SEC-P4S4-02`: real loaded vault pubkey on live FFI).
  String get activeShopPubkey;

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

  /// Slice 4 Interactive 12-Word Sovereign Backup Kit, 3-Word Quiz & NIP-49 Card Export.
  BackupWordsResult fetchBackupWords();
  List<int> generateBackupQuizIndices();
  WalletOperationResult submitBackupQuiz(List<int> indices, List<String> words);
  WalletOperationResult unlockSpendPin(String pin);
  WalletOperationResult exportNostrBackupCard(String passphrase);

  /// Read/write community feed, market, and classroom projections.
  List<TownsquarePostItem> loadTownsquareFeed({required TownsquareScope scope});
  void zapTownsquarePost(String postId, int sats);
  TownsquarePublishResult publishTownsquarePost({
    required TownsquareScope scope,
    TownsquareScope? originScope,
    String channelH = 'general',
    required String content,
    int? discountPercent,
  });
  List<MarketProductItem> loadMarketProducts();
  MarketProductItem addMarketProduct({
    required String name,
    required int priceSats,
    required String category,
    bool hasTenPercentDeal = false,
  });
  List<MarketMerchantItem> loadMarketMerchants();
  List<ClassroomTrackItem> loadClassroomTracks();
  void markClassroomLessonCompleted(String lessonId);

  /// Slice 4 Merchant POS & Decision A1 Staff Delegation controls.
  List<MerchantStaffMember> loadMerchantStaff();
  StaffPairingResult issueStaffPairing({
    required String shopPubkey,
    String role = 'cashier_pos',
  });
  StaffPairingResult claimStaffPairing({
    required String pairingCode,
    required String staffPubkey,
    String displayName = 'Cashier Device',
  });
  StaffPairingResult revokeStaffDelegation({
    required String shopPubkey,
    required String staffPubkey,
    bool autoPauseOffers = true,
  });
  WalletOperationResult createMerchantPosInvoice({
    required String shopPubkey,
    String actorRole = 'merchant_owner',
    String? staffPubkey,
    required int amountSats,
  });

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
            List<TownsquarePostItem>.of(_defaultInternationalFeed),
        _products = List<MarketProductItem>.of(_defaultMarketProducts),
        _classroomTracks = List<ClassroomTrackItem>.of(_defaultClassroomTracks);

  static const String defaultShopPubkey =
      'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
  static const int staffPairingTtlSecs = 300;

  /// Standard BIP-39 deterministic synthetic test vector words (zero real funds/keys).
  static const List<String> _syntheticBackupWords = <String>[
    'abandon',
    'ability',
    'able',
    'about',
    'above',
    'absent',
    'absorb',
    'abstract',
    'absurd',
    'abuse',
    'access',
    'accident',
  ];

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
  final List<MarketProductItem> _products;
  final List<ClassroomTrackItem> _classroomTracks;
  final List<MerchantStaffMember> _staffMembers = <MerchantStaffMember>[];
  final Map<
      String,
      ({String shopPubkey, String role, int issuedAtUnix, bool claimed})>
      _pendingPairings = <String,
          ({String shopPubkey, String role, int issuedAtUnix, bool claimed})>{};
  int _txCounter = 1;
  int _postCounter = 1;
  int _productCounter = 10;
  int _pairingCounter = 1;
  int _traceCounter = 1;

  String _nextTrace(String prefix) => 'fake-$prefix-${_traceCounter++}';

  static bool _containsZeroGpsViolation(String input) {
    final String lower = input.toLowerCase();
    if (lower.contains('geo:') ||
        lower.contains('maps.google.com') ||
        lower.contains('goo.gl/maps') ||
        lower.contains('openstreetmap.org/#map=')) {
      return true;
    }
    final List<String> parts = lower.split(',');
    final RegExp nonNum = RegExp(r'[^0-9.\-]+');
    for (int i = 0; i + 1 < parts.length; i++) {
      final List<String> leftTokens = parts[i]
          .split(nonNum)
          .where((String s) => s.isNotEmpty)
          .toList();
      final List<String> rightTokens = parts[i + 1]
          .split(nonNum)
          .where((String s) => s.isNotEmpty)
          .toList();
      if (leftTokens.isEmpty || rightTokens.isEmpty) continue;
      final String left = leftTokens.last;
      final String right = rightTokens.first;
      if (left.contains('.') && right.contains('.')) {
        final double? lat = double.tryParse(left);
        final double? lon = double.tryParse(right);
        if (lat != null &&
            lon != null &&
            lat >= -90.0 &&
            lat <= 90.0 &&
            lon >= -180.0 &&
            lon <= 180.0) {
          return true;
        }
      }
    }
    return false;
  }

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

  static const List<MarketProductItem> _defaultMarketProducts =
      <MarketProductItem>[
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

  static const List<ClassroomTrackItem> _defaultClassroomTracks =
      <ClassroomTrackItem>[
    ClassroomTrackItem(
      id: 'lesson_1',
      title: 'Lesson 1 · Why Sats Stay Yours',
      summary: 'Self-custody fundamentals for mothers & household savers.',
      durationLabel: '6 min audio',
      formatLabel: 'Offline Audio + PDF',
      statusLabel: 'Completed',
      isCompleted: true,
      isDripLocked: false,
      lessonBodyPlainText:
          'Every Bitcoin divides into 100,000,000 satoshis (sats). With self-custody on Spark, your phone hardware chip holds your keys directly—no bank branch, no third-party freeze, and instant everyday payments across Kimbo Center.\n\nKey takeaway: When you verify your 12 recovery words on paper, only you control your family savings even if your phone is lost or replaced.',
      quizQuestion: 'Who controls the signing keys in a self-custody Spark wallet?',
      quizChoices: <String>[
        'Only you, via your device hardware chip & 12 written words',
        'A remote bank manager who approves each grocery purchase',
        'Anyone connected to the same Wi-Fi hotspot',
      ],
      correctChoiceIndex: 0,
      quizExplanation:
          'Self-custody means your hardware-backed keys and paper backup stay exclusively in your hands.',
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
      lessonBodyPlainText:
          'Your 12 BIP-39 words can recreate your entire wallet on a new device. Never take a screenshot, never paste them into a chat or website, and never store them in browser storage.\n\nWrite all 12 words in ink on paper, seal them from moisture, and complete the 3-word rehearsal quiz before receiving your first sats.',
      quizQuestion: 'Which backup habit keeps your 12 recovery words safest?',
      quizChoices: <String>[
        'Taking a quick screenshot for cloud photo sync',
        'Writing them in ink on paper and keeping them offline',
        'Sending them to yourself in a direct message',
      ],
      correctChoiceIndex: 1,
      quizExplanation:
          'Offline paper ink storage avoids cloud photo leaks and compromised web browsers.',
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
      lessonBodyPlainText:
          'When buying produce at Kimbo Market, scan the merchant POS QR code, verify the exact sats amount (not just the fiat estimate), and confirm with your Spend PIN.\n\nIf connectivity drops mid-payment, the receipt enters Pending Verification—never pay a second time until reconciled.',
      quizQuestion: 'What should you do if a payment shows Pending Verification?',
      quizChoices: <String>[
        'Immediately send the exact payment a second time',
        'Wait and reconcile first so you never double-pay',
        'Uninstall the app and create a brand-new wallet',
      ],
      correctChoiceIndex: 1,
      quizExplanation:
          'Reconciling pending payments first prevents accidental duplicate spends.',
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
      lessonBodyPlainText:
          'Small weekly savings add up steadily across a circular economy. Setting aside even 2,000 sats each Saturday after market day builds a resilient family cushion for school fees, medical visits, or stall restocking.\n\nTip: Always compare prices in sats first—especially when offline and fiat rates are older than 60 minutes.',
      quizQuestion: 'When the cached fiat rate is older than 24 hours, how does the app protect you?',
      quizChoices: <String>[
        'It guesses a random exchange rate from memory',
        'It switches to Sats-Only safety mode and hides stale fiat estimates',
        'It locks your phone until you travel to a city bank',
      ],
      correctChoiceIndex: 1,
      quizExplanation:
          'Sats-Only suppression after 24 hours protects families from mispricing goods using outdated fiat rates.',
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
      lessonBodyPlainText:
          'Decision A1 Receive-Only Cashier delegation lets shop staff create POS invoices without ever holding spend keys or editing your payout address. Owners can revoke any staff device in one tap.',
      quizQuestion: 'Can a Receive-Only Cashier spend funds from the shop wallet?',
      quizChoices: <String>[
        'No — cashiers can only generate POS receive invoices',
        'Yes — any paired cashier shares the owner seed phrase',
      ],
      correctChoiceIndex: 0,
      quizExplanation:
          'Decision A1 enforces strict receive-only POS delegation with instant owner revocation.',
    ),
  ];

  @override
  WebAuthMode get webAuthMode => _webGuard.authMode;

  @override
  String get activeShopPubkey => defaultShopPubkey;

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
        shopPubkey: activeShopPubkey,
        nextEventTitle: nextEventTitle,
        latestNewsTitle: latestNewsTitle,
        completedLessons:
            _classroomTracks.where((ClassroomTrackItem t) => t.isCompleted).length,
        totalLessons: _classroomTracks.length,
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
  BackupWordsResult fetchBackupWords() => const BackupWordsResult(
        success: true,
        words: _syntheticBackupWords,
        message: '12-word recovery phrase ready for offline paper backup.',
      );

  @override
  List<int> generateBackupQuizIndices() => const <int>[1, 5, 10];

  @override
  WalletOperationResult submitBackupQuiz(List<int> indices, List<String> words) {
    final String traceId = _nextTrace('backup-quiz');
    if (indices.length != 3 || words.length != 3) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_BACKUP_REQUIRED',
        message: 'Enter all 3 requested recovery words.',
        traceId: traceId,
      );
    }
    final Set<int> uniqueIndices = indices.toSet();
    if (uniqueIndices.length != 3 ||
        uniqueIndices.any((int idx) => idx < 0 || idx >= _syntheticBackupWords.length)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_BACKUP_REQUIRED',
        message: 'Invalid backup quiz indices.',
        traceId: traceId,
      );
    }
    for (int i = 0; i < 3; i++) {
      final String expected = _syntheticBackupWords[indices[i]];
      if (words[i].trim().toLowerCase() != expected) {
        return WalletOperationResult(
          success: false,
          errorCode: 'WALLET_BACKUP_REQUIRED',
          message:
              'Word #${indices[i] + 1} did not match your backup phrase. Check your written copy and retry.',
          traceId: traceId,
        );
      }
    }
    walletBackupState = WalletBackupState.active;
    return WalletOperationResult(
      success: true,
      message: 'Active',
      traceId: traceId,
    );
  }

  @override
  WalletOperationResult unlockSpendPin(String pin) {
    final String traceId = _nextTrace('pin');
    if (isWebSurface) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Spend PIN custody is unavailable on Web Companion.',
        traceId: traceId,
      );
    }
    if (pin.trim().length < 4) {
      return WalletOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Enter a valid Spend PIN (at least 4 digits).',
        traceId: traceId,
      );
    }
    return WalletOperationResult(
      success: true,
      message: 'Spend PIN unlocked for 300s.',
      traceId: traceId,
    );
  }

  @override
  WalletOperationResult exportNostrBackupCard(String passphrase) {
    final String traceId = _nextTrace('nip49');
    if (passphrase.trim().length < 8) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_BACKUP_REQUIRED',
        message: 'Enter a backup passphrase of at least 8 characters.',
        traceId: traceId,
      );
    }
    return WalletOperationResult(
      success: true,
      invoiceOrReceipt:
          'ncryptsec1qgg9947rlpvke7h5y0demo0kimbo0backup0card0nip49',
      message: 'Encrypted NIP-49 Nostr Backup Card ready to save offline.',
      traceId: traceId,
    );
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
  TownsquarePublishResult publishTownsquarePost({
    required TownsquareScope scope,
    TownsquareScope? originScope,
    String channelH = 'general',
    required String content,
    int? discountPercent,
  }) {
    final String traceId = _nextTrace('ts-pub');
    final String cleanContent = content.trim();
    if (cleanContent.isEmpty || utf8.encode(cleanContent).length > 4096) {
      return TownsquarePublishResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Townsquare post content must be 1..=4096 bytes.',
        traceId: traceId,
      );
    }
    if (scope == TownsquareScope.dms) {
      return TownsquarePublishResult(
        success: false,
        errorCode: 'RELAY_KIND_UNSUPPORTED',
        message: 'Switch to Community or International to publish a post.',
        traceId: traceId,
      );
    }
    if (discountPercent != null) {
      if (scope == TownsquareScope.international) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
          message:
              'Merchant discounts are restricted to Local Community scope.',
          traceId: traceId,
        );
      }
      if (discountPercent < 1 || discountPercent > 90) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
          message: 'Discount percentage must be within 1..=90.',
          traceId: traceId,
        );
      }
    }
    final TownsquareScope effectiveOrigin = originScope ?? scope;
    if (effectiveOrigin == TownsquareScope.community &&
        scope == TownsquareScope.international) {
      return TownsquarePublishResult(
        success: false,
        errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
        message:
            'NIP-70 Scope Firewall blocked community-origin content from international relay.',
        traceId: traceId,
      );
    }
    if (_containsZeroGpsViolation(cleanContent)) {
      return TownsquarePublishResult(
        success: false,
        errorCode: 'ZERO_GPS_VIOLATION',
        message: 'Zero-GPS invariant blocked coordinates or map link in post.',
        traceId: traceId,
      );
    }

    final int seq = _postCounter++;
    final bool isDiscount = discountPercent != null;
    final TownsquarePostItem post = TownsquarePostItem(
      id: 'ts_user_$seq',
      kind: isDiscount ? TownsquarePostKind.discount : TownsquarePostKind.note,
      authorName: isDiscount ? shopName : 'Grace Wanjiku',
      authorInitials: isDiscount ? 'MG' : 'GW',
      timestampLabel: 'Just now',
      body: cleanContent,
      repliesCount: 0,
      repostsCount: 0,
      zapsSats: 0,
      discountBadge: isDiscount ? '$discountPercent% OFF · SATS' : null,
      discountCtaLabel: isDiscount ? 'Pay & Claim' : null,
      isInternational: scope == TownsquareScope.international,
    );

    if (scope == TownsquareScope.international) {
      _internationalFeed.insert(0, post);
    } else {
      _communityFeed.insert(0, post);
    }
    return TownsquarePublishResult(
      success: true,
      post: post,
      message: scope == TownsquareScope.international
          ? 'Published to International · Public Worldwide'
          : 'Published to $communityShortName · Community Relay',
      traceId: traceId,
    );
  }

  @override
  List<MarketProductItem> loadMarketProducts() =>
      List<MarketProductItem>.unmodifiable(_products);

  @override
  MarketProductItem addMarketProduct({
    required String name,
    required int priceSats,
    required String category,
    bool hasTenPercentDeal = false,
  }) {
    final int id = _productCounter++;
    final MarketProductItem item = MarketProductItem(
      id: 'prod_$id',
      name: name.trim(),
      merchantName: shopName,
      priceSats: priceSats,
      category: category.trim().isEmpty ? 'Produce' : category.trim(),
      discountTag: hasTenPercentDeal ? '10% OFF · SATS' : null,
    );
    _products.insert(0, item);
    return item;
  }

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
  List<ClassroomTrackItem> loadClassroomTracks() =>
      List<ClassroomTrackItem>.unmodifiable(_classroomTracks);

  @override
  void markClassroomLessonCompleted(String lessonId) {
    for (int i = 0; i < _classroomTracks.length; i++) {
      if (_classroomTracks[i].id == lessonId &&
          !_classroomTracks[i].isDripLocked) {
        _classroomTracks[i] = _classroomTracks[i].copyWith(
          isCompleted: true,
          statusLabel: 'Completed',
        );
        return;
      }
    }
  }

  @override
  List<MerchantStaffMember> loadMerchantStaff() =>
      List<MerchantStaffMember>.unmodifiable(_staffMembers);

  @override
  StaffPairingResult issueStaffPairing({
    required String shopPubkey,
    String role = 'cashier_pos',
  }) {
    final String traceId = _nextTrace('staff-issue');
    if (isWebSurface) {
      return StaffPairingResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Merchant staff delegation requires native hardware custody.',
        traceId: traceId,
      );
    }
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return StaffPairingResult(
        success: false,
        errorCode: blockCode,
        message: 'Complete Sovereign Backup Kit before issuing staff codes.',
        traceId: traceId,
      );
    }
    final int seq = _pairingCounter++;
    final String code = 'KIMBO-POS-${seq.toString().padLeft(4, '0')}';
    _pendingPairings[code] = (
      shopPubkey: shopPubkey,
      role: role,
      issuedAtUnix: nowUnix,
      claimed: false,
    );
    return StaffPairingResult(
      success: true,
      pairingCode: code,
      message: 'Issued 5-minute Receive-Only Cashier pairing code.',
      traceId: traceId,
    );
  }

  @override
  StaffPairingResult claimStaffPairing({
    required String pairingCode,
    required String staffPubkey,
    String displayName = 'Cashier Device',
  }) {
    final String traceId = _nextTrace('staff-claim');
    if (isWebSurface) {
      return StaffPairingResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Merchant staff delegation requires native hardware custody.',
        traceId: traceId,
      );
    }
    final ({String shopPubkey, String role, int issuedAtUnix, bool claimed})?
        entry = _pendingPairings[pairingCode];
    if (entry == null) {
      return StaffPairingResult(
        success: false,
        errorCode: 'MERCHANT_PAIRING_CODE_EXPIRED',
        message: 'Pairing code not found or expired.',
        traceId: traceId,
      );
    }
    if (entry.claimed) {
      return StaffPairingResult(
        success: false,
        errorCode: 'MERCHANT_PAIRING_CODE_REPLAYED',
        message: 'Pairing code was already claimed.',
        traceId: traceId,
      );
    }
    if (nowUnix < entry.issuedAtUnix ||
        (nowUnix - entry.issuedAtUnix) > staffPairingTtlSecs) {
      return StaffPairingResult(
        success: false,
        errorCode: 'MERCHANT_PAIRING_CODE_EXPIRED',
        message: 'Pairing code expired after 300 seconds.',
        traceId: traceId,
      );
    }
    _pendingPairings[pairingCode] = (
      shopPubkey: entry.shopPubkey,
      role: entry.role,
      issuedAtUnix: entry.issuedAtUnix,
      claimed: true,
    );
    final String token = 'deleg_${pairingCode.toLowerCase()}';
    _staffMembers.removeWhere(
      (MerchantStaffMember m) => m.staffPubkey == staffPubkey,
    );
    _staffMembers.insert(
      0,
      MerchantStaffMember(
        shopPubkey: entry.shopPubkey,
        staffPubkey: staffPubkey,
        displayName: displayName,
        role: entry.role,
        delegationToken: token,
      ),
    );
    return StaffPairingResult(
      success: true,
      delegationToken: token,
      message: 'Receive-Only Cashier paired cleanly.',
      traceId: traceId,
    );
  }

  @override
  StaffPairingResult revokeStaffDelegation({
    required String shopPubkey,
    required String staffPubkey,
    bool autoPauseOffers = true,
  }) {
    final String traceId = _nextTrace('staff-revoke');
    if (isWebSurface) {
      return StaffPairingResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Merchant staff delegation requires native hardware custody.',
        traceId: traceId,
      );
    }
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return StaffPairingResult(
        success: false,
        errorCode: blockCode,
        message: 'Complete Sovereign Backup Kit before revoking staff.',
        traceId: traceId,
      );
    }
    final int idx = _staffMembers.indexWhere(
      (MerchantStaffMember m) =>
          m.shopPubkey == shopPubkey && m.staffPubkey == staffPubkey,
    );
    if (idx < 0 || _staffMembers[idx].isRevoked) {
      return StaffPairingResult(
        success: true,
        pausedOffersCount: 0,
        message: 'No active staff delegation to revoke (0 offers paused).',
        traceId: traceId,
      );
    }
    final int pausedCount = autoPauseOffers ? 1 : 0;
    _staffMembers[idx] = _staffMembers[idx].copyWith(
      clearDelegationToken: true,
      isRevoked: true,
      pausedOffersCount: pausedCount,
    );
    return StaffPairingResult(
      success: true,
      pausedOffersCount: pausedCount,
      message: autoPauseOffers
          ? 'Cashier revoked immediately ($pausedCount staff offer paused).'
          : 'Cashier revoked immediately.',
      traceId: traceId,
    );
  }

  @override
  WalletOperationResult createMerchantPosInvoice({
    required String shopPubkey,
    String actorRole = 'merchant_owner',
    String? staffPubkey,
    required int amountSats,
  }) {
    final String traceId = _nextTrace('pos-inv');
    if (isWebSurface) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'POS invoice generation requires native hardware custody.',
        traceId: traceId,
      );
    }
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return WalletOperationResult(
        success: false,
        errorCode: blockCode,
        message: 'Complete Sovereign Backup Kit before issuing POS invoices.',
        traceId: traceId,
      );
    }
    if (actorRole != 'merchant_owner') {
      final MerchantStaffMember? staff = _staffMembers
          .cast<MerchantStaffMember?>()
          .firstWhere(
            (MerchantStaffMember? m) =>
                m != null &&
                m.shopPubkey == shopPubkey &&
                m.staffPubkey == staffPubkey &&
                !m.isRevoked,
            orElse: () => null,
          );
      if (staff == null) {
        return WalletOperationResult(
          success: false,
          errorCode: 'MERCHANT_DELEGATION_REVOKED',
          message: 'Staff delegation is revoked or inactive.',
          traceId: traceId,
        );
      }
    }
    if (amountSats <= 0) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter a positive sats amount.',
        traceId: traceId,
      );
    }
    final int seq = _txCounter++;
    final String invoice =
        'lnbc${amountSats}0n1pposkimbo${seq.toString().padLeft(4, '0')}';
    return WalletOperationResult(
      success: true,
      invoiceOrReceipt: invoice,
      message: 'POS Invoice ready for ${formatGroupedInt(amountSats)} sats',
      traceId: traceId,
    );
  }

  @override
  void pairWebViaNip46({required String encryptionScheme}) =>
      _webGuard.pairViaNip46(encryptionScheme: encryptionScheme);

  @override
  void connectWebNip07({required bool extensionPresent}) =>
      _webGuard.connectNip07(extensionPresent: extensionPresent);

  @override
  void lockAndWipeWebSession() {
    _pendingPairings.clear();
    _staffMembers.clear();
    _webGuard.lockAndWipeWebSession();
  }
}
