/// Tier-2 Application DTOs for Kijiji (Master-Shell v2).
///
/// Pure Dart data models shared between `AppRuntimeFacade` and Tier-3 Presentation.
/// Zero Flutter UI imports and zero Tier-1 crypto/FFI imports.

import 'dart:convert' show utf8;
import 'dart:typed_data';

enum TownsquarePostKind { note, discount, event, article }

enum TownsquareFilter { all, discounts, photos, events }

enum InternationalFilter { all, following, trending, last24h }

enum MarketSection { products, merchants }

/// Canonical optional broad community Market categories (`NOSTR_MARKET_LISTINGS_30402.md` §1.2).
const List<String> marketListingCategories = <String>[
  'Food & Groceries',
  'Goods',
  'Services',
  'Crafts',
  'Electronics',
  'Other',
];

/// Reserved trust/governance keywords rejected on `member_p2p` free-text discount badges (`SEC-FT2-05`).
const List<String> reservedMarketDiscountTrustWords = <String>[
  'verified',
  'official',
  'steward',
  'admin',
  'moderator',
];

/// Deterministic comma-grouped integer formatter (zero external `intl` dependency).
String formatGroupedInt(int value) {
  final bool negative = value < 0;
  final String digits = value.abs().toString();
  final StringBuffer out = StringBuffer();
  for (int i = 0; i < digits.length; i++) {
    final int remaining = digits.length - i;
    if (i > 0 && remaining % 3 == 0) {
      out.write(',');
    }
    out.write(digits[i]);
  }
  return negative ? '-$out' : out.toString();
}

class WalletActivityItem {
  const WalletActivityItem({
    required this.id,
    required this.title,
    required this.counterparty,
    required this.amountSats,
    required this.timestampLabel,
    required this.isIncoming,
    this.status = 'Confirmed',
  });

  final String id;
  final String title;
  final String counterparty;
  final int amountSats;
  final String timestampLabel;
  final bool isIncoming;
  final String status;
}

/// Organic post-payment suggestion when a member pays a merchant belonging to
/// a different community than their currently active home community.
class CrossCommunitySwitchHint {
  const CrossCommunitySwitchHint({
    required this.communityId,
    required this.communityName,
    required this.relayUrl,
    this.demoInviteCode,
  });

  final String communityId;
  final String communityName;
  final String relayUrl;
  final String? demoInviteCode;
}

/// Strictly read-only 2nd-screen Customer POS Display state (ZERO wallet keys,
/// ZERO balance, ZERO transaction history).
class PosDisplayInvoiceState {
  const PosDisplayInvoiceState({
    required this.shopName,
    required this.displayToken,
    this.amountSats,
    this.fiatMajor,
    this.fiatCurrency = 'KES',
    this.invoice,
    this.isPaid = false,
    this.createdAtLabel,
    this.itemMemo,
  });

  final String shopName;
  final String displayToken;
  final int? amountSats;
  final int? fiatMajor;
  final String fiatCurrency;
  final String? invoice;
  final bool isPaid;
  final String? createdAtLabel;
  final String? itemMemo;

  bool get hasActiveInvoice =>
      !isPaid &&
      invoice != null &&
      invoice!.trim().isNotEmpty &&
      (amountSats ?? 0) > 0;

  PosDisplayInvoiceState copyWith({
    String? shopName,
    String? displayToken,
    int? amountSats,
    bool clearAmountSats = false,
    int? fiatMajor,
    bool clearFiatMajor = false,
    String? fiatCurrency,
    String? invoice,
    bool clearInvoice = false,
    bool? isPaid,
    String? createdAtLabel,
    bool clearCreatedAtLabel = false,
    String? itemMemo,
    bool clearItemMemo = false,
  }) {
    return PosDisplayInvoiceState(
      shopName: shopName ?? this.shopName,
      displayToken: displayToken ?? this.displayToken,
      amountSats: clearAmountSats ? null : (amountSats ?? this.amountSats),
      fiatMajor: clearFiatMajor ? null : (fiatMajor ?? this.fiatMajor),
      fiatCurrency: fiatCurrency ?? this.fiatCurrency,
      invoice: clearInvoice ? null : (invoice ?? this.invoice),
      isPaid: isPaid ?? this.isPaid,
      createdAtLabel:
          clearCreatedAtLabel ? null : (createdAtLabel ?? this.createdAtLabel),
      itemMemo: clearItemMemo ? null : (itemMemo ?? this.itemMemo),
    );
  }
}

class WalletOperationResult {
  const WalletOperationResult({
    required this.success,
    required this.message,
    this.errorCode,
    this.invoiceOrReceipt,
    this.zapRequestEventJson,
    this.pendingConfirmTargetSha256,
    this.traceId,
    this.crossCommunitySwitchHint,
  });

  final bool success;
  final String message;
  final String? errorCode;
  final String? invoiceOrReceipt;
  final String? zapRequestEventJson;

  /// Canonical 64-char lowercase hex digest returned in `DomainError.safe_detail`
  /// (`confirm_target_sha256=<64hex>`) on `WALLET_PAYOUT_TARGET_RECENTLY_CHANGED`.
  final String? pendingConfirmTargetSha256;
  final String? traceId;
  final CrossCommunitySwitchHint? crossCommunitySwitchHint;

  static final RegExp _hex64Pattern = RegExp(r'^[0-9a-f]{64}$');

  /// True when payment/zap was blocked by the 72-hour anti-swap guard and requires
  /// a single-use user confirmation bound strictly to [pendingConfirmTargetSha256].
  bool get requiresPayoutTargetChangeConfirmation =>
      !success &&
      errorCode == 'WALLET_PAYOUT_TARGET_RECENTLY_CHANGED' &&
      pendingConfirmTargetSha256 != null &&
      _hex64Pattern.hasMatch(pendingConfirmTargetSha256!);

  /// Alias matching `ARCH-P4S6-001` §1.3 naming.
  bool get requiresPayoutChangeConfirmation =>
      requiresPayoutTargetChangeConfirmation;
}

class BackupWordsResult {
  const BackupWordsResult({
    required this.success,
    required this.words,
    required this.message,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final List<String> words;
  final String message;
  final String? errorCode;
  final String? traceId;
}

class TownsquarePublishResult {
  const TownsquarePublishResult({
    required this.success,
    required this.message,
    this.post,
    this.rawEventJson,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final TownsquarePostItem? post;
  final String? rawEventJson;
  final String? errorCode;
  final String? traceId;
}

class MerchantStaffMember {
  const MerchantStaffMember({
    required this.shopPubkey,
    required this.staffPubkey,
    required this.displayName,
    required this.role,
    this.delegationToken,
    this.isRevoked = false,
    this.pausedOffersCount = 0,
  });

  final String shopPubkey;
  final String staffPubkey;
  final String displayName;
  final String role;
  final String? delegationToken;
  final bool isRevoked;
  final int pausedOffersCount;

  MerchantStaffMember copyWith({
    String? delegationToken,
    bool clearDelegationToken = false,
    bool? isRevoked,
    int? pausedOffersCount,
  }) {
    return MerchantStaffMember(
      shopPubkey: shopPubkey,
      staffPubkey: staffPubkey,
      displayName: displayName,
      role: role,
      delegationToken:
          clearDelegationToken ? null : (delegationToken ?? this.delegationToken),
      isRevoked: isRevoked ?? this.isRevoked,
      pausedOffersCount: pausedOffersCount ?? this.pausedOffersCount,
    );
  }
}

class StaffPairingResult {
  const StaffPairingResult({
    required this.success,
    required this.message,
    this.pairingCode,
    this.delegationToken,
    this.pausedOffersCount,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final String? pairingCode;
  final String? delegationToken;
  final int? pausedOffersCount;
  final String? errorCode;
  final String? traceId;
}

class TownsquarePostItem {
  const TownsquarePostItem({
    required this.id,
    required this.kind,
    required this.authorName,
    required this.authorInitials,
    required this.timestampLabel,
    required this.body,
    required this.repliesCount,
    required this.repostsCount,
    required this.zapsSats,
    this.authorPubkey,
    this.authorPictureUrl,
    this.hasPhoto = false,
    this.photoAssetPath,
    this.discountBadge,
    this.discountCtaLabel,
    this.eventDayBadge,
    this.eventTitle,
    this.eventMeta,
    this.articleMeta,
    this.articleHeadline,
    this.isInternational = false,
    this.createdAtUnix = 0,
    this.channelScope,
  });

  final String id;
  final TownsquarePostKind kind;
  final String authorName;
  final String authorInitials;
  final String? authorPubkey;
  final String? authorPictureUrl;
  final String timestampLabel;
  final String body;
  final int repliesCount;
  final int repostsCount;
  final int zapsSats;
  final bool hasPhoto;
  final String? photoAssetPath;
  final String? discountBadge;
  final String? discountCtaLabel;
  final String? eventDayBadge;
  final String? eventTitle;
  final String? eventMeta;
  final String? articleMeta;
  final String? articleHeadline;
  final bool isInternational;
  final int createdAtUnix;
  final String? channelScope;

  TownsquarePostItem copyWith({
    int? zapsSats,
    String? authorPubkey,
    String? authorPictureUrl,
    int? createdAtUnix,
    String? channelScope,
  }) {
    return TownsquarePostItem(
      id: id,
      kind: kind,
      authorName: authorName,
      authorInitials: authorInitials,
      authorPubkey: authorPubkey ?? this.authorPubkey,
      authorPictureUrl: authorPictureUrl ?? this.authorPictureUrl,
      timestampLabel: timestampLabel,
      body: body,
      repliesCount: repliesCount,
      repostsCount: repostsCount,
      zapsSats: zapsSats ?? this.zapsSats,
      hasPhoto: hasPhoto,
      photoAssetPath: photoAssetPath,
      discountBadge: discountBadge,
      discountCtaLabel: discountCtaLabel,
      eventDayBadge: eventDayBadge,
      eventTitle: eventTitle,
      eventMeta: eventMeta,
      articleMeta: articleMeta,
      articleHeadline: articleHeadline,
      isInternational: isInternational,
      createdAtUnix: createdAtUnix ?? this.createdAtUnix,
      channelScope: channelScope ?? this.channelScope,
    );
  }
}

class MarketProductItem {
  const MarketProductItem({
    required this.id,
    required this.name,
    required this.merchantName,
    required this.priceSats,
    this.category,
    this.merchantPubkey,
    this.discountTag,
    this.listingId,
    this.description = '',
    this.priceAmountStr,
    this.currency = 'SAT',
    this.imageRef,
    this.photoBytes,
    this.isVerifiedMerchantDiscount = false,
  });

  final String id;
  final String name;
  final String merchantName;
  final String? merchantPubkey;
  final int priceSats;
  final String? category;
  final String? discountTag;
  final String? listingId;
  final String description;
  final String? priceAmountStr;
  final String currency;
  final String? imageRef;
  final Uint8List? photoBytes;
  final bool isVerifiedMerchantDiscount;
}

class MarketListingPublishResult {
  const MarketListingPublishResult({
    required this.success,
    required this.message,
    this.listing,
    this.rawEventJson,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final MarketProductItem? listing;
  final String? rawEventJson;
  final String? errorCode;
  final String? traceId;
}

class MarketMerchantItem {
  const MarketMerchantItem({
    required this.id,
    required this.name,
    required this.specialty,
    required this.neighborhood,
    required this.acceptsSpark,
    required this.verified,
    this.merchantPubkey,
  });

  final String id;
  final String name;
  final String specialty;
  final String neighborhood;
  final bool acceptsSpark;
  final bool verified;
  final String? merchantPubkey;
}

class ClassroomTrackItem {
  const ClassroomTrackItem({
    required this.id,
    required this.title,
    required this.summary,
    required this.durationLabel,
    required this.formatLabel,
    required this.statusLabel,
    required this.isCompleted,
    required this.isDripLocked,
    this.lessonBodyPlainText = '',
    this.quizQuestion = '',
    this.quizChoices = const <String>[],
    this.correctChoiceIndex = 0,
    this.quizExplanation = '',
  });

  final String id;
  final String title;
  final String summary;
  final String durationLabel;
  final String formatLabel;
  final String statusLabel;
  final bool isCompleted;
  final bool isDripLocked;
  final String lessonBodyPlainText;
  final String quizQuestion;
  final List<String> quizChoices;
  final int correctChoiceIndex;
  final String quizExplanation;

  ClassroomTrackItem copyWith({
    String? statusLabel,
    bool? isCompleted,
  }) {
    return ClassroomTrackItem(
      id: id,
      title: title,
      summary: summary,
      durationLabel: durationLabel,
      formatLabel: formatLabel,
      statusLabel: statusLabel ?? this.statusLabel,
      isCompleted: isCompleted ?? this.isCompleted,
      isDripLocked: isDripLocked,
      lessonBodyPlainText: lessonBodyPlainText,
      quizQuestion: quizQuestion,
      quizChoices: quizChoices,
      correctChoiceIndex: correctChoiceIndex,
      quizExplanation: quizExplanation,
    );
  }
}

/// Canonical Slice 5 Lightning Address (`lud16`) binding states matching Rust `app-runtime`.
class Lud16States {
  const Lud16States._();

  static const String unclaimed = 'UNCLAIMED';
  static const String reservedPendingBackup = 'RESERVED_PENDING_BACKUP';
  static const String activeSparkBound = 'ACTIVE_SPARK_BOUND';
  static const String activeByoOverride = 'ACTIVE_BYO_OVERRIDE';
}

/// Unified Nostr `kind: 0` Profile model for both Personal Member and Shop profiles.
class UserProfileModel {
  const UserProfileModel({
    required this.pubkey,
    required this.isShopProfile,
    required this.displayName,
    this.handle,
    this.lud16,
    this.lud16State = Lud16States.unclaimed,
    this.addressRailMode = 'COMMUNITY_SPARK_MANAGED',
    this.nip05,
    this.about = '',
    this.pictureAssetPath,
    this.pictureUrl,
    this.pictureBytes,
    this.bannerColorHex = 0xFF33251F,
    this.bannerAssetPath,
    this.bannerUrl,
    this.bannerBytes,
    this.website,
    this.neighborhoodLabel,
    this.roleBadge = 'Community Member',
    this.linkedShopPubkey,
    this.linkedOwnerPubkey,
    this.payoutTargetChangedRecently = false,
    this.payoutTargetUpdatedAtUnix,
    this.isFollowing = false,
  });

  final String pubkey;
  final bool isShopProfile;
  final String displayName;
  final String? handle;
  final String? lud16;
  final String lud16State;
  final String addressRailMode;
  final String? nip05;
  final String about;
  final String? pictureAssetPath;

  /// Validated remote `https://` profile avatar URL from Nostr `kind: 0` (if any).
  final String? pictureUrl;

  /// Volatile RAM-only EXIF-stripped profile photo bytes (wiped on lock/dispose).
  final Uint8List? pictureBytes;
  final int bannerColorHex;
  final String? bannerAssetPath;

  /// Validated remote `https://` cover banner URL from Nostr `kind: 0` (if any).
  final String? bannerUrl;

  /// Volatile RAM-only EXIF-stripped cover banner photo bytes (wiped on lock/dispose).
  final Uint8List? bannerBytes;
  final String? website;
  final String? neighborhoodLabel;
  final String roleBadge;
  final String? linkedShopPubkey;
  final String? linkedOwnerPubkey;
  final bool payoutTargetChangedRecently;
  final int? payoutTargetUpdatedAtUnix;
  final bool isFollowing;

  bool get isLud16Active =>
      lud16State == Lud16States.activeSparkBound ||
      lud16State == Lud16States.activeByoOverride;

  bool get isLud16ReservedPendingBackup =>
      lud16State == Lud16States.reservedPendingBackup;

  String get initials {
    final List<String> parts = displayName
        .trim()
        .split(RegExp(r'\s+'))
        .where((String p) => p.isNotEmpty)
        .toList();
    if (parts.isEmpty) return 'NB';
    if (parts.length == 1) {
      final String word = parts.first;
      return word.length >= 2
          ? word.substring(0, 2).toUpperCase()
          : word.toUpperCase();
    }
    return '${parts.first[0]}${parts[1][0]}'.toUpperCase();
  }

  String get shortNpub {
    final String clean = pubkey.trim();
    if (clean.length <= 12) return 'npub1$clean';
    return 'npub1${clean.substring(0, 6)}…${clean.substring(clean.length - 4)}';
  }

  UserProfileModel copyWith({
    String? pubkey,
    bool? isShopProfile,
    String? displayName,
    String? handle,
    bool clearHandle = false,
    String? lud16,
    bool clearLud16 = false,
    String? lud16State,
    String? addressRailMode,
    String? nip05,
    bool clearNip05 = false,
    String? about,
    String? pictureAssetPath,
    bool clearPictureAssetPath = false,
    String? pictureUrl,
    bool clearPictureUrl = false,
    Uint8List? pictureBytes,
    bool clearPictureBytes = false,
    int? bannerColorHex,
    String? bannerAssetPath,
    bool clearBannerAssetPath = false,
    String? bannerUrl,
    bool clearBannerUrl = false,
    Uint8List? bannerBytes,
    bool clearBannerBytes = false,
    String? website,
    bool clearWebsite = false,
    String? neighborhoodLabel,
    bool clearNeighborhoodLabel = false,
    String? roleBadge,
    String? linkedShopPubkey,
    String? linkedOwnerPubkey,
    bool? payoutTargetChangedRecently,
    int? payoutTargetUpdatedAtUnix,
    bool clearPayoutTargetUpdatedAtUnix = false,
    bool? isFollowing,
  }) {
    return UserProfileModel(
      pubkey: pubkey ?? this.pubkey,
      isShopProfile: isShopProfile ?? this.isShopProfile,
      displayName: displayName ?? this.displayName,
      handle: clearHandle ? null : (handle ?? this.handle),
      lud16: clearLud16 ? null : (lud16 ?? this.lud16),
      lud16State: lud16State ?? this.lud16State,
      addressRailMode: addressRailMode ?? this.addressRailMode,
      nip05: clearNip05 ? null : (nip05 ?? this.nip05),
      about: about ?? this.about,
      pictureAssetPath: clearPictureAssetPath
          ? null
          : (pictureAssetPath ?? this.pictureAssetPath),
      pictureUrl: clearPictureUrl ? null : (pictureUrl ?? this.pictureUrl),
      pictureBytes:
          clearPictureBytes ? null : (pictureBytes ?? this.pictureBytes),
      bannerColorHex: bannerColorHex ?? this.bannerColorHex,
      bannerAssetPath: clearBannerAssetPath
          ? null
          : (bannerAssetPath ?? this.bannerAssetPath),
      bannerUrl: clearBannerUrl ? null : (bannerUrl ?? this.bannerUrl),
      bannerBytes: clearBannerBytes ? null : (bannerBytes ?? this.bannerBytes),
      website: clearWebsite ? null : (website ?? this.website),
      neighborhoodLabel: clearNeighborhoodLabel
          ? null
          : (neighborhoodLabel ?? this.neighborhoodLabel),
      roleBadge: roleBadge ?? this.roleBadge,
      linkedShopPubkey: linkedShopPubkey ?? this.linkedShopPubkey,
      linkedOwnerPubkey: linkedOwnerPubkey ?? this.linkedOwnerPubkey,
      payoutTargetChangedRecently:
          payoutTargetChangedRecently ?? this.payoutTargetChangedRecently,
      payoutTargetUpdatedAtUnix: clearPayoutTargetUpdatedAtUnix
          ? null
          : (payoutTargetUpdatedAtUnix ?? this.payoutTargetUpdatedAtUnix),
      isFollowing: isFollowing ?? this.isFollowing,
    );
  }
}

/// Multi-community summary & closed invite non-PII preview DTO.
class CommunitySummaryModel {
  const CommunitySummaryModel({
    required this.id,
    required this.name,
    required this.shortName,
    required this.relayUrl,
    required this.lnurlDomain,
    required this.addressRailMode,
    required this.isMockupFallbackDomain,
    required this.approxMemberCount,
    required this.verifiedMerchantCount,
    required this.weatherCode,
    required this.localCurrency,
    required this.welcomeSummary,
    required this.isJoined,
    this.cityTemperatureCelsius = 23,
  });

  final String id;
  final String name;
  final String shortName;
  final String relayUrl;
  final String lnurlDomain;
  final String addressRailMode;
  final bool isMockupFallbackDomain;
  final int approxMemberCount;
  final int verifiedMerchantCount;
  final String weatherCode;
  final String localCurrency;
  final String welcomeSummary;
  final bool isJoined;

  /// City-level Zero-GPS temperature (°C) broadcast by the Community Server.
  final int cityTemperatureCelsius;

  String get displayDomainLabel =>
      isMockupFallbackDomain ? 'Demo domain · $lnurlDomain' : lnurlDomain;

  CommunitySummaryModel copyWith({
    bool? isJoined,
    String? relayUrl,
    String? lnurlDomain,
    bool? isMockupFallbackDomain,
    int? cityTemperatureCelsius,
  }) {
    return CommunitySummaryModel(
      id: id,
      name: name,
      shortName: shortName,
      relayUrl: relayUrl ?? this.relayUrl,
      lnurlDomain: lnurlDomain ?? this.lnurlDomain,
      addressRailMode: addressRailMode,
      isMockupFallbackDomain:
          isMockupFallbackDomain ?? this.isMockupFallbackDomain,
      approxMemberCount: approxMemberCount,
      verifiedMerchantCount: verifiedMerchantCount,
      weatherCode: weatherCode,
      localCurrency: localCurrency,
      welcomeSummary: welcomeSummary,
      isJoined: isJoined ?? this.isJoined,
      cityTemperatureCelsius:
          cityTemperatureCelsius ?? this.cityTemperatureCelsius,
    );
  }
}

/// End-to-end encrypted private Direct Message item.
class PrivateDmMessage {
  const PrivateDmMessage({
    required this.id,
    required this.peerPubkey,
    required this.peerName,
    required this.body,
    required this.timestampLabel,
    required this.isOutgoing,
    this.protocolLabel = 'Private · End-to-End Encrypted',
    this.createdAtUnix,
    this.peerPictureUrl,
  });

  final String id;
  final String peerPubkey;
  final String peerName;
  final String body;
  final String timestampLabel;
  final bool isOutgoing;
  final String protocolLabel;
  final int? createdAtUnix;
  final String? peerPictureUrl;
}

/// Wallet contact book entry (neighbor or verified community merchant).
class WalletContactItem {
  const WalletContactItem({
    required this.id,
    this.pubkey,
    required this.displayName,
    required this.roleBadge,
    required this.lud16,
    required this.neighborhoodLabel,
  });

  final String id;
  final String? pubkey;
  final String displayName;
  final String roleBadge;
  final String lud16;
  final String neighborhoodLabel;
}

class ProfileOperationResult {
  const ProfileOperationResult({
    required this.success,
    required this.message,
    this.profile,
    this.rawEventJson,
    this.lud16,
    this.lud16State,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final UserProfileModel? profile;
  final String? rawEventJson;
  final String? lud16;
  final String? lud16State;
  final String? errorCode;
  final String? traceId;
}

class CommunityOperationResult {
  const CommunityOperationResult({
    required this.success,
    required this.message,
    this.community,
    this.relayUrl,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final CommunitySummaryModel? community;
  final String? relayUrl;
  final String? errorCode;
  final String? traceId;
}

class DmOperationResult {
  const DmOperationResult({
    required this.success,
    required this.message,
    this.dm,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final PrivateDmMessage? dm;
  final String? errorCode;
  final String? traceId;
}

class ReportOperationResult {
  const ReportOperationResult({
    required this.success,
    required this.message,
    this.reportId,
    this.category,
    this.rawEventJson,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final String? reportId;
  final String? category;
  final String? rawEventJson;
  final String? errorCode;
  final String? traceId;
}

/// Canonical 7-field Non-PII Community Directory Card (`ARCH-M2S2-001` §1.1, §2).
class DirectoryCard7Fields {
  const DirectoryCard7Fields({
    required this.name,
    required this.welcomeSummary,
    required this.approxMemberCount,
    required this.verifiedMerchantCount,
    required this.supportedLanguages,
    required this.localCurrency,
    this.hasPublicClassroomPreview = false,
    this.publicClassroomPreviewRefs = const <String>[],
  });

  factory DirectoryCard7Fields.fromJson(Map<String, dynamic> json) {
    final List<String> langs =
        ((json['supported_languages'] as List<dynamic>?) ?? <dynamic>[])
            .map((dynamic v) => v.toString())
            .toList(growable: false);
    final List<String> refs =
        ((json['public_classroom_preview_refs'] as List<dynamic>?) ??
                <dynamic>[])
            .map((dynamic v) => v.toString())
            .toList(growable: false);
    final bool hasPreview =
        (json['has_public_classroom_preview'] as bool?) ?? refs.isNotEmpty;
    return DirectoryCard7Fields(
      name: (json['name'] ?? '').toString(),
      welcomeSummary: (json['welcome_summary'] ?? '').toString(),
      approxMemberCount: (json['approx_member_count'] as num?)?.toInt() ?? 0,
      verifiedMerchantCount:
          (json['verified_merchant_count'] as num?)?.toInt() ?? 0,
      supportedLanguages: List<String>.unmodifiable(langs),
      localCurrency: (json['local_currency'] ?? '').toString(),
      hasPublicClassroomPreview: hasPreview,
      publicClassroomPreviewRefs: List<String>.unmodifiable(refs),
    );
  }

  final String name;
  final String welcomeSummary;
  final int approxMemberCount;
  final int verifiedMerchantCount;
  final List<String> supportedLanguages;
  final String localCurrency;
  final bool hasPublicClassroomPreview;
  final List<String> publicClassroomPreviewRefs;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'name': name,
        'welcome_summary': welcomeSummary,
        'approx_member_count': approxMemberCount,
        'verified_merchant_count': verifiedMerchantCount,
        'supported_languages': supportedLanguages,
        'local_currency': localCurrency,
        'public_classroom_preview_refs': publicClassroomPreviewRefs,
      };
}

/// Typed exception surfaced by async M2.2 runtime commands (`ARCH-M2S2-001` §2).
///
/// Carries only canonical error codes and redacted safe details — ZERO raw keys,
/// invite codes, PINs, or filesystem paths.
class RuntimeCommandException implements Exception {
  const RuntimeCommandException({
    required this.errorCode,
    required this.message,
    this.traceId,
  });

  final String errorCode;
  final String message;
  final String? traceId;

  @override
  String toString() => traceId != null
      ? 'RuntimeCommandException($errorCode, trace_id=$traceId): $message'
      : 'RuntimeCommandException($errorCode): $message';
}

/// Verified NIP-11 Community Preview DTO (`fetch_community_nip11_preview`, `ARCH-M2S2-001` §2).
class Nip11CommunityPreviewDto {
  const Nip11CommunityPreviewDto({
    required this.canonicalWssUrl,
    required this.blossomUrl,
    required this.supportedNips,
    required this.authRequired,
    required this.restrictedWrites,
    this.pubkey,
    required this.lnurlDomain,
    required this.addressRailMode,
    required this.directoryCard,
  });

  factory Nip11CommunityPreviewDto.fromJson(Map<String, dynamic> json) {
    final List<int> nips =
        ((json['supported_nips'] as List<dynamic>?) ?? <dynamic>[])
            .whereType<num>()
            .map((num n) => n.toInt())
            .toList(growable: false);
    final Object? rawCard = json['directory_card'];
    final Map<String, dynamic> cardMap = rawCard is Map<Object?, Object?>
        ? Map<String, dynamic>.from(rawCard)
        : const <String, dynamic>{};
    final String? pk = (json['pubkey'] as String?)?.trim();
    return Nip11CommunityPreviewDto(
      canonicalWssUrl: (json['canonical_wss_url'] ?? '').toString(),
      blossomUrl: (json['blossom_url'] ?? '').toString(),
      supportedNips: List<int>.unmodifiable(nips),
      authRequired: json['auth_required'] == true,
      restrictedWrites: json['restricted_writes'] == true,
      pubkey: (pk != null && pk.isNotEmpty) ? pk : null,
      lnurlDomain: (json['lnurl_domain'] ?? '').toString(),
      addressRailMode: (json['address_rail_mode'] ?? '').toString(),
      directoryCard: DirectoryCard7Fields.fromJson(cardMap),
    );
  }

  final String canonicalWssUrl;
  final String blossomUrl;
  final List<int> supportedNips;
  final bool authRequired;
  final bool restrictedWrites;
  final String? pubkey;
  final String lnurlDomain;
  final String addressRailMode;
  final DirectoryCard7Fields directoryCard;
}

/// Live community join result DTO (`join_community_live`, `ARCH-M2S2-001` §2).
class JoinCommunityLiveResultDto {
  const JoinCommunityLiveResultDto({
    required this.communityId,
    required this.communityName,
    required this.relayUrl,
    required this.blossomUrl,
    required this.admittedLive,
    required this.syncedEventCount,
    required this.role,
    required this.directoryCard,
  });

  factory JoinCommunityLiveResultDto.fromJson(Map<String, dynamic> json) {
    final Object? rawCard = json['directory_card'];
    final Map<String, dynamic> cardMap = rawCard is Map<Object?, Object?>
        ? Map<String, dynamic>.from(rawCard)
        : const <String, dynamic>{};
    return JoinCommunityLiveResultDto(
      communityId: (json['community_id'] ?? '').toString(),
      communityName: (json['community_name'] ?? '').toString(),
      relayUrl: (json['relay_url'] ?? '').toString(),
      blossomUrl: (json['blossom_url'] ?? '').toString(),
      admittedLive: json['admitted_live'] == true,
      syncedEventCount: (json['synced_event_count'] as num?)?.toInt() ?? 0,
      role: (json['role'] ?? 'neighbor').toString(),
      directoryCard: DirectoryCard7Fields.fromJson(cardMap),
    );
  }

  final String communityId;
  final String communityName;
  final String relayUrl;
  final String blossomUrl;
  final bool admittedLive;
  final int syncedEventCount;
  final String role;
  final DirectoryCard7Fields directoryCard;
}

/// Canonical live sync connectivity state (`ARCH-M2S2-001` §2 `query_sync_status`).
enum SyncConnectivityState { online, syncing, offline, disconnected }

SyncConnectivityState parseSyncConnectivityState(Object? raw) {
  switch ((raw ?? '').toString().trim().toLowerCase()) {
    case 'online':
      return SyncConnectivityState.online;
    case 'syncing':
      return SyncConnectivityState.syncing;
    case 'offline':
      return SyncConnectivityState.offline;
    case 'disconnected':
    default:
      return SyncConnectivityState.disconnected;
  }
}

/// Live sync & offline outbox status DTO (`query_sync_status`, `ARCH-M2S2-001` §2).
class SyncStatusDto {
  const SyncStatusDto({
    required this.connectivity,
    required this.activeRelayUrl,
    required this.activeBlossomUrl,
    this.lastSyncUnix,
    required this.pendingOutboxCount,
    required this.revokedOrClosed,
    this.lastErrorCode,
    required this.isLiveNetworkEnabled,
  });

  factory SyncStatusDto.fromJson(Map<String, dynamic> json) {
    final String? errCode = (json['last_error_code'] as String?)?.trim();
    return SyncStatusDto(
      connectivity: parseSyncConnectivityState(json['connectivity']),
      activeRelayUrl: (json['active_relay_url'] ?? '').toString(),
      activeBlossomUrl: (json['active_blossom_url'] ?? '').toString(),
      lastSyncUnix: (json['last_sync_unix'] as num?)?.toInt(),
      pendingOutboxCount: (json['pending_outbox_count'] as num?)?.toInt() ?? 0,
      revokedOrClosed: json['revoked_or_closed'] == true,
      lastErrorCode: (errCode != null && errCode.isNotEmpty) ? errCode : null,
      isLiveNetworkEnabled: json['is_live_network_enabled'] == true,
    );
  }

  final SyncConnectivityState connectivity;
  final String activeRelayUrl;
  final String activeBlossomUrl;
  final int? lastSyncUnix;
  final int pendingOutboxCount;
  final bool revokedOrClosed;
  final String? lastErrorCode;
  final bool isLiveNetworkEnabled;

  SyncStatusDto copyWith({
    SyncConnectivityState? connectivity,
    String? activeRelayUrl,
    String? activeBlossomUrl,
    int? lastSyncUnix,
    int? pendingOutboxCount,
    bool? revokedOrClosed,
    String? lastErrorCode,
    bool clearLastErrorCode = false,
    bool? isLiveNetworkEnabled,
  }) {
    return SyncStatusDto(
      connectivity: connectivity ?? this.connectivity,
      activeRelayUrl: activeRelayUrl ?? this.activeRelayUrl,
      activeBlossomUrl: activeBlossomUrl ?? this.activeBlossomUrl,
      lastSyncUnix: lastSyncUnix ?? this.lastSyncUnix,
      pendingOutboxCount: pendingOutboxCount ?? this.pendingOutboxCount,
      revokedOrClosed: revokedOrClosed ?? this.revokedOrClosed,
      lastErrorCode: clearLastErrorCode
          ? null
          : (lastErrorCode ?? this.lastErrorCode),
      isLiveNetworkEnabled: isLiveNetworkEnabled ?? this.isLiveNetworkEnabled,
    );
  }
}

/// Active community sync result DTO (`sync_active_community`, `ARCH-M2S2-001` §2).
class SyncActiveCommunityResultDto {
  const SyncActiveCommunityResultDto({
    required this.status,
    required this.pulledCommunityEvents,
    required this.pulledPublicEvents,
    required this.flushedOutboxCount,
  });

  factory SyncActiveCommunityResultDto.fromJson(Map<String, dynamic> json) {
    final Object? rawStatus = json['status'];
    final Map<String, dynamic> statusMap = rawStatus is Map<Object?, Object?>
        ? Map<String, dynamic>.from(rawStatus)
        : const <String, dynamic>{};
    return SyncActiveCommunityResultDto(
      status: SyncStatusDto.fromJson(statusMap),
      pulledCommunityEvents:
          (json['pulled_community_events'] as num?)?.toInt() ?? 0,
      pulledPublicEvents:
          (json['pulled_public_events'] as num?)?.toInt() ?? 0,
      flushedOutboxCount:
          (json['flushed_outbox_count'] as num?)?.toInt() ?? 0,
    );
  }

  final SyncStatusDto status;
  final int pulledCommunityEvents;
  final int pulledPublicEvents;
  final int flushedOutboxCount;
}

/// Encrypted SQLite outbox flush result DTO (`flush_outbox`, `ARCH-M2S2-001` §2).
class FlushOutboxResultDto {
  const FlushOutboxResultDto({
    required this.flushedCount,
    required this.remainingCount,
    required this.droppedRejectedCount,
  });

  factory FlushOutboxResultDto.fromJson(Map<String, dynamic> json) {
    return FlushOutboxResultDto(
      flushedCount: (json['flushed_count'] as num?)?.toInt() ?? 0,
      remainingCount: (json['remaining_count'] as num?)?.toInt() ?? 0,
      droppedRejectedCount:
          (json['dropped_rejected_count'] as num?)?.toInt() ?? 0,
    );
  }

  final int flushedCount;
  final int remainingCount;
  final int droppedRejectedCount;
}

/// Blossom EXIF-stripped upload result DTO (`upload_blossom_image_file`, `ARCH-M2S2-001` §2).
class BlossomUploadResultDto {
  const BlossomUploadResultDto({
    required this.sha256,
    required this.blossomUrl,
    required this.fullUrl,
    required this.mime,
    required this.sizeBytes,
    required this.storageClass,
    required this.scanStatus,
  });

  factory BlossomUploadResultDto.fromJson(Map<String, dynamic> json) {
    return BlossomUploadResultDto(
      sha256: (json['sha256'] ?? '').toString(),
      blossomUrl: (json['blossom_url'] ?? '').toString(),
      fullUrl: (json['full_url'] ?? '').toString(),
      mime: (json['mime'] ?? '').toString(),
      sizeBytes: (json['size_bytes'] as num?)?.toInt() ?? 0,
      storageClass: (json['storage_class'] ?? 'B-1').toString(),
      scanStatus: (json['scan_status'] ?? 'CLEAN').toString(),
    );
  }

  final String sha256;
  final String blossomUrl;
  final String fullUrl;
  final String mime;
  final int sizeBytes;
  final String storageClass;
  final String scanStatus;
}

/// Blossom SHA-256 + magic-byte verified fetch result DTO (`fetch_blossom_image_file`, `ARCH-M2S2-001` §2).
class BlossomFetchResultDto {
  const BlossomFetchResultDto({
    required this.sha256,
    required this.cachedFilePath,
    required this.mime,
    required this.sizeBytes,
    required this.storageClass,
  });

  factory BlossomFetchResultDto.fromJson(Map<String, dynamic> json) {
    return BlossomFetchResultDto(
      sha256: (json['sha256'] ?? '').toString(),
      cachedFilePath: (json['cached_file_path'] ?? '').toString(),
      mime: (json['mime'] ?? '').toString(),
      sizeBytes: (json['size_bytes'] as num?)?.toInt() ?? 0,
      storageClass: (json['storage_class'] ?? 'B-1').toString(),
    );
  }

  final String sha256;
  final String cachedFilePath;
  final String mime;
  final int sizeBytes;
  final String storageClass;
}

/// Validates a user-chosen Spend PIN strictly as `4..=12` ASCII digits (`SEC-M22-07`, `SEC-M2UX-01`).
final RegExp spendPinDigitsPattern = RegExp(r'^[0-9]{4,12}$');

bool isValidSpendPinFormat(String rawPin) =>
    spendPinDigitsPattern.hasMatch(rawPin);

/// Parsed result of a `nostr+community://`, `wss://`, or `https://` community link
/// (`ARCH-M2S2-001` §3, `SEC-M22-SPEC-06`).
///
/// Callers MUST invoke [wipeInviteBytes] in `finally` whenever [inviteCodeUtf8] is non-null.
class ParsedCommunityInviteUri {
  ParsedCommunityInviteUri({
    required this.canonicalWssUrl,
    this.inviteCodeUtf8,
  });

  final String canonicalWssUrl;
  final Uint8List? inviteCodeUtf8;

  void wipeInviteBytes() {
    final Uint8List? bytes = inviteCodeUtf8;
    if (bytes != null) {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  @override
  String toString() =>
      'ParsedCommunityInviteUri(canonicalWssUrl: $canonicalWssUrl, '
      'hasInviteCode: ${inviteCodeUtf8 != null && inviteCodeUtf8!.isNotEmpty})';
}

final RegExp _forbiddenUriCtlOrBidiPattern = RegExp(
  r'[\u0000-\u0020\u007F\u200E\u200F\u202A-\u202E\u2066-\u2069\\]',
);
final RegExp _validPublicFqdnLabelPattern = RegExp(
  r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$',
);
final RegExp _ipv4LiteralPattern = RegExp(r'^\d{1,3}(?:\.\d{1,3}){3}$');

bool _isSafeCommunityHost(String host) {
  final String clean = host.trim().toLowerCase().replaceAll(RegExp(r'\.+$'), '');
  if (clean.isEmpty ||
      clean.length > 253 ||
      !clean.contains('.') ||
      clean.contains(':') ||
      _ipv4LiteralPattern.hasMatch(clean)) {
    return false;
  }
  if (clean == 'localhost' ||
      clean.endsWith('.localhost') ||
      clean.endsWith('.local') ||
      clean.endsWith('.internal') ||
      clean.endsWith('.onion')) {
    return false;
  }
  final List<String> labels = clean.split('.');
  if (labels.length < 2) return false;
  for (final String label in labels) {
    if (label.isEmpty ||
        label.startsWith('xn--') ||
        !_validPublicFqdnLabelPattern.hasMatch(label)) {
      return false;
    }
  }
  return true;
}

String? _canonicalizeSecureCommunityOrigin(String rawOrigin) {
  final String trimmed = rawOrigin.trim();
  if (trimmed.isEmpty || _forbiddenUriCtlOrBidiPattern.hasMatch(trimmed)) {
    return null;
  }
  final Uri? uri = Uri.tryParse(trimmed);
  if (uri == null ||
      !uri.hasScheme ||
      !uri.hasAuthority ||
      uri.userInfo.isNotEmpty ||
      uri.authority.contains('@') ||
      uri.hasQuery ||
      uri.hasFragment) {
    return null;
  }
  final String scheme = uri.scheme.toLowerCase();
  if (scheme != 'wss' && scheme != 'https') {
    return null;
  }
  if (uri.hasPort && uri.port != 443) {
    return null;
  }
  if (uri.path.isNotEmpty && uri.path != '/') {
    return null;
  }
  final String host = uri.host.toLowerCase().replaceAll(RegExp(r'\.+$'), '');
  if (!_isSafeCommunityHost(host)) {
    return null;
  }
  return 'wss://$host';
}

/// Strictly parses `nostr+community://`, `wss://`, or `https://` community address / invite URI.
///
/// Security invariants (`ARCH-M2S2-001` §3, `SEC-M22-SPEC-06`):
/// - Rejects `http://`, `ws://`, `javascript:`, `file:`, embedded userinfo (`@`),
///   non-443 ports, IP literals, `.localhost`/`.local`/`.internal`/`.onion`,
///   and control/BiDi characters.
/// - Extracts optional `invite=` query parameter directly into a mutable [Uint8List]
///   so callers can zeroize it inside `finally`.
ParsedCommunityInviteUri? parseCommunityInviteUri(String rawInput) {
  final String trimmed = rawInput.trim();
  if (trimmed.isEmpty || _forbiddenUriCtlOrBidiPattern.hasMatch(trimmed)) {
    return null;
  }
  final Uri? uri = Uri.tryParse(trimmed);
  if (uri == null || !uri.hasScheme || !uri.hasAuthority) {
    return null;
  }
  if (uri.userInfo.isNotEmpty || uri.authority.contains('@')) {
    return null;
  }
  final String scheme = uri.scheme.toLowerCase();
  if (scheme == 'wss' || scheme == 'https') {
    if (uri.hasFragment) return null;
    if (uri.hasPort && uri.port != 443) return null;
    if (uri.path.isNotEmpty && uri.path != '/') return null;
    final String host = uri.host.toLowerCase().replaceAll(RegExp(r'\.+$'), '');
    if (!_isSafeCommunityHost(host)) return null;
    Uint8List? inviteBytes;
    if (uri.hasQuery) {
      // Only allow optional `invite` query param if present; reject arbitrary unknown params.
      for (final String k in uri.queryParameters.keys) {
        if (k != 'invite') return null;
      }
      final String rawInvite = (uri.queryParameters['invite'] ?? '').trim();
      if (rawInvite.isNotEmpty) {
        if (_forbiddenUriCtlOrBidiPattern.hasMatch(rawInvite)) return null;
        inviteBytes = Uint8List.fromList(utf8.encode(rawInvite));
      }
    }
    return ParsedCommunityInviteUri(
      canonicalWssUrl: 'wss://$host',
      inviteCodeUtf8: inviteBytes,
    );
  }

  if (scheme == 'nostr+community') {
    if (uri.hasFragment) return null;
    if (uri.hasPort && uri.port != 443) return null;
    final String? relayParam = uri.queryParameters['relay']?.trim();
    final String? canonicalWss;
    if (relayParam != null && relayParam.isNotEmpty) {
      canonicalWss = _canonicalizeSecureCommunityOrigin(relayParam);
    } else {
      final String host =
          uri.host.toLowerCase().replaceAll(RegExp(r'\.+$'), '');
      canonicalWss = _isSafeCommunityHost(host) ? 'wss://$host' : null;
    }
    if (canonicalWss == null) {
      return null;
    }
    Uint8List? inviteBytes;
    final String rawInvite = (uri.queryParameters['invite'] ?? '').trim();
    if (rawInvite.isNotEmpty) {
      if (_forbiddenUriCtlOrBidiPattern.hasMatch(rawInvite)) return null;
      inviteBytes = Uint8List.fromList(utf8.encode(rawInvite));
    }
    return ParsedCommunityInviteUri(
      canonicalWssUrl: canonicalWss,
      inviteCodeUtf8: inviteBytes,
    );
  }

  return null;
}

const List<String> _shortMonthLabels = <String>[
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
];

DateTime _unixSecondsToDateTime(int unixSec, {bool useUtc = false}) {
  final DateTime utc =
      DateTime.fromMillisecondsSinceEpoch(unixSec * 1000, isUtc: true);
  return useUtc ? utc : utc.toLocal();
}

/// Zero-dependency 24-hour clock formatter (`HH:mm`, e.g. `14:32`) for DM bubbles.
/// Never emits raw Unix epoch strings.
String formatDmClockTime(int unixSec, {bool useUtc = false}) {
  if (unixSec <= 0) {
    return 'Now';
  }
  final DateTime dt = _unixSecondsToDateTime(unixSec, useUtc: useUtc);
  final String hh = dt.hour.toString().padLeft(2, '0');
  final String mm = dt.minute.toString().padLeft(2, '0');
  return '$hh:$mm';
}

/// Zero-dependency chat date-divider label (`Today`, `Yesterday`, `Oct 14`, or `Oct 14, 2025`).
/// Never emits raw Unix epoch strings.
String formatDmDateDivider(
  int unixSec, {
  int? nowUnix,
  bool useUtc = false,
}) {
  if (unixSec <= 0) {
    return 'Today';
  }
  final DateTime dt = _unixSecondsToDateTime(unixSec, useUtc: useUtc);
  final DateTime now = nowUnix != null
      ? _unixSecondsToDateTime(nowUnix, useUtc: useUtc)
      : (useUtc ? DateTime.now().toUtc() : DateTime.now());
  final DateTime dayStart = DateTime.utc(dt.year, dt.month, dt.day);
  final DateTime nowDayStart = DateTime.utc(now.year, now.month, now.day);
  final int dayDiff = nowDayStart.difference(dayStart).inDays;
  if (dayDiff == 0) {
    return 'Today';
  }
  if (dayDiff == 1) {
    return 'Yesterday';
  }
  final String month = _shortMonthLabels[dt.month - 1];
  if (dt.year == now.year) {
    return '$month ${dt.day}';
  }
  return '$month ${dt.day}, ${dt.year}';
}

/// Zero-dependency human timestamp for Townsquare posts and Wallet activities
/// (`Just now`, `4m ago`, `2h ago`, `3d ago`, `Oct 14`, or `Oct 14, 2025`).
/// Never emits raw Unix epoch strings.
String formatFeedTimestamp(
  int unixSec, {
  int? nowUnix,
  bool useUtc = false,
}) {
  if (unixSec <= 0) {
    return 'Just now';
  }
  final int effectiveNowUnix =
      nowUnix ?? (DateTime.now().millisecondsSinceEpoch ~/ 1000);
  final int diffSec = effectiveNowUnix - unixSec;
  if (diffSec >= -300 && diffSec < 60) {
    return 'Just now';
  }
  if (diffSec >= 60 && diffSec < 3600) {
    return '${diffSec ~/ 60}m ago';
  }
  if (diffSec >= 3600 && diffSec < 86400) {
    return '${diffSec ~/ 3600}h ago';
  }
  if (diffSec >= 86400 && diffSec < 7 * 86400) {
    return '${diffSec ~/ 86400}d ago';
  }
  final DateTime dt = _unixSecondsToDateTime(unixSec, useUtc: useUtc);
  final DateTime now = _unixSecondsToDateTime(effectiveNowUnix, useUtc: useUtc);
  final String month = _shortMonthLabels[dt.month - 1];
  if (dt.year == now.year) {
    return '$month ${dt.day}';
  }
  return '$month ${dt.day}, ${dt.year}';
}
