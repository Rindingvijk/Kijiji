/// Tier-2 Application DTOs for Kijiji (Master-Shell v2).
///
/// Pure Dart data models shared between `AppRuntimeFacade` and Tier-3 Presentation.
/// Zero Flutter UI imports and zero Tier-1 crypto/FFI imports.

import 'dart:convert' show jsonDecode, utf8;
import 'dart:typed_data';

enum AppTab { home, market, classroom, townsquare, workshop, wallet, settings }

enum TownsquarePostKind { note, discount, event, article, announcement }

enum TownsquareFilter { all, discounts, photos, events, saved }

enum InternationalFilter { all, following, trending, last24h, saved }

enum MarketSection { products, merchants }

/// Market listing inventory mode (matches Rust `snake_case` wire tag).
enum MarketStockMode {
  singleItem('single_item', 'Single item'),
  inStock('in_stock', 'In stock');

  const MarketStockMode(this.wireName, this.label);
  final String wireName;
  final String label;

  static MarketStockMode fromWire(Object? raw) {
    final String norm = (raw ?? '').toString().trim().toLowerCase();
    return norm == 'in_stock'
        ? MarketStockMode.inStock
        : MarketStockMode.singleItem;
  }
}

/// Market listing fulfillment mode (matches Rust `snake_case` wire tag).
enum MarketFulfillmentMode {
  pickup('pickup', 'Pickup'),
  localDelivery('local_delivery', 'Local delivery'),
  pickupOrDelivery('pickup_or_delivery', 'Pickup or delivery');

  const MarketFulfillmentMode(this.wireName, this.label);
  final String wireName;
  final String label;

  static MarketFulfillmentMode fromWire(Object? raw) {
    switch ((raw ?? '').toString().trim().toLowerCase()) {
      case 'local_delivery':
        return MarketFulfillmentMode.localDelivery;
      case 'pickup_or_delivery':
        return MarketFulfillmentMode.pickupOrDelivery;
      case 'pickup':
      default:
        return MarketFulfillmentMode.pickup;
    }
  }
}

/// Market listing payment preference (matches Rust `snake_case` wire tag).
enum MarketPaymentPreference {
  payAtPickup('pay_at_pickup', 'Pay at pickup'),
  instantBitcoin('instant_bitcoin', 'Instant pay'),
  both('both', 'Instant or pickup');

  const MarketPaymentPreference(this.wireName, this.label);
  final String wireName;
  final String label;

  static MarketPaymentPreference fromWire(Object? raw) {
    switch ((raw ?? '').toString().trim().toLowerCase()) {
      case 'instant_bitcoin':
        return MarketPaymentPreference.instantBitcoin;
      case 'both':
        return MarketPaymentPreference.both;
      case 'pay_at_pickup':
      default:
        return MarketPaymentPreference.payAtPickup;
    }
  }
}

/// Market listing lifecycle status (matches Rust `snake_case` wire tag).
enum MarketListingStatus {
  available('available', 'Available'),
  reserved('reserved', 'Reserved'),
  sold('sold', 'Sold');

  const MarketListingStatus(this.wireName, this.label);
  final String wireName;
  final String label;

  static MarketListingStatus fromWire(Object? raw) {
    switch ((raw ?? '').toString().trim().toLowerCase()) {
      case 'reserved':
        return MarketListingStatus.reserved;
      case 'sold':
        return MarketListingStatus.sold;
      case 'available':
      default:
        return MarketListingStatus.available;
    }
  }
}

/// Canonical default community Market categories (12 defaults matching Rust `MARKET_LISTING_CATEGORIES`).
const List<String> marketListingCategories = <String>[
  'Food & Groceries',
  'Fresh Produce',
  'Clothing & Shoes',
  'Goods',
  'Home & Living',
  'Electronics',
  'Tools & Hardware',
  'Services',
  'Crafts',
  'Health & Beauty',
  'Bikes & Transport',
  'Other',
];

/// Normalizes a community's configurable Market categories list, falling back to
/// the 12 default [marketListingCategories] whenever absent or empty.
List<String> resolveMarketCategories(Iterable<String>? rawCategories) {
  if (rawCategories == null) {
    return marketListingCategories;
  }
  final List<String> normalized = <String>[];
  final Set<String> seenLower = <String>{};
  for (final String raw in rawCategories) {
    final String trimmed = raw.trim();
    if (trimmed.isEmpty) continue;
    final String lower = trimmed.toLowerCase();
    if (seenLower.add(lower)) {
      normalized.add(trimmed);
      if (normalized.length >= 20) break;
    }
  }
  if (normalized.isEmpty) {
    return marketListingCategories;
  }
  return List<String>.unmodifiable(normalized);
}

/// Deterministic widget-key suffix for any Market category label
/// (e.g. `'Food & Groceries'` -> `'food_groceries'`, `'Fresh Produce'` -> `'fresh_produce'`).
String marketCategoryKeySuffix(String category) {
  final String slug = category
      .trim()
      .toLowerCase()
      .replaceAll('&', ' ')
      .replaceAll(RegExp(r'[^a-z0-9]+'), '_')
      .replaceAll(RegExp(r'^_+|_+$'), '');
  return slug.isEmpty ? 'category' : slug;
}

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
    this.timestampUnix,
    this.walletSlot = ProfileSlot.personal,
    this.paymentMethodLabel = 'Lightning',
    this.receiptRefShort,
    this.counterpartyAddress,
    this.counterpartyPubkey,
    this.memo,
  });

  final String id;
  final String title;
  final String counterparty;
  final int amountSats;
  final String timestampLabel;
  final bool isIncoming;
  final String status;
  final int? timestampUnix;
  final ProfileSlot walletSlot;
  final String paymentMethodLabel;
  final String? receiptRefShort;

  /// Optional counterparty address (`naomi@getkijiji.com`, `spark1...`, `bc1...`) when known (`Sprint M` M4).
  final String? counterpartyAddress;

  /// Optional canonical 64-char hex Nostr pubkey of sender/recipient when known (`Sprint M` M4).
  final String? counterpartyPubkey;

  /// Optional sanitized sender comment / zap note (`<= 140` chars, `Sprint M` M4).
  final String? memo;

  /// Short non-secret receipt reference derived from [receiptRefShort] or [id].
  String get safeReceiptRefShort {
    final String candidate = (receiptRefShort ?? id).trim();
    if (candidate.isEmpty) return 'REF-0000';
    if (candidate.length <= 16) return candidate;
    return '${candidate.substring(0, 8)}…${candidate.substring(candidate.length - 4)}';
  }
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

/// Pre-broadcast Bitcoin-only payment fee quote matching Rust `PaymentQuoteDto`
/// (`ADR-0006` §18.2 #4, `SEC-FC-06`).
class PaymentQuoteModel {
  const PaymentQuoteModel({
    required this.rail,
    required this.amountSats,
    required this.estimatedFeeSats,
    required this.feeRatioBps,
    required this.dustExitWarning,
    required this.maxFeeSatsDefault,
    required this.l1AddressChunks,
    required this.availableBalanceSats,
    required this.feeIsUpperBoundEstimate,
  });

  factory PaymentQuoteModel.fromJson(Map<String, dynamic> json) {
    final List<String> chunks = (json['l1_address_chunks'] is List<dynamic>)
        ? (json['l1_address_chunks'] as List<dynamic>)
            .map((dynamic e) => e.toString().trim())
            .where((String s) => s.isNotEmpty)
            .toList(growable: false)
        : const <String>[];
    return PaymentQuoteModel(
      rail: (json['rail'] as String? ?? 'lightning').trim().toLowerCase(),
      amountSats: (json['amount_sats'] as num?)?.toInt() ?? 0,
      estimatedFeeSats: (json['estimated_fee_sats'] as num?)?.toInt() ?? 0,
      feeRatioBps: (json['fee_ratio_bps'] as num?)?.toInt() ?? 0,
      dustExitWarning: json['dust_exit_warning'] == true,
      maxFeeSatsDefault: (json['max_fee_sats_default'] as num?)?.toInt() ?? 25,
      l1AddressChunks: List<String>.unmodifiable(chunks),
      availableBalanceSats:
          (json['available_balance_sats'] as num?)?.toInt() ?? 0,
      feeIsUpperBoundEstimate: json['fee_is_upper_bound_estimate'] == true,
    );
  }

  /// `"spark" | "lightning" | "onchain_l1"`
  final String rail;
  final int amountSats;
  final int estimatedFeeSats;
  final int feeRatioBps;
  final bool dustExitWarning;
  final int maxFeeSatsDefault;
  final List<String> l1AddressChunks;
  final int availableBalanceSats;
  final bool feeIsUpperBoundEstimate;

  int get totalSats => amountSats + estimatedFeeSats;

  bool get isOnChainL1 => rail.trim().toLowerCase() == 'onchain_l1';

  bool get isSpark => rail.trim().toLowerCase() == 'spark';

  double get feeRatioPercent => feeRatioBps / 100.0;

  /// Safe approved fee ceiling (`>= estimatedFeeSats` and `<= availableBalanceSats - amountSats`
  /// whenever affordable) matching `SEC-FC-06`.
  int get recommendedMaxFeeSats {
    final int base =
        estimatedFeeSats > maxFeeSatsDefault
            ? estimatedFeeSats
            : maxFeeSatsDefault;
    final int headroom = availableBalanceSats - amountSats;
    if (headroom <= 0) {
      return estimatedFeeSats;
    }
    final int clamped = base > headroom ? headroom : base;
    return clamped < estimatedFeeSats ? estimatedFeeSats : clamped;
  }
}

/// Typed result for `prepare_payment_quote` (`ADR-0006` §18.2 #4, `DC-FC3-03`).
class PaymentQuoteResult {
  const PaymentQuoteResult({
    required this.success,
    required this.message,
    this.quote,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final PaymentQuoteModel? quote;
  final String? errorCode;
  final String? traceId;
}

/// Typed result for `sync_platform_nip05` and `release_platform_nip05` (`ADR-0006` §18.3 #1).
class PlatformNip05SyncResult {
  const PlatformNip05SyncResult({
    required this.success,
    required this.slot,
    required this.domain,
    required this.message,
    this.handleNormalized,
    this.nip05,
    this.exposePublicNip05 = false,
    this.syncedLive = false,
    this.released = false,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final ProfileSlot slot;
  final String domain;
  final String message;
  final String? handleNormalized;
  final String? nip05;
  final bool exposePublicNip05;
  final bool syncedLive;
  final bool released;
  final String? errorCode;
  final String? traceId;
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
    this.likesCount = 0,
    required this.zapsSats,
    this.authorPubkey,
    this.authorPictureUrl,
    this.hasPhoto = false,
    this.photoAssetPath,
    this.imageRefs = const <String>[],
    this.photoBytesList = const <Uint8List>[],
    this.isPinned = false,
    this.isAnnouncement = false,
    this.authorSlot = ProfileSlot.personal,
    this.linkedListingId,
    this.discountExpiresAtUnix,
    this.eventStartUnix,
    this.eventLocationLabel,
    this.rsvpGoingCount = 0,
    this.isGoing = false,
    this.isRepostedByMe = false,
    this.isLikedByMe = false,
    this.isSaved = false,
    this.isOwnPost = false,
    this.externalMediaUrls = const <String>[],
    this.externalImageUrls = const <String>[],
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
    this.quotedEventIds = const <String>[],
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
  final int likesCount;
  final int zapsSats;
  final bool hasPhoto;
  final String? photoAssetPath;
  final List<String> imageRefs;
  final List<Uint8List> photoBytesList;
  final bool isPinned;
  final bool isAnnouncement;
  final ProfileSlot authorSlot;
  final String? linkedListingId;
  final int? discountExpiresAtUnix;
  final int? eventStartUnix;
  final String? eventLocationLabel;
  final int rsvpGoingCount;
  final bool isGoing;
  final bool isRepostedByMe;
  final bool isLikedByMe;
  final bool isSaved;
  final bool isOwnPost;
  final List<String> externalMediaUrls;
  final List<String> externalImageUrls;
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
  final List<String> quotedEventIds;

  bool get hasAnyPhoto =>
      hasPhoto ||
      photoAssetPath != null ||
      imageRefs.isNotEmpty ||
      photoBytesList.isNotEmpty ||
      externalImageUrls.isNotEmpty;

  TownsquarePostItem copyWith({
    TownsquarePostKind? kind,
    String? authorName,
    String? authorInitials,
    int? repliesCount,
    int? repostsCount,
    int? likesCount,
    int? zapsSats,
    String? authorPubkey,
    String? authorPictureUrl,
    bool? hasPhoto,
    String? photoAssetPath,
    List<String>? imageRefs,
    List<Uint8List>? photoBytesList,
    bool? isPinned,
    bool? isAnnouncement,
    ProfileSlot? authorSlot,
    String? linkedListingId,
    int? discountExpiresAtUnix,
    int? eventStartUnix,
    String? eventLocationLabel,
    int? rsvpGoingCount,
    bool? isGoing,
    bool? isRepostedByMe,
    bool? isLikedByMe,
    bool? isSaved,
    bool? isOwnPost,
    List<String>? externalMediaUrls,
    List<String>? externalImageUrls,
    String? discountBadge,
    String? discountCtaLabel,
    String? eventDayBadge,
    String? eventTitle,
    String? eventMeta,
    int? createdAtUnix,
    String? channelScope,
    List<String>? quotedEventIds,
  }) {
    return TownsquarePostItem(
      id: id,
      kind: kind ?? this.kind,
      authorName: authorName ?? this.authorName,
      authorInitials: authorInitials ?? this.authorInitials,
      authorPubkey: authorPubkey ?? this.authorPubkey,
      authorPictureUrl: authorPictureUrl ?? this.authorPictureUrl,
      timestampLabel: timestampLabel,
      body: body,
      repliesCount: repliesCount ?? this.repliesCount,
      repostsCount: repostsCount ?? this.repostsCount,
      likesCount: likesCount ?? this.likesCount,
      zapsSats: zapsSats ?? this.zapsSats,
      hasPhoto: hasPhoto ?? this.hasPhoto,
      photoAssetPath: photoAssetPath ?? this.photoAssetPath,
      imageRefs: imageRefs ?? this.imageRefs,
      photoBytesList: photoBytesList ?? this.photoBytesList,
      isPinned: isPinned ?? this.isPinned,
      isAnnouncement: isAnnouncement ?? this.isAnnouncement,
      authorSlot: authorSlot ?? this.authorSlot,
      linkedListingId: linkedListingId ?? this.linkedListingId,
      discountExpiresAtUnix:
          discountExpiresAtUnix ?? this.discountExpiresAtUnix,
      eventStartUnix: eventStartUnix ?? this.eventStartUnix,
      eventLocationLabel: eventLocationLabel ?? this.eventLocationLabel,
      rsvpGoingCount: rsvpGoingCount ?? this.rsvpGoingCount,
      isGoing: isGoing ?? this.isGoing,
      isRepostedByMe: isRepostedByMe ?? this.isRepostedByMe,
      isLikedByMe: isLikedByMe ?? this.isLikedByMe,
      isSaved: isSaved ?? this.isSaved,
      isOwnPost: isOwnPost ?? this.isOwnPost,
      externalMediaUrls: externalMediaUrls ?? this.externalMediaUrls,
      externalImageUrls: externalImageUrls ?? this.externalImageUrls,
      discountBadge: discountBadge ?? this.discountBadge,
      discountCtaLabel: discountCtaLabel ?? this.discountCtaLabel,
      eventDayBadge: eventDayBadge ?? this.eventDayBadge,
      eventTitle: eventTitle ?? this.eventTitle,
      eventMeta: eventMeta ?? this.eventMeta,
      articleMeta: articleMeta,
      articleHeadline: articleHeadline,
      isInternational: isInternational,
      createdAtUnix: createdAtUnix ?? this.createdAtUnix,
      channelScope: channelScope ?? this.channelScope,
      quotedEventIds: quotedEventIds ?? this.quotedEventIds,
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
    this.imageRefs = const <String>[],
    this.photoBytesList = const <Uint8List>[],
    this.tags = const <String>[],
    this.stockMode = MarketStockMode.singleItem,
    this.fulfillmentMode = MarketFulfillmentMode.pickup,
    this.paymentPreference = MarketPaymentPreference.payAtPickup,
    this.status = MarketListingStatus.available,
    this.pickupArea,
    this.expiresAtUnix,
    this.authorSlot = ProfileSlot.personal,
    this.isOwnListing = false,
    this.isVerifiedMerchant = false,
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
  final List<String> imageRefs;
  final List<Uint8List> photoBytesList;
  final List<String> tags;
  final MarketStockMode stockMode;
  final MarketFulfillmentMode fulfillmentMode;
  final MarketPaymentPreference paymentPreference;
  final MarketListingStatus status;
  final String? pickupArea;
  final int? expiresAtUnix;
  final ProfileSlot authorSlot;
  final bool isOwnListing;
  final bool isVerifiedMerchant;
  final bool isVerifiedMerchantDiscount;

  /// Effective ordered image references (up to 4), falling back to legacy [imageRef].
  List<String> get effectiveImageRefs {
    if (imageRefs.isNotEmpty) return imageRefs;
    if (imageRef != null && imageRef!.trim().isNotEmpty) {
      return <String>[imageRef!.trim()];
    }
    return const <String>[];
  }

  /// Effective ordered in-memory photo buffers (up to 4), falling back to legacy [photoBytes].
  List<Uint8List> get effectivePhotoBytesList {
    if (photoBytesList.isNotEmpty) return photoBytesList;
    if (photoBytes != null) return <Uint8List>[photoBytes!];
    return const <Uint8List>[];
  }

  /// True when this listing was published by a verified community shop slot.
  bool get isVerifiedShopListing =>
      isVerifiedMerchant ||
      isVerifiedMerchantDiscount ||
      authorSlot == ProfileSlot.shop;

  MarketProductItem copyWith({
    String? id,
    String? name,
    String? merchantName,
    String? merchantPubkey,
    int? priceSats,
    String? category,
    bool clearCategory = false,
    String? discountTag,
    bool clearDiscountTag = false,
    String? listingId,
    String? description,
    String? priceAmountStr,
    String? currency,
    String? imageRef,
    bool clearImageRef = false,
    Uint8List? photoBytes,
    bool clearPhotoBytes = false,
    List<String>? imageRefs,
    List<Uint8List>? photoBytesList,
    List<String>? tags,
    MarketStockMode? stockMode,
    MarketFulfillmentMode? fulfillmentMode,
    MarketPaymentPreference? paymentPreference,
    MarketListingStatus? status,
    String? pickupArea,
    bool clearPickupArea = false,
    int? expiresAtUnix,
    bool clearExpiresAtUnix = false,
    ProfileSlot? authorSlot,
    bool? isOwnListing,
    bool? isVerifiedMerchant,
    bool? isVerifiedMerchantDiscount,
  }) {
    return MarketProductItem(
      id: id ?? this.id,
      name: name ?? this.name,
      merchantName: merchantName ?? this.merchantName,
      merchantPubkey: merchantPubkey ?? this.merchantPubkey,
      priceSats: priceSats ?? this.priceSats,
      category: clearCategory ? null : (category ?? this.category),
      discountTag: clearDiscountTag ? null : (discountTag ?? this.discountTag),
      listingId: listingId ?? this.listingId,
      description: description ?? this.description,
      priceAmountStr: priceAmountStr ?? this.priceAmountStr,
      currency: currency ?? this.currency,
      imageRef: clearImageRef ? null : (imageRef ?? this.imageRef),
      photoBytes: clearPhotoBytes ? null : (photoBytes ?? this.photoBytes),
      imageRefs: imageRefs ?? this.imageRefs,
      photoBytesList: photoBytesList ?? this.photoBytesList,
      tags: tags ?? this.tags,
      stockMode: stockMode ?? this.stockMode,
      fulfillmentMode: fulfillmentMode ?? this.fulfillmentMode,
      paymentPreference: paymentPreference ?? this.paymentPreference,
      status: status ?? this.status,
      pickupArea: clearPickupArea ? null : (pickupArea ?? this.pickupArea),
      expiresAtUnix:
          clearExpiresAtUnix ? null : (expiresAtUnix ?? this.expiresAtUnix),
      authorSlot: authorSlot ?? this.authorSlot,
      isOwnListing: isOwnListing ?? this.isOwnListing,
      isVerifiedMerchant: isVerifiedMerchant ?? this.isVerifiedMerchant,
      isVerifiedMerchantDiscount:
          isVerifiedMerchantDiscount ?? this.isVerifiedMerchantDiscount,
    );
  }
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

/// Community interactive map bounds & tile-proxy configuration (`ADR-0007`).
///
/// Strictly omits any server-supplied `tile_url_template` (`SEC-ADR07-01`);
/// clients construct tile URLs locally from [tileProxyEnabled] + pinned origin
/// + hardcoded `/tiles/{z}/{x}/{y}.png`.
class CommunityMapConfig {
  const CommunityMapConfig({
    this.tileProxyEnabled = false,
    required this.centerLat,
    required this.centerLon,
    this.defaultZoom = 14.5,
    this.minZoom = 10.0,
    this.maxZoom = 17.0,
    required this.southLat,
    required this.westLon,
    required this.northLat,
    required this.eastLon,
    this.radiusMeters,
  });

  final bool tileProxyEnabled;
  final double centerLat;
  final double centerLon;
  final double defaultZoom;
  final double minZoom;
  final double maxZoom;
  final double southLat;
  final double westLon;
  final double northLat;
  final double eastLon;
  final int? radiusMeters;

  /// Clean human-readable radius badge (e.g. `500 m`, `1 km`, `5 km`, `10 km`).
  String? get formattedRadius {
    final int? r = radiusMeters;
    if (r == null || r <= 0) return null;
    if (r >= 1000 && r % 1000 == 0) {
      return '${r ~/ 1000} km';
    }
    if (r >= 1000) {
      return '${(r / 1000.0).toStringAsFixed(1)} km';
    }
    return '$r m';
  }

  bool get hasValidBounds =>
      centerLat.isFinite &&
      centerLon.isFinite &&
      southLat.isFinite &&
      westLon.isFinite &&
      northLat.isFinite &&
      eastLon.isFinite &&
      southLat >= -85.0511 &&
      northLat <= 85.0511 &&
      southLat < northLat &&
      westLon >= -180.0 &&
      eastLon <= 180.0 &&
      westLon < eastLon &&
      minZoom >= 10.0 &&
      maxZoom <= 17.0 &&
      minZoom <= maxZoom;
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
    this.avatarUrl,
    this.activeDiscountBadge,
    this.lat,
    this.lon,
    this.verifiedByCommunity = true,
    this.hasPublicMapPin = false,
    this.productCount = 0,
    this.openingHours = '',
    this.acceptsLightning = false,
    this.acceptsOnchain = false,
    this.source = 'community_verified',
    this.osmNodeId,
  });

  final String id;
  final String name;
  final String specialty;
  final String neighborhood;
  final bool acceptsSpark;
  final bool verified;
  final String? merchantPubkey;
  final String? avatarUrl;
  final String? activeDiscountBadge;
  final double? lat;
  final double? lon;
  final bool verifiedByCommunity;
  final bool hasPublicMapPin;
  final int productCount;
  final String openingHours;
  final bool acceptsLightning;
  final bool acceptsOnchain;
  final String source;
  final int? osmNodeId;

  /// True when this listing is an external OpenStreetMap Bitcoin merchant without
  /// a verified Kijiji community storefront account (`ADR-0007` §9.3).
  bool get isExternalOsmMerchant =>
      !verifiedByCommunity ||
      source == 'osm_external' ||
      source == 'btcmap_regional' ||
      merchantPubkey == null ||
      merchantPubkey!.trim().isEmpty;

  /// True when public storefront coordinates are finite and within Web Mercator bounds.
  bool get hasValidCoordinates =>
      lat != null &&
      lon != null &&
      lat!.isFinite &&
      lon!.isFinite &&
      lat! >= -85.0511 &&
      lat! <= 85.0511 &&
      lon! >= -180.0 &&
      lon! <= 180.0;

  MarketMerchantItem copyWith({
    String? id,
    String? name,
    String? specialty,
    String? neighborhood,
    bool? acceptsSpark,
    bool? verified,
    String? merchantPubkey,
    String? avatarUrl,
    String? activeDiscountBadge,
    double? lat,
    double? lon,
    bool? verifiedByCommunity,
    bool? hasPublicMapPin,
    int? productCount,
    String? openingHours,
    bool? acceptsLightning,
    bool? acceptsOnchain,
    String? source,
    int? osmNodeId,
  }) {
    return MarketMerchantItem(
      id: id ?? this.id,
      name: name ?? this.name,
      specialty: specialty ?? this.specialty,
      neighborhood: neighborhood ?? this.neighborhood,
      acceptsSpark: acceptsSpark ?? this.acceptsSpark,
      verified: verified ?? this.verified,
      merchantPubkey: merchantPubkey ?? this.merchantPubkey,
      avatarUrl: avatarUrl ?? this.avatarUrl,
      activeDiscountBadge: activeDiscountBadge ?? this.activeDiscountBadge,
      lat: lat ?? this.lat,
      lon: lon ?? this.lon,
      verifiedByCommunity: verifiedByCommunity ?? this.verifiedByCommunity,
      hasPublicMapPin: hasPublicMapPin ?? this.hasPublicMapPin,
      productCount: productCount ?? this.productCount,
      openingHours: openingHours ?? this.openingHours,
      acceptsLightning: acceptsLightning ?? this.acceptsLightning,
      acceptsOnchain: acceptsOnchain ?? this.acceptsOnchain,
      source: source ?? this.source,
      osmNodeId: osmNodeId ?? this.osmNodeId,
    );
  }
}

/// Pure-Dart cache & parser for live community + OpenStreetMap Bitcoin merchant
/// payloads (`fetch_map_merchants` / `query_cached_map_merchants`).
///
/// Strictly enforces `ADR-0007` `SEC-ADR07-01` (NEVER parses or accepts any
/// server-supplied `tile_url_template`) and `SEC-SB-05` (`"null"` / empty
/// payloads clear all previously cached config & pins fail-closed).
class LiveMapMerchantsCache {
  static final RegExp _canonicalHex64 = RegExp(r'^[0-9a-f]{64}$');

  CommunityMapConfig? _config;
  final List<MarketMerchantItem> _communityMerchants = <MarketMerchantItem>[];
  final List<MarketMerchantItem> _regionalMerchants = <MarketMerchantItem>[];

  CommunityMapConfig? get config => _config;
  List<MarketMerchantItem> get communityMerchants =>
      List<MarketMerchantItem>.unmodifiable(_communityMerchants);
  List<MarketMerchantItem> get regionalMerchants =>
      List<MarketMerchantItem>.unmodifiable(_regionalMerchants);

  int get entryCount =>
      (_config != null ? 1 : 0) +
      _communityMerchants.length +
      _regionalMerchants.length;

  void clear() {
    _config = null;
    _communityMerchants.clear();
    _regionalMerchants.clear();
  }

  static String? _nonEmptyString(Object? raw) {
    if (raw == null) return null;
    final String s = raw.toString().trim();
    return s.isEmpty ? null : s;
  }

  static Map<String, dynamic>? _tryDecodeMap(Object? raw) {
    if (raw is Map<String, dynamic>) return raw;
    if (raw is Map<dynamic, dynamic>) return Map<String, dynamic>.from(raw);
    if (raw is String && raw.trim().startsWith('{')) {
      try {
        final dynamic decoded = jsonDecode(raw);
        if (decoded is Map<dynamic, dynamic>) {
          return Map<String, dynamic>.from(decoded);
        }
      } on FormatException {
        return null;
      }
    }
    return null;
  }

  /// Parses [rawPayload] and updates this cache.
  ///
  /// When [rawPayload] is `null`, empty, or `"null"`, explicitly clears all
  /// cached config & pins (`SEC-SB-05`) and returns `false`.
  bool applyPayload(
    Object? rawPayload, {
    String fallbackNeighborhood = 'Local Area',
  }) {
    if (rawPayload == null ||
        (rawPayload is String &&
            (rawPayload.trim().isEmpty || rawPayload.trim() == 'null'))) {
      clear();
      return false;
    }
    final Map<String, dynamic>? dto = _tryDecodeMap(rawPayload);
    if (dto == null) return false;

    // SEC-ADR07-01: Explicitly ignore any `tile_url_template` key if present.
    final bool tileProxyEnabled = (dto['tile_proxy_enabled'] as bool?) ?? false;

    CommunityMapConfig? parsedConfig;
    final Map<String, dynamic>? bbox = _tryDecodeMap(dto['bbox']);
    if (bbox != null) {
      final double? minLat = (bbox['min_lat'] as num?)?.toDouble();
      final double? minLon = (bbox['min_lon'] as num?)?.toDouble();
      final double? maxLat = (bbox['max_lat'] as num?)?.toDouble();
      final double? maxLon = (bbox['max_lon'] as num?)?.toDouble();
      if (minLat != null &&
          minLon != null &&
          maxLat != null &&
          maxLon != null) {
        final double centerLat =
            (bbox['center_lat'] as num?)?.toDouble() ?? ((minLat + maxLat) / 2);
        final double centerLon =
            (bbox['center_lon'] as num?)?.toDouble() ?? ((minLon + maxLon) / 2);
        final double rawMinZoom =
            ((bbox['min_zoom'] as num?)?.toDouble() ?? 10.0).clamp(10.0, 17.0);
        final double rawMaxZoom =
            ((bbox['max_zoom'] as num?)?.toDouble() ?? 17.0)
                .clamp(rawMinZoom, 17.0);
        final double rawDefaultZoom =
            ((bbox['default_zoom'] as num?)?.toDouble() ??
                    (dto['default_zoom'] as num?)?.toDouble() ??
                    14.5)
                .clamp(rawMinZoom, rawMaxZoom);
        final int? rawRadius = (bbox['radius_meters'] as num?)?.toInt() ??
            (dto['radius_meters'] as num?)?.toInt();
        final int? cleanRadius =
            (rawRadius != null && rawRadius > 0) ? rawRadius : null;
        final CommunityMapConfig candidate = CommunityMapConfig(
          tileProxyEnabled: tileProxyEnabled,
          centerLat: centerLat,
          centerLon: centerLon,
          defaultZoom: rawDefaultZoom,
          minZoom: rawMinZoom,
          maxZoom: rawMaxZoom,
          southLat: minLat,
          westLon: minLon,
          northLat: maxLat,
          eastLon: maxLon,
          radiusMeters: cleanRadius,
        );
        if (candidate.hasValidBounds) {
          parsedConfig = candidate;
        }
      }
    }

    final List<MarketMerchantItem> communityPins = <MarketMerchantItem>[];
    final List<MarketMerchantItem> regionalPins = <MarketMerchantItem>[];
    final Set<String> seenCommunityIds = <String>{};
    final Set<String> seenRegionalIds = <String>{};
    final dynamic rawMerchants = dto['merchants'];
    if (rawMerchants is List<dynamic>) {
      for (int i = 0; i < rawMerchants.length; i++) {
        final Map<String, dynamic>? m = _tryDecodeMap(rawMerchants[i]);
        if (m == null) continue;
        final String rawSource =
            (m['source'] ?? '').toString().trim().toLowerCase();
        final bool isCommunityVerified = rawSource == 'community_verified' &&
            (m['verified_by_community'] as bool?) == true;
        final String normalizedSource =
            isCommunityVerified ? 'community_verified' : 'osm_external';
        final String? rawPubkey =
            _nonEmptyString(m['merchant_pubkey'])?.toLowerCase();
        final String? canonicalPubkey =
            (rawPubkey != null && _canonicalHex64.hasMatch(rawPubkey))
                ? rawPubkey
                : null;
        final double? rawLat = (m['lat'] as num?)?.toDouble();
        final double? rawLon = (m['lon'] as num?)?.toDouble();
        final bool hasCoords = rawLat != null &&
            rawLon != null &&
            rawLat.isFinite &&
            rawLon.isFinite &&
            rawLat >= -85.0511 &&
            rawLat <= 85.0511 &&
            rawLon >= -180.0 &&
            rawLon <= 180.0;
        final String cleanName =
            _nonEmptyString(m['name']) ?? 'Bitcoin Merchant';
        final String cleanCategory = _nonEmptyString(m['category']) ??
            (isCommunityVerified
                ? 'Verified Community Merchant'
                : 'OpenStreetMap Bitcoin Shop');
        final String? rawNeighborhood = _nonEmptyString(m['neighborhood']);
        final String? rawLandmark = _nonEmptyString(m['landmark_label']);
        final String? safeLandmark = (rawLandmark != null &&
                !rawLandmark.toLowerCase().contains('btcmap'))
            ? rawLandmark
            : null;
        final String cleanNeighborhood =
            rawNeighborhood ?? safeLandmark ?? fallbackNeighborhood;
        final String cleanOpeningHours =
            _nonEmptyString(m['opening_hours']) ?? '';
        final bool acceptsLightning =
            (m['accepts_lightning'] as bool?) ?? isCommunityVerified;
        final bool acceptsOnchain = (m['accepts_onchain'] as bool?) ?? false;
        final int? osmNodeId = (m['osm_node_id'] as num?)?.toInt();
        final String cleanId = _nonEmptyString(m['id']) ??
            (osmNodeId != null ? 'osm_$osmNodeId' : 'map_pin_$i');

        final MarketMerchantItem item = MarketMerchantItem(
          id: cleanId,
          name: cleanName,
          merchantPubkey: isCommunityVerified ? canonicalPubkey : null,
          specialty: cleanCategory,
          neighborhood: cleanNeighborhood,
          acceptsSpark: isCommunityVerified,
          verified: isCommunityVerified,
          verifiedByCommunity: isCommunityVerified,
          lat: hasCoords ? rawLat : null,
          lon: hasCoords ? rawLon : null,
          hasPublicMapPin: hasCoords,
          productCount: 0,
          openingHours: cleanOpeningHours,
          acceptsLightning: acceptsLightning,
          acceptsOnchain: acceptsOnchain,
          source: normalizedSource,
          osmNodeId: osmNodeId,
        );
        if (isCommunityVerified) {
          if (seenCommunityIds.add(cleanId)) {
            communityPins.add(item);
          }
        } else {
          if (seenRegionalIds.add(cleanId)) {
            regionalPins.add(item);
          }
        }
      }
    }

    _config = parsedConfig;
    _communityMerchants
      ..clear()
      ..addAll(communityPins);
    _regionalMerchants
      ..clear()
      ..addAll(regionalPins);
    return true;
  }
}

/// Course provenance mode matching Rust `ADR-0006` §9 wire names.
enum CourseProvenanceMode {
  local('local', 'Local'),
  liveMirror('live_mirror', 'Live Mirror'),
  forkAdapt('fork_adapt', 'Adapted');

  const CourseProvenanceMode(this.wireName, this.label);
  final String wireName;
  final String label;

  static CourseProvenanceMode fromWire(Object? raw) {
    switch ((raw ?? '').toString().trim().toLowerCase()) {
      case 'live_mirror':
      case 'livemirror':
        return CourseProvenanceMode.liveMirror;
      case 'fork_adapt':
      case 'forkadapt':
        return CourseProvenanceMode.forkAdapt;
      case 'local':
      default:
        return CourseProvenanceMode.local;
    }
  }
}

/// Capped non-custodial Learn & Earn reward status (`ADR-0006` §9.3, `SEC-P2-001`).
enum ClassroomRewardStatus {
  none('none', ''),
  pendingEducatorApproval(
    'pending_educator_approval',
    'Pending educator approval',
  ),
  paid('paid', 'Reward paid'),
  spotsFilled('spots_filled', 'All reward spots filled');

  const ClassroomRewardStatus(this.wireName, this.label);
  final String wireName;
  final String label;

  static ClassroomRewardStatus fromWire(Object? raw) {
    switch ((raw ?? '').toString().trim().toLowerCase()) {
      case 'pending_educator_approval':
      case 'pendingeducatorapproval':
        return ClassroomRewardStatus.pendingEducatorApproval;
      case 'paid':
        return ClassroomRewardStatus.paid;
      case 'spots_filled':
      case 'spotsfilled':
        return ClassroomRewardStatus.spotsFilled;
      case 'none':
      default:
        return ClassroomRewardStatus.none;
    }
  }
}

/// Fail-closed per-course role access gate mirroring Rust `can_learner_access_course` (`ADR-0006` §9.1).
///
/// Returns `false` if either [allowedRoles] or [callerRoles] is empty; returns `true`
/// ONLY when the normalized case-insensitive intersection is non-empty.
bool canLearnerAccessCourse(
  List<String> allowedRoles,
  List<String> callerRoles,
) {
  if (allowedRoles.isEmpty || callerRoles.isEmpty) {
    return false;
  }
  final Set<String> normalizedAllowed = allowedRoles
      .map((String role) => role.trim().toLowerCase())
      .where((String role) => role.isNotEmpty)
      .toSet();
  if (normalizedAllowed.isEmpty) {
    return false;
  }
  for (final String caller in callerRoles) {
    final String normalizedCaller = caller.trim().toLowerCase();
    if (normalizedCaller.isNotEmpty &&
        normalizedAllowed.contains(normalizedCaller)) {
      return true;
    }
  }
  return false;
}

/// Single choice inside an offline `quiz_schema_v1` question.
class ClassroomQuizChoiceModel {
  const ClassroomQuizChoiceModel({
    required this.id,
    required this.text,
  });

  final String id;
  final String text;
}

/// Single question inside an offline `quiz_schema_v1` mastery check.
class ClassroomQuizQuestionModel {
  const ClassroomQuizQuestionModel({
    required this.id,
    required this.prompt,
    required this.choices,
    required this.correctChoiceId,
    this.explanation = '',
  });

  final String id;
  final String prompt;
  final List<ClassroomQuizChoiceModel> choices;
  final String correctChoiceId;
  final String explanation;

  int get correctChoiceIndex {
    final int idx = choices.indexWhere(
      (ClassroomQuizChoiceModel c) => c.id == correctChoiceId,
    );
    return idx >= 0 ? idx : 0;
  }
}

/// Deterministic offline `quiz_schema_v1` model matching Rust `evaluate_quiz_v1`.
class ClassroomQuizModel {
  const ClassroomQuizModel({
    required this.quizId,
    required this.questions,
    this.passThresholdPct = 70,
  });

  final String quizId;
  final List<ClassroomQuizQuestionModel> questions;
  final int passThresholdPct;

  /// Evaluates [answers] (`questionId -> choiceId`) using integer math identical to Rust `evaluate_quiz_v1`.
  ({int scorePct, bool passed, Map<String, bool> perQuestion}) evaluate(
    Map<String, String> answers,
  ) {
    if (questions.isEmpty) {
      return (
        scorePct: 100,
        passed: true,
        perQuestion: const <String, bool>{},
      );
    }
    int correctCount = 0;
    final Map<String, bool> perQuestion = <String, bool>{};
    for (final ClassroomQuizQuestionModel q in questions) {
      final bool isRight = answers[q.id] == q.correctChoiceId;
      perQuestion[q.id] = isRight;
      if (isRight) {
        correctCount++;
      }
    }
    final int scorePct = (correctCount * 100) ~/ questions.length;
    return (
      scorePct: scorePct,
      passed: scorePct >= passThresholdPct,
      perQuestion: Map<String, bool>.unmodifiable(perQuestion),
    );
  }
}

/// Ordered Classroom course module/section (`ADR-0006` §17.1 & §17.4).
class ClassroomModuleModel {
  const ClassroomModuleModel({
    required this.id,
    required this.title,
    required this.order,
  });

  final String id;
  final String title;
  final int order;
}

/// Rich offline-first Nostr `kind:30023` Classroom Lesson (`ADR-0006` §9 & §17.4).
class ClassroomLessonModel {
  const ClassroomLessonModel({
    required this.id,
    required this.courseId,
    required this.title,
    required this.summary,
    required this.durationLabel,
    required this.formatLabel,
    required this.markdownBody,
    this.isCompleted = false,
    this.isDripLocked = false,
    this.dripUnlockDaysRemaining,
    this.hasAssignment = false,
    this.audioUrl,
    this.audioDurationLabel,
    this.pdfUrl,
    this.pdfTitle,
    this.pdfSizeLabel,
    this.blossomVideoUrl,
    this.quiz,
    this.lastQuizScorePct,
    this.status = 'published',
    this.publishAtUnix,
    this.moduleId,
    String? lockState,
    String? lockReason,
    this.unlockAtUnix,
    int? unlockInDays,
    this.prerequisiteLessonId,
    this.prerequisiteTitle,
    this.videoUrl,
    this.audioDurationSecs,
    this.quizRequiredToAdvance = false,
    this.quizPassed = false,
    this.bestQuizScorePct,
    this.completedAtUnix,
  })  : lockState = lockState ?? (isDripLocked ? 'locked' : 'unlocked'),
        lockReason = lockReason ?? (isDripLocked ? 'scheduled_date' : 'unlocked'),
        unlockInDays = unlockInDays ?? (dripUnlockDaysRemaining ?? 0);

  final String id;
  final String courseId;
  final String title;
  final String summary;
  final String durationLabel;
  final String formatLabel;
  final String markdownBody;
  final bool isCompleted;
  final bool isDripLocked;
  final int? dripUnlockDaysRemaining;
  final bool hasAssignment;
  final String? audioUrl;
  final String? audioDurationLabel;
  final String? pdfUrl;
  final String? pdfTitle;
  final String? pdfSizeLabel;
  final String? blossomVideoUrl;
  final ClassroomQuizModel? quiz;
  final int? lastQuizScorePct;
  final String status;
  final int? publishAtUnix;
  final String? moduleId;
  final String lockState;
  final String lockReason;
  final int? unlockAtUnix;
  final int unlockInDays;
  final String? prerequisiteLessonId;
  final String? prerequisiteTitle;
  final String? videoUrl;
  final int? audioDurationSecs;
  final bool quizRequiredToAdvance;
  final bool quizPassed;
  final int? bestQuizScorePct;
  final int? completedAtUnix;

  bool get isLocked => lockState == 'locked' || isDripLocked;

  bool get hasAudio =>
      (audioUrl != null && audioUrl!.trim().isNotEmpty) ||
      (audioDurationLabel != null && audioDurationLabel!.trim().isNotEmpty) ||
      (audioDurationSecs != null && audioDurationSecs! > 0);

  bool get hasPdf =>
      (pdfUrl != null && pdfUrl!.trim().isNotEmpty) ||
      (pdfTitle != null && pdfTitle!.trim().isNotEmpty);

  bool get hasYoutubeVideo =>
      videoUrl != null && videoUrl!.trim().isNotEmpty;

  bool get hasBlossomVideo =>
      blossomVideoUrl != null && blossomVideoUrl!.trim().isNotEmpty;

  bool get hasQuiz => quiz != null && quiz!.questions.isNotEmpty;

  String get dripStatusLabel {
    if (!isLocked) {
      return isCompleted ? 'Completed' : 'Ready';
    }
    final int days = unlockInDays > 0
        ? unlockInDays
        : (dripUnlockDaysRemaining ?? 0);
    if (days > 0) {
      return days == 1 ? 'Unlocks in 1 day' : 'Unlocks in $days days';
    }
    return 'Unlocks soon';
  }

  ClassroomLessonModel copyWith({
    String? id,
    String? courseId,
    String? title,
    String? summary,
    String? durationLabel,
    String? formatLabel,
    String? markdownBody,
    bool? isCompleted,
    bool? isDripLocked,
    int? dripUnlockDaysRemaining,
    bool? hasAssignment,
    String? audioUrl,
    String? audioDurationLabel,
    String? pdfUrl,
    String? pdfTitle,
    String? pdfSizeLabel,
    String? blossomVideoUrl,
    ClassroomQuizModel? quiz,
    int? lastQuizScorePct,
    String? status,
    int? publishAtUnix,
    String? moduleId,
    String? lockState,
    String? lockReason,
    int? unlockAtUnix,
    int? unlockInDays,
    String? prerequisiteLessonId,
    String? prerequisiteTitle,
    String? videoUrl,
    int? audioDurationSecs,
    bool? quizRequiredToAdvance,
    bool? quizPassed,
    int? bestQuizScorePct,
    int? completedAtUnix,
  }) {
    final bool nextIsDripLocked = isDripLocked ?? this.isDripLocked;
    final String nextLockState = lockState ??
        (isDripLocked != null
            ? (nextIsDripLocked ? 'locked' : 'unlocked')
            : this.lockState);
    return ClassroomLessonModel(
      id: id ?? this.id,
      courseId: courseId ?? this.courseId,
      title: title ?? this.title,
      summary: summary ?? this.summary,
      durationLabel: durationLabel ?? this.durationLabel,
      formatLabel: formatLabel ?? this.formatLabel,
      markdownBody: markdownBody ?? this.markdownBody,
      isCompleted: isCompleted ?? this.isCompleted,
      isDripLocked: nextIsDripLocked,
      dripUnlockDaysRemaining:
          dripUnlockDaysRemaining ?? this.dripUnlockDaysRemaining,
      hasAssignment: hasAssignment ?? this.hasAssignment,
      audioUrl: audioUrl ?? this.audioUrl,
      audioDurationLabel: audioDurationLabel ?? this.audioDurationLabel,
      pdfUrl: pdfUrl ?? this.pdfUrl,
      pdfTitle: pdfTitle ?? this.pdfTitle,
      pdfSizeLabel: pdfSizeLabel ?? this.pdfSizeLabel,
      blossomVideoUrl: blossomVideoUrl ?? this.blossomVideoUrl,
      quiz: quiz ?? this.quiz,
      lastQuizScorePct: lastQuizScorePct ?? this.lastQuizScorePct,
      status: status ?? this.status,
      publishAtUnix: publishAtUnix ?? this.publishAtUnix,
      moduleId: moduleId ?? this.moduleId,
      lockState: nextLockState,
      lockReason: lockReason ?? this.lockReason,
      unlockAtUnix: unlockAtUnix ?? this.unlockAtUnix,
      unlockInDays: unlockInDays ?? this.unlockInDays,
      prerequisiteLessonId: prerequisiteLessonId ?? this.prerequisiteLessonId,
      prerequisiteTitle: prerequisiteTitle ?? this.prerequisiteTitle,
      videoUrl: videoUrl ?? this.videoUrl,
      audioDurationSecs: audioDurationSecs ?? this.audioDurationSecs,
      quizRequiredToAdvance:
          quizRequiredToAdvance ?? this.quizRequiredToAdvance,
      quizPassed: quizPassed ?? this.quizPassed,
      bestQuizScorePct: bestQuizScorePct ?? this.bestQuizScorePct,
      completedAtUnix: completedAtUnix ?? this.completedAtUnix,
    );
  }

  /// Backward-compatible projection for `HomeTabBody` (`NextClassroomLessonHomeTile`) & Slice 4 flows.
  ClassroomTrackItem toLegacyTrackItem() {
    final ClassroomQuizQuestionModel? firstQ =
        quiz != null && quiz!.questions.isNotEmpty
            ? quiz!.questions.first
            : null;
    return ClassroomTrackItem(
      id: id,
      courseId: courseId,
      title: title,
      summary: summary,
      durationLabel: durationLabel,
      formatLabel: formatLabel,
      statusLabel: isCompleted
          ? 'Completed'
          : (isLocked ? dripStatusLabel : 'In Progress'),
      isCompleted: isCompleted,
      isDripLocked: isLocked,
      lessonBodyPlainText: markdownBody,
      quizQuestion: firstQ?.prompt ?? '',
      quizChoices: firstQ != null
          ? firstQ.choices
              .map((ClassroomQuizChoiceModel c) => c.text)
              .toList(growable: false)
          : const <String>[],
      correctChoiceIndex: firstQ?.correctChoiceIndex ?? 0,
      quizExplanation: firstQ?.explanation ?? '',
    );
  }
}

/// Role-scoped Nostr `kind:30004` Classroom Course (`ADR-0006` §9 & §17.4).
class ClassroomCourseModel {
  const ClassroomCourseModel({
    required this.id,
    required this.title,
    required this.description,
    this.coverImageUrl,
    this.coverAssetPath,
    required this.allowedRoles,
    this.provenanceMode = CourseProvenanceMode.local,
    this.originCommunity = '',
    this.editedByCommunity,
    this.educatorPubkeys = const <String>[],
    this.savedOffline = false,
    this.rewardSats = 0,
    this.rewardMaxSpots = 0,
    this.rewardSpotsClaimed = 0,
    this.rewardStatus = ClassroomRewardStatus.none,
    this.certificateId,
    this.certificateShowOnProfile = false,
    this.status = 'published',
    this.publishAtUnix,
    this.pacingMode = 'free',
    this.requireSequentialOrder = false,
    this.requireQuizPass = false,
    this.cohortStartUnix,
    this.enrolledAtUnix,
    this.modules = const <ClassroomModuleModel>[],
    this.lessons = const <ClassroomLessonModel>[],
  });

  final String id;
  final String title;
  final String description;
  final String? coverImageUrl;
  final String? coverAssetPath;
  final List<String> allowedRoles;
  final CourseProvenanceMode provenanceMode;
  final String originCommunity;
  final String? editedByCommunity;
  final List<String> educatorPubkeys;
  final bool savedOffline;
  final int rewardSats;
  final int rewardMaxSpots;
  final int rewardSpotsClaimed;
  final ClassroomRewardStatus rewardStatus;
  final String? certificateId;
  final bool certificateShowOnProfile;
  final String status;
  final int? publishAtUnix;
  final String pacingMode;
  final bool requireSequentialOrder;
  final bool requireQuizPass;
  final int? cohortStartUnix;
  final int? enrolledAtUnix;
  final List<ClassroomModuleModel> modules;
  final List<ClassroomLessonModel> lessons;

  int get completedLessonsCount =>
      lessons.where((ClassroomLessonModel l) => l.isCompleted).length;

  int get totalLessonsCount => lessons.length;

  double get progressFraction => totalLessonsCount <= 0
      ? 0.0
      : (completedLessonsCount / totalLessonsCount).clamp(0.0, 1.0);

  bool get isCompleted =>
      lessons.isNotEmpty && completedLessonsCount == totalLessonsCount;

  ClassroomLessonModel? get nextActiveLesson {
    for (final ClassroomLessonModel lesson in lessons) {
      if (!lesson.isCompleted &&
          lesson.lockState == 'unlocked' &&
          !lesson.isDripLocked) {
        return lesson;
      }
    }
    return null;
  }

  bool get isInProgress =>
      completedLessonsCount > 0 && !isCompleted && nextActiveLesson != null;

  bool get isOpenToTourists => allowedRoles.any(
        (String role) => role.trim().toLowerCase() == 'tourist',
      );

  int get rewardSpotsRemaining {
    if (rewardMaxSpots <= 0) return 0;
    final int remaining = rewardMaxSpots - rewardSpotsClaimed;
    return remaining < 0 ? 0 : remaining;
  }

  bool get hasOpenRewardPool =>
      rewardSats > 0 &&
      rewardSpotsRemaining > 0 &&
      rewardStatus != ClassroomRewardStatus.spotsFilled &&
      rewardStatus != ClassroomRewardStatus.paid;

  String get provenanceLabel {
    final String origin = originCommunity.trim();
    final String? editedBy = editedByCommunity?.trim();
    if (provenanceMode == CourseProvenanceMode.forkAdapt &&
        origin.isNotEmpty &&
        editedBy != null &&
        editedBy.isNotEmpty) {
      return 'Adapted from $origin · Edited by $editedBy';
    }
    if (origin.isNotEmpty) {
      return 'Course by $origin';
    }
    return '';
  }

  ClassroomCourseModel copyWith({
    String? id,
    String? title,
    String? description,
    String? coverImageUrl,
    String? coverAssetPath,
    List<String>? allowedRoles,
    CourseProvenanceMode? provenanceMode,
    String? originCommunity,
    String? editedByCommunity,
    List<String>? educatorPubkeys,
    bool? savedOffline,
    int? rewardSats,
    int? rewardMaxSpots,
    int? rewardSpotsClaimed,
    ClassroomRewardStatus? rewardStatus,
    String? certificateId,
    bool? certificateShowOnProfile,
    String? status,
    int? publishAtUnix,
    String? pacingMode,
    bool? requireSequentialOrder,
    bool? requireQuizPass,
    int? cohortStartUnix,
    int? enrolledAtUnix,
    List<ClassroomModuleModel>? modules,
    List<ClassroomLessonModel>? lessons,
  }) {
    return ClassroomCourseModel(
      id: id ?? this.id,
      title: title ?? this.title,
      description: description ?? this.description,
      coverImageUrl: coverImageUrl ?? this.coverImageUrl,
      coverAssetPath: coverAssetPath ?? this.coverAssetPath,
      allowedRoles: allowedRoles ?? this.allowedRoles,
      provenanceMode: provenanceMode ?? this.provenanceMode,
      originCommunity: originCommunity ?? this.originCommunity,
      editedByCommunity: editedByCommunity ?? this.editedByCommunity,
      educatorPubkeys: educatorPubkeys ?? this.educatorPubkeys,
      savedOffline: savedOffline ?? this.savedOffline,
      rewardSats: rewardSats ?? this.rewardSats,
      rewardMaxSpots: rewardMaxSpots ?? this.rewardMaxSpots,
      rewardSpotsClaimed: rewardSpotsClaimed ?? this.rewardSpotsClaimed,
      rewardStatus: rewardStatus ?? this.rewardStatus,
      certificateId: certificateId ?? this.certificateId,
      certificateShowOnProfile:
          certificateShowOnProfile ?? this.certificateShowOnProfile,
      status: status ?? this.status,
      publishAtUnix: publishAtUnix ?? this.publishAtUnix,
      pacingMode: pacingMode ?? this.pacingMode,
      requireSequentialOrder:
          requireSequentialOrder ?? this.requireSequentialOrder,
      requireQuizPass: requireQuizPass ?? this.requireQuizPass,
      cohortStartUnix: cohortStartUnix ?? this.cohortStartUnix,
      enrolledAtUnix: enrolledAtUnix ?? this.enrolledAtUnix,
      modules: modules ?? this.modules,
      lessons: lessons ?? this.lessons,
    );
  }
}

/// Earned `NIP-58` digital Classroom Certificate (`ADR-0006` §9.3).
class ClassroomCertificateModel {
  const ClassroomCertificateModel({
    required this.certificateId,
    required this.courseId,
    required this.courseTitle,
    required this.communityName,
    required this.educatorName,
    required this.issuedAtUnix,
    this.showOnProfile = false,
    this.rewardSats = 0,
    this.rewardStatus = ClassroomRewardStatus.none,
  });

  final String certificateId;
  final String courseId;
  final String courseTitle;
  final String communityName;
  final String educatorName;
  final int issuedAtUnix;
  final bool showOnProfile;
  final int rewardSats;
  final ClassroomRewardStatus rewardStatus;

  ClassroomCertificateModel copyWith({
    bool? showOnProfile,
    int? rewardSats,
    ClassroomRewardStatus? rewardStatus,
  }) {
    return ClassroomCertificateModel(
      certificateId: certificateId,
      courseId: courseId,
      courseTitle: courseTitle,
      communityName: communityName,
      educatorName: educatorName,
      issuedAtUnix: issuedAtUnix,
      showOnProfile: showOnProfile ?? this.showOnProfile,
      rewardSats: rewardSats ?? this.rewardSats,
      rewardStatus: rewardStatus ?? this.rewardStatus,
    );
  }
}

/// Result of completing a Classroom lesson or submitting a `quiz_schema_v1` check.
class ClassroomLessonCompletionResult {
  const ClassroomLessonCompletionResult({
    required this.courseId,
    required this.lessonId,
    required this.completed,
    required this.scorePct,
    required this.passed,
    required this.progressReceiptEncrypted,
    required this.progressRecipientCount,
    required this.courseCompletedNow,
    this.certificate,
    this.errorCode,
    this.message = '',
  });

  final String courseId;
  final String lessonId;
  final bool completed;
  final int scorePct;
  final bool passed;
  final bool progressReceiptEncrypted;
  final int progressRecipientCount;
  final bool courseCompletedNow;
  final ClassroomCertificateModel? certificate;
  final String? errorCode;
  final String message;
}

/// Result of submitting encrypted E2EE `Ask Educator / Submit Homework` (`NIP-17`/`NIP-44`).
class ClassroomHomeworkResult {
  const ClassroomHomeworkResult({
    required this.success,
    required this.message,
    required this.recipientCount,
    this.errorCode,
  });

  final bool success;
  final String message;
  final int recipientCount;
  final String? errorCode;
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
    this.courseId = '',
    this.lessonBodyPlainText = '',
    this.quizQuestion = '',
    this.quizChoices = const <String>[],
    this.correctChoiceIndex = 0,
    this.quizExplanation = '',
  });

  final String id;
  final String courseId;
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
    String? courseId,
  }) {
    return ClassroomTrackItem(
      id: id,
      courseId: courseId ?? this.courseId,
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
    this.permanentLud16,
    this.communityAliasLud16,
    this.activeAddressSource = ActiveLightningAddressSource.permanentKijiji,
    this.fallbackNotice,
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
    this.authoritativeRole,
    this.isVerifiedMerchant = false,
    this.isCommunitySteward = false,
    this.linkedShopPubkey,
    this.linkedOwnerPubkey,
    this.payoutTargetChangedRecently = false,
    this.payoutTargetUpdatedAtUnix,
    this.isFollowing = false,
    bool? syncProfileToPublicNostr,
  }) : syncProfileToPublicNostr =
            isShopProfile ? false : (syncProfileToPublicNostr ?? false);

  final String pubkey;
  final bool isShopProfile;
  final String displayName;
  final String? handle;
  final String? lud16;
  final String lud16State;
  final String addressRailMode;
  final String? permanentLud16;
  final String? communityAliasLud16;
  final ActiveLightningAddressSource activeAddressSource;
  final String? fallbackNotice;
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

  /// Canonical authoritative community role wire tag hydrated from Rust/community
  /// state (e.g. `verified_merchant`, `owner`, `board_admin`, `moderator`), or `null`
  /// when unavailable (`MED-05`).
  final String? authoritativeRole;

  /// Authoritative Verified Merchant flag hydrated from structured slot/role data (`MED-05`).
  final bool isVerifiedMerchant;

  /// Authoritative Community Steward flag (`Owner`/`BoardAdmin`/`Moderator`) (`MED-05`).
  final bool isCommunitySteward;
  final String? linkedShopPubkey;
  final String? linkedOwnerPubkey;
  final bool payoutTargetChangedRecently;
  final int? payoutTargetUpdatedAtUnix;
  final bool isFollowing;

  /// Decision A1: Whether Personal `kind:0` profile metadata & avatar/cover sync
  /// to global public Nostr relays & Public Blossom (defaults `true` for Personal,
  /// ALWAYS `false` for Shop).
  final bool syncProfileToPublicNostr;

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
    String? permanentLud16,
    bool clearPermanentLud16 = false,
    String? communityAliasLud16,
    bool clearCommunityAliasLud16 = false,
    ActiveLightningAddressSource? activeAddressSource,
    String? fallbackNotice,
    bool clearFallbackNotice = false,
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
    String? authoritativeRole,
    bool clearAuthoritativeRole = false,
    bool? isVerifiedMerchant,
    bool? isCommunitySteward,
    String? linkedShopPubkey,
    String? linkedOwnerPubkey,
    bool? payoutTargetChangedRecently,
    int? payoutTargetUpdatedAtUnix,
    bool clearPayoutTargetUpdatedAtUnix = false,
    bool? isFollowing,
    bool? syncProfileToPublicNostr,
  }) {
    final bool nextIsShop = isShopProfile ?? this.isShopProfile;
    return UserProfileModel(
      pubkey: pubkey ?? this.pubkey,
      isShopProfile: nextIsShop,
      displayName: displayName ?? this.displayName,
      handle: clearHandle ? null : (handle ?? this.handle),
      lud16: clearLud16 ? null : (lud16 ?? this.lud16),
      lud16State: lud16State ?? this.lud16State,
      addressRailMode: addressRailMode ?? this.addressRailMode,
      permanentLud16: clearPermanentLud16
          ? null
          : (permanentLud16 ?? this.permanentLud16),
      communityAliasLud16: clearCommunityAliasLud16
          ? null
          : (communityAliasLud16 ?? this.communityAliasLud16),
      activeAddressSource: activeAddressSource ?? this.activeAddressSource,
      fallbackNotice: clearFallbackNotice
          ? null
          : (fallbackNotice ?? this.fallbackNotice),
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
      authoritativeRole: clearAuthoritativeRole
          ? null
          : (authoritativeRole ?? this.authoritativeRole),
      isVerifiedMerchant: isVerifiedMerchant ?? this.isVerifiedMerchant,
      isCommunitySteward: isCommunitySteward ?? this.isCommunitySteward,
      linkedShopPubkey: linkedShopPubkey ?? this.linkedShopPubkey,
      linkedOwnerPubkey: linkedOwnerPubkey ?? this.linkedOwnerPubkey,
      payoutTargetChangedRecently:
          payoutTargetChangedRecently ?? this.payoutTargetChangedRecently,
      payoutTargetUpdatedAtUnix: clearPayoutTargetUpdatedAtUnix
          ? null
          : (payoutTargetUpdatedAtUnix ?? this.payoutTargetUpdatedAtUnix),
      isFollowing: isFollowing ?? this.isFollowing,
      syncProfileToPublicNostr: nextIsShop
          ? false
          : (syncProfileToPublicNostr ?? this.syncProfileToPublicNostr),
    );
  }
}

/// Result of querying public Nostr relays for the user's own `kind:0` metadata
/// (`hydrate_own_profile_from_public_relays`, Sprint D Decision A1/A2).
class ProfileHydrationResult {
  const ProfileHydrationResult({
    required this.success,
    required this.hydrated,
    required this.message,
    this.displayName,
    this.about,
    this.pictureUrl,
    this.bannerUrl,
    this.website,
    this.lud16,
    this.nip05,
    this.appliedExternalLud16 = false,
    this.profile,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final bool hydrated;
  final String message;
  final String? displayName;
  final String? about;
  final String? pictureUrl;
  final String? bannerUrl;
  final String? website;
  final String? lud16;
  final String? nip05;
  final bool appliedExternalLud16;
  final UserProfileModel? profile;
  final String? errorCode;
  final String? traceId;
}

/// Multi-community summary & closed invite non-PII preview DTO.
class CommunitySummaryModel {
  const CommunitySummaryModel({
    required this.id,
    required this.name,
    required this.shortName,
    required this.relayUrl,
    this.blossomUrl,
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
    this.marketCategories = marketListingCategories,
    this.defaultLanguage,
    this.touristCanPostGeneral = false,
    this.avatarImageUrl,
    this.bannerImageUrl,
  });

  final String id;
  final String name;
  final String shortName;
  final String relayUrl;
  final String? blossomUrl;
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

  /// Community-configurable Market categories hydrated from Rust `CommunityStateDto.market_categories`
  /// (falling back to the 12 default [marketListingCategories] when empty/absent).
  final List<String> marketCategories;

  /// BCP-47 default community language hydrated from live NIP-11 (`ADR-0006 §15.2`).
  final String? defaultLanguage;

  /// Live policy toggle hydrated from NIP-11 (`tourist_can_post_general`, `ADR-0006 §15.2`).
  final bool touristCanPostGeneral;

  /// Optional pinned Blossom community avatar URL hydrated from live NIP-11 (`ADR-0006 §15.2`).
  final String? avatarImageUrl;

  /// Optional pinned Blossom community banner URL hydrated from live NIP-11 (`ADR-0006 §15.2`).
  final String? bannerImageUrl;

  /// Effective non-empty Market categories for this community.
  List<String> get effectiveMarketCategories =>
      resolveMarketCategories(marketCategories);

  /// Parses raw JSON `market_categories` arrays from Rust `CommunityStateDto`,
  /// falling back to the 12 defaults when null, malformed, or empty.
  static List<String> parseMarketCategories(Object? raw) {
    if (raw is List<dynamic>) {
      final List<String> items = raw
          .map((dynamic e) => e?.toString().trim() ?? '')
          .where((String s) => s.isNotEmpty)
          .toList(growable: false);
      return resolveMarketCategories(items);
    }
    return marketListingCategories;
  }

  String get displayDomainLabel =>
      isMockupFallbackDomain ? 'Demo domain · $lnurlDomain' : lnurlDomain;

  CommunitySummaryModel copyWith({
    bool? isJoined,
    String? relayUrl,
    String? blossomUrl,
    String? lnurlDomain,
    bool? isMockupFallbackDomain,
    int? cityTemperatureCelsius,
    List<String>? marketCategories,
    String? localCurrency,
    String? welcomeSummary,
    String? defaultLanguage,
    bool? touristCanPostGeneral,
    String? avatarImageUrl,
    String? bannerImageUrl,
  }) {
    return CommunitySummaryModel(
      id: id,
      name: name,
      shortName: shortName,
      relayUrl: relayUrl ?? this.relayUrl,
      blossomUrl: blossomUrl ?? this.blossomUrl,
      lnurlDomain: lnurlDomain ?? this.lnurlDomain,
      addressRailMode: addressRailMode,
      isMockupFallbackDomain:
          isMockupFallbackDomain ?? this.isMockupFallbackDomain,
      approxMemberCount: approxMemberCount,
      verifiedMerchantCount: verifiedMerchantCount,
      weatherCode: weatherCode,
      localCurrency: localCurrency ?? this.localCurrency,
      welcomeSummary: welcomeSummary ?? this.welcomeSummary,
      isJoined: isJoined ?? this.isJoined,
      cityTemperatureCelsius:
          cityTemperatureCelsius ?? this.cityTemperatureCelsius,
      marketCategories: marketCategories != null
          ? resolveMarketCategories(marketCategories)
          : this.marketCategories,
      defaultLanguage: defaultLanguage ?? this.defaultLanguage,
      touristCanPostGeneral:
          touristCanPostGeneral ?? this.touristCanPostGeneral,
      avatarImageUrl: avatarImageUrl ?? this.avatarImageUrl,
      bannerImageUrl: bannerImageUrl ?? this.bannerImageUrl,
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
    this.pendingLocalOutboxCount = 0,
    this.pendingPublicOutboxCount = 0,
    required this.revokedOrClosed,
    this.lastErrorCode,
    required this.isLiveNetworkEnabled,
  });

  factory SyncStatusDto.fromJson(Map<String, dynamic> json) {
    final String? errCode = (json['last_error_code'] as String?)?.trim();
    final int total = (json['pending_outbox_count'] as num?)?.toInt() ?? 0;
    final int? local = (json['pending_local_outbox_count'] as num?)?.toInt();
    final int? pub = (json['pending_public_outbox_count'] as num?)?.toInt();
    return SyncStatusDto(
      connectivity: parseSyncConnectivityState(json['connectivity']),
      activeRelayUrl: (json['active_relay_url'] ?? '').toString(),
      activeBlossomUrl: (json['active_blossom_url'] ?? '').toString(),
      lastSyncUnix: (json['last_sync_unix'] as num?)?.toInt(),
      pendingOutboxCount: total,
      pendingLocalOutboxCount: local ?? total,
      pendingPublicOutboxCount: pub ?? 0,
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
  final int pendingLocalOutboxCount;
  final int pendingPublicOutboxCount;
  final bool revokedOrClosed;
  final String? lastErrorCode;
  final bool isLiveNetworkEnabled;

  SyncStatusDto copyWith({
    SyncConnectivityState? connectivity,
    String? activeRelayUrl,
    String? activeBlossomUrl,
    int? lastSyncUnix,
    int? pendingOutboxCount,
    int? pendingLocalOutboxCount,
    int? pendingPublicOutboxCount,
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
      pendingLocalOutboxCount:
          pendingLocalOutboxCount ?? this.pendingLocalOutboxCount,
      pendingPublicOutboxCount:
          pendingPublicOutboxCount ?? this.pendingPublicOutboxCount,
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
      fullUrl: (json['full_url'] ?? json['url'] ?? '').toString(),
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

/// Strictly parses `nostr+community://`, `wss://`, `https://`, or bare public FQDN
/// community address / invite URI (auto-prepending `wss://` for bare hostnames, `M1`).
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
  String candidate = trimmed;
  // M1: Accept bare public hostnames (e.g. `relay.community.example`) with no
  // `://` scheme, no `:`, no `@`, and at least one `.` by prepending `wss://`
  // before running strict host/port/path/query validation.
  if (!candidate.contains('://') &&
      !candidate.contains(':') &&
      !candidate.contains('@') &&
      candidate.contains('.')) {
    candidate = 'wss://$candidate';
  }
  final Uri? uri = Uri.tryParse(candidate);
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

// ============================================================================
// Milestone 2 · Slice M2.3 Models (`ARCH-M2S3-001` §§1–6)
// ============================================================================

/// Canonical allowlist of user-selectable fiat display preferences (`ARCH-M2S3-001` §2.3).
const List<String> allowedFiatPreferences = <String>[
  'KES',
  'EUR',
  'USD',
  'TZS',
  'UGX',
  'BIF',
  'PKR',
  'SATS_ONLY',
];

/// Canonical Quick-Zap default & bounds matching Rust `core-types::constants` (`ARCH-M2S3-001` §5.3).
const int defaultQuickZapSats = 21;
const int quickZapPinlessCapSats = 1000;
const int quickZapMaxConfigSats = 5000;

/// Independent non-custodial wallet & profile slot (`ProfileSlot::Personal` | `ProfileSlot::Shop`).
enum ProfileSlot {
  personal('personal'),
  shop('shop');

  const ProfileSlot(this.wireName);
  final String wireName;

  static ProfileSlot fromWire(Object? raw) {
    final String normalized = (raw ?? '').toString().trim().toLowerCase();
    return normalized == 'shop' ? ProfileSlot.shop : ProfileSlot.personal;
  }
}

/// Active Lightning Address source (`ARCH-M2S3-001` §1.4).
enum ActiveLightningAddressSource {
  permanentKijiji('permanent_kijiji'),
  communityAlias('community_alias'),
  customByo('custom_byo');

  const ActiveLightningAddressSource(this.wireName);
  final String wireName;

  static ActiveLightningAddressSource fromWire(Object? raw) {
    switch ((raw ?? '').toString().trim().toLowerCase()) {
      case 'community_alias':
        return ActiveLightningAddressSource.communityAlias;
      case 'custom_byo':
        return ActiveLightningAddressSource.customByo;
      case 'permanent_kijiji':
      default:
        return ActiveLightningAddressSource.permanentKijiji;
    }
  }
}

/// Real local rate-history sample (`ARCH-M2S3-001` §2.2, max 24 points, >=300s cadence).
class RateHistoryPoint {
  const RateHistoryPoint({
    required this.timestampUnix,
    required this.satsPerFiatMajorX100,
  });

  factory RateHistoryPoint.fromJson(Map<String, dynamic> json) {
    return RateHistoryPoint(
      timestampUnix: (json['timestamp_unix'] as num?)?.toInt() ?? 0,
      satsPerFiatMajorX100:
          (json['sats_per_fiat_major_x100'] as num?)?.toInt() ?? 0,
    );
  }

  final int timestampUnix;
  final int satsPerFiatMajorX100;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'timestamp_unix': timestampUnix,
        'sats_per_fiat_major_x100': satsPerFiatMajorX100,
      };
}

/// Unified Smart Send payment rail classification (`ARCH-M2S3-001` §5.1).
enum SmartSendTargetKind {
  bolt11('bolt11', 'Lightning Invoice'),
  lightningAddress('lightning_address', 'Lightning Address'),
  lnurlHttps('lnurl_https', 'HTTPS LNURL'),
  sparkAddress('spark_address', 'Spark Address'),
  bitcoinL1('bitcoin_l1', 'On-Chain Bitcoin');

  const SmartSendTargetKind(this.wireName, this.displayLabel);
  final String wireName;
  final String displayLabel;

  static SmartSendTargetKind? fromWire(Object? raw) {
    switch ((raw ?? '').toString().trim().toLowerCase()) {
      case 'bolt11':
        return SmartSendTargetKind.bolt11;
      case 'lightning_address':
        return SmartSendTargetKind.lightningAddress;
      case 'lnurl_https':
        return SmartSendTargetKind.lnurlHttps;
      case 'spark_address':
        return SmartSendTargetKind.sparkAddress;
      case 'bitcoin_l1':
        return SmartSendTargetKind.bitcoinL1;
      default:
        return null;
    }
  }
}

/// Deterministic Smart Send classification result (`classify_payment_target`).
class SmartSendClassificationResult {
  const SmartSendClassificationResult({
    required this.isValid,
    this.targetKind,
    this.canonicalTarget,
    this.embeddedAmountSats,
    this.requiresPin = false,
    this.errorCode,
    this.errorMessage,
    this.traceId,
  });

  final bool isValid;
  final SmartSendTargetKind? targetKind;
  final String? canonicalTarget;
  final int? embeddedAmountSats;
  final bool requiresPin;
  final String? errorCode;
  final String? errorMessage;
  final String? traceId;
}

/// Result of `create_receive_address` (`bitcoin_l1` or `spark`, Decision A2 gated).
class ReceiveAddressResult {
  const ReceiveAddressResult({
    required this.success,
    required this.slot,
    required this.rail,
    this.address,
    required this.message,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final ProfileSlot slot;
  final String rail;
  final String? address;
  final String message;
  final String? errorCode;
  final String? traceId;
}

/// Result of `refresh_fiat_rates` (`ARCH-M2S3-001` §6.2).
class FiatRateRefreshResult {
  const FiatRateRefreshResult({
    required this.success,
    required this.currency,
    required this.satsPerFiatMajorX100,
    required this.fetchedAtUnix,
    required this.source,
    required this.rateHistory,
    required this.message,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String currency;
  final int satsPerFiatMajorX100;
  final int fetchedAtUnix;
  final String source;
  final List<RateHistoryPoint> rateHistory;
  final String message;
  final String? errorCode;
  final String? traceId;
}

/// Zero-plaintext Unread DM sender summary (`INV-M23-04` — strictly ZERO message body/snippet!).
class UnreadDmSenderSummary {
  const UnreadDmSenderSummary({
    required this.pubkeyHex64,
    required this.displayName,
    this.avatarUrl,
    required this.latestTimestampUnix,
  });

  factory UnreadDmSenderSummary.fromJson(
    Map<String, dynamic> json, {
    String? Function(String? rawUrl)? sanitizeAvatarUrl,
  }) {
    final String? rawAvatar = (json['avatar_url'] as String?)?.trim();
    final String? safeAvatar = sanitizeAvatarUrl != null
        ? sanitizeAvatarUrl(rawAvatar)
        : null;
    return UnreadDmSenderSummary(
      pubkeyHex64: (json['pubkey_hex64'] ?? '').toString().trim(),
      displayName: (json['display_name'] ?? 'Neighbor').toString().trim(),
      avatarUrl: safeAvatar,
      latestTimestampUnix: (json['latest_timestamp_unix'] as num?)?.toInt() ?? 0,
    );
  }

  final String pubkeyHex64;
  final String displayName;
  final String? avatarUrl;
  final int latestTimestampUnix;

  String get initials {
    final List<String> parts = displayName
        .trim()
        .split(RegExp(r'\s+'))
        .where((String p) => p.isNotEmpty)
        .toList();
    if (parts.isEmpty) return 'N';
    if (parts.length == 1) {
      return parts.first.length >= 2
          ? parts.first.substring(0, 2).toUpperCase()
          : parts.first.toUpperCase();
    }
    return '${parts.first[0]}${parts[1][0]}'.toUpperCase();
  }
}

/// Batch upload result for International `BUD-02` public Blossom post photos (`ADR-0006` §10.6).
class TownsquarePhotoUploadBatchResult {
  const TownsquarePhotoUploadBatchResult({
    required this.success,
    this.urls = const <String>[],
    this.errorCode,
    this.message = '',
    this.traceId,
  });

  final bool success;
  final List<String> urls;
  final String? errorCode;
  final String message;
  final String? traceId;
}

/// Real `NIP-52` (`kind: 31922`/`31923`) event summary for the 7-day Home Agenda Strip.
class AgendaEventSummary {
  const AgendaEventSummary({
    required this.id,
    this.eventPostId,
    required this.title,
    required this.timeLabel,
    this.locationLabel,
    required this.startUnix,
    this.isGoing = false,
  });

  factory AgendaEventSummary.fromJson(Map<String, dynamic> json) {
    final String? loc = (json['location_label'] as String?)?.trim();
    final int startUnix = (json['start_unix'] as num?)?.toInt() ?? 0;
    final bool isDateBased = json['is_date_based'] == true;
    final String rawTimeLabel = (json['time_label'] ?? '').toString().trim();
    String resolvedTimeLabel = rawTimeLabel;
    if (resolvedTimeLabel.isEmpty) {
      if (isDateBased) {
        resolvedTimeLabel = 'All day';
      } else if (startUnix > 0) {
        final DateTime utc = DateTime.fromMillisecondsSinceEpoch(
          startUnix * 1000,
          isUtc: true,
        );
        final String hh = utc.hour.toString().padLeft(2, '0');
        final String mm = utc.minute.toString().padLeft(2, '0');
        resolvedTimeLabel = '$hh:$mm UTC';
      }
    }
    final String rawId = (json['event_id'] ?? json['id'] ?? '').toString();
    final String rawEventPostId =
        (json['event_post_id'] ?? json['event_id'] ?? '').toString().trim();
    return AgendaEventSummary(
      id: rawId,
      eventPostId: rawEventPostId.isNotEmpty ? rawEventPostId : null,
      title: (json['title'] ?? '').toString(),
      timeLabel: resolvedTimeLabel,
      locationLabel: (loc != null && loc.isNotEmpty) ? loc : null,
      startUnix: startUnix,
      isGoing: json['is_going'] == true,
    );
  }

  final String id;
  final String? eventPostId;
  final String title;
  final String timeLabel;
  final String? locationLabel;
  final int startUnix;
  final bool isGoing;
}

const List<String> _shortWeekdayLabels = <String>[
  'Mon',
  'Tue',
  'Wed',
  'Thu',
  'Fri',
  'Sat',
  'Sun',
];

/// Single UTC calendar day in the deterministic `ClockPort` 7-day Home Agenda Strip.
class AgendaDayItem {
  const AgendaDayItem({
    required this.dayIndexUtc,
    required this.dayNumber,
    required this.weekdayShort,
    required this.isToday,
    this.events = const <AgendaEventSummary>[],
  });

  factory AgendaDayItem.fromUtcDayIndex(
    int dayIndexUtc, {
    required bool isToday,
    List<AgendaEventSummary> events = const <AgendaEventSummary>[],
  }) {
    final DateTime utcDay = DateTime.fromMillisecondsSinceEpoch(
      dayIndexUtc * 86400 * 1000,
      isUtc: true,
    );
    return AgendaDayItem(
      dayIndexUtc: dayIndexUtc,
      dayNumber: utcDay.day,
      weekdayShort: _shortWeekdayLabels[(utcDay.weekday - 1) % 7],
      isToday: isToday,
      events: List<AgendaEventSummary>.unmodifiable(events),
    );
  }

  factory AgendaDayItem.fromJson(
    Map<String, dynamic> json, {
    int? todayDayIndex,
  }) {
    final int dayIndexUtc =
        ((json['day_index'] ?? json['day_index_utc']) as num?)?.toInt() ?? 0;
    final DateTime utcDay = DateTime.fromMillisecondsSinceEpoch(
      dayIndexUtc * 86400 * 1000,
      isUtc: true,
    );
    final List<AgendaEventSummary> parsedEvents =
        ((json['events'] as List<dynamic>?) ?? const <dynamic>[])
            .whereType<Map<Object?, Object?>>()
            .map((Map<Object?, Object?> m) =>
                AgendaEventSummary.fromJson(Map<String, dynamic>.from(m)))
            .toList(growable: false);
    final String rawWeekday = (json['weekday_short'] ?? '').toString().trim();
    final bool isToday = todayDayIndex != null
        ? (dayIndexUtc == todayDayIndex)
        : (json['is_today'] == true);
    return AgendaDayItem(
      dayIndexUtc: dayIndexUtc,
      dayNumber: (json['day_number'] as num?)?.toInt() ?? utcDay.day,
      weekdayShort: rawWeekday.isNotEmpty
          ? rawWeekday
          : _shortWeekdayLabels[(utcDay.weekday - 1) % 7],
      isToday: isToday,
      events: List<AgendaEventSummary>.unmodifiable(parsedEvents),
    );
  }

  final int dayIndexUtc;
  final int dayNumber;
  final String weekdayShort;
  final bool isToday;
  final List<AgendaEventSummary> events;

  bool get hasEvents => events.isNotEmpty;
}

/// Extensible tagged modular `HomeTile` hierarchy (`ARCH-M2S3-001` §3.2).
sealed class HomeTileModel {
  const HomeTileModel();

  static HomeTileModel? fromJson(
    Map<String, dynamic> json, {
    String? Function(String? rawUrl)? sanitizeAvatarUrl,
  }) {
    final String kind = (json['tile_kind'] ?? '').toString().trim().toLowerCase();
    switch (kind) {
      case 'backup_required':
        return BackupRequiredHomeTile(
          title: (json['title'] ?? 'Back up your 12 recovery words').toString(),
          subtitle: (json['subtitle'] ??
                  'Complete your 3-word check to unlock sending and receiving Bitcoin.')
              .toString(),
        );
      case 'unread_dms':
        final int unreadCount = (json['unread_count'] as num?)?.toInt() ?? 0;
        final List<UnreadDmSenderSummary> senders =
            ((json['senders'] as List<dynamic>?) ?? const <dynamic>[])
                .whereType<Map<Object?, Object?>>()
                .take(5)
                .map(
                  (Map<Object?, Object?> m) => UnreadDmSenderSummary.fromJson(
                    Map<String, dynamic>.from(m),
                    sanitizeAvatarUrl: sanitizeAvatarUrl,
                  ),
                )
                .toList(growable: false);
        if (unreadCount <= 0) return null;
        return UnreadDmsHomeTile(
          unreadCount: unreadCount,
          senders: List<UnreadDmSenderSummary>.unmodifiable(senders),
        );
      case 'bento_row':
        final List<RateHistoryPoint> history =
            ((json['rate_history'] as List<dynamic>?) ?? const <dynamic>[])
                .whereType<Map<Object?, Object?>>()
                .map(
                  (Map<Object?, Object?> m) =>
                      RateHistoryPoint.fromJson(Map<String, dynamic>.from(m)),
                )
                .toList(growable: false);
        final int? rawDelta = (json['rate_delta_bps'] as num?)?.toInt();
        return BentoRowHomeTile(
          showShopPos: json['is_merchant_or_staff'] == true ||
              json['show_shop_pos'] == true,
          shopName: (json['shop_name'] as String?)?.trim(),
          shopPubkey: (json['shop_pubkey'] as String?)?.trim(),
          fiatCurrency: (json['fiat_currency'] ?? 'KES').toString(),
          satsPerFiatMajorX100:
              (json['sats_per_fiat_major_x100'] as num?)?.toInt() ?? 0,
          rateFetchedAtUnix:
              (json['rate_fetched_at_unix'] as num?)?.toInt() ?? 0,
          fiatDisplaySuppressedByUser:
              json['fiat_display_suppressed_by_user'] == true,
          rateHistory: List<RateHistoryPoint>.unmodifiable(history),
          rateDeltaBps: history.length >= 2 ? rawDelta : null,
        );
      case 'agenda_seven_day':
        final int? todayDayIndex = (json['today_day_index'] as num?)?.toInt();
        final List<AgendaDayItem> days =
            ((json['days'] as List<dynamic>?) ?? const <dynamic>[])
                .whereType<Map<Object?, Object?>>()
                .take(7)
                .map(
                  (Map<Object?, Object?> m) => AgendaDayItem.fromJson(
                    Map<String, dynamic>.from(m),
                    todayDayIndex: todayDayIndex,
                  ),
                )
                .toList(growable: false);
        return AgendaSevenDayHomeTile(
          days: List<AgendaDayItem>.unmodifiable(days),
        );
      case 'next_classroom_lesson':
        final String title = (json['title'] ?? '').toString().trim();
        if (title.isEmpty) return null;
        final String moduleLabel =
            (json['module_label'] ?? '').toString().trim();
        final String durationLabel =
            (json['duration_label'] ?? '').toString().trim();
        final String rawMeta = (json['meta_label'] ?? '').toString().trim();
        final String resolvedMeta;
        if (moduleLabel.isNotEmpty && durationLabel.isNotEmpty) {
          resolvedMeta = '$moduleLabel · $durationLabel';
        } else if (moduleLabel.isNotEmpty) {
          resolvedMeta = moduleLabel;
        } else if (durationLabel.isNotEmpty) {
          resolvedMeta = durationLabel;
        } else {
          resolvedMeta = rawMeta;
        }
        return NextClassroomLessonHomeTile(
          lessonId: (json['event_id'] ?? json['lesson_id'] ?? '').toString(),
          title: title,
          metaLabel: resolvedMeta,
          completedLessons:
              ((json['completed_count'] ?? json['completed_lessons']) as num?)
                      ?.toInt() ??
                  0,
          totalLessons:
              ((json['total_count'] ?? json['total_lessons']) as num?)
                      ?.toInt() ??
                  0,
        );
      default:
        // Forward-compatible unknown tile_kind skip (`ARCH-M2S3-001` §3.2).
        return null;
    }
  }
}

class BackupRequiredHomeTile extends HomeTileModel {
  const BackupRequiredHomeTile({
    this.title = 'Back up your 12 recovery words',
    this.subtitle =
        'Complete your 3-word check to unlock sending and receiving Bitcoin.',
  });

  final String title;
  final String subtitle;
}

class UnreadDmsHomeTile extends HomeTileModel {
  const UnreadDmsHomeTile({
    required this.unreadCount,
    required this.senders,
  });

  final int unreadCount;
  final List<UnreadDmSenderSummary> senders;
}

class BentoRowHomeTile extends HomeTileModel {
  const BentoRowHomeTile({
    required this.showShopPos,
    this.shopName,
    this.shopPubkey,
    required this.fiatCurrency,
    required this.satsPerFiatMajorX100,
    required this.rateFetchedAtUnix,
    this.fiatDisplaySuppressedByUser = false,
    this.rateHistory = const <RateHistoryPoint>[],
    this.rateDeltaBps,
  });

  final bool showShopPos;
  final String? shopName;
  final String? shopPubkey;
  final String fiatCurrency;
  final int satsPerFiatMajorX100;
  final int rateFetchedAtUnix;
  final bool fiatDisplaySuppressedByUser;
  final List<RateHistoryPoint> rateHistory;
  final int? rateDeltaBps;
}

class AgendaSevenDayHomeTile extends HomeTileModel {
  const AgendaSevenDayHomeTile({required this.days});

  final List<AgendaDayItem> days;
}

class NextClassroomLessonHomeTile extends HomeTileModel {
  const NextClassroomLessonHomeTile({
    required this.lessonId,
    required this.title,
    required this.metaLabel,
    required this.completedLessons,
    required this.totalLessons,
  });

  final String lessonId;
  final String title;
  final String metaLabel;
  final int completedLessons;
  final int totalLessons;
}

/// Ordered Home tiles projection (`query_home_tiles`, `ARCH-M2S3-001` §3.2 & §6.2).
class HomeTilesSnapshot {
  const HomeTilesSnapshot({
    required this.nowUnix,
    required this.tiles,
    this.completedLessonsCount,
    this.totalLessonsCount,
  });

  factory HomeTilesSnapshot.fromJson(
    Map<String, dynamic> json, {
    String? Function(String? rawUrl)? sanitizeAvatarUrl,
  }) {
    final List<HomeTileModel> parsed = <HomeTileModel>[];
    final List<dynamic> rawTiles =
        (json['tiles'] as List<dynamic>?) ?? const <dynamic>[];
    for (final dynamic item in rawTiles) {
      if (item is Map<Object?, Object?>) {
        final HomeTileModel? tile = HomeTileModel.fromJson(
          Map<String, dynamic>.from(item),
          sanitizeAvatarUrl: sanitizeAvatarUrl,
        );
        if (tile != null) {
          parsed.add(tile);
        }
      }
    }
    return HomeTilesSnapshot(
      nowUnix: (json['now_unix'] as num?)?.toInt() ?? 0,
      tiles: List<HomeTileModel>.unmodifiable(parsed),
      completedLessonsCount: (json['completed_lessons_count'] as num?)?.toInt(),
      totalLessonsCount: (json['total_lessons_count'] as num?)?.toInt(),
    );
  }

  final int nowUnix;
  final List<HomeTileModel> tiles;
  final int? completedLessonsCount;
  final int? totalLessonsCount;
}

/// Strictly non-secret paper & ESC/POS receipt model (`ARCH-M2S3-001` §4.3).
class ReceiptDocumentModel {
  const ReceiptDocumentModel({
    required this.shopOrWalletLabel,
    required this.communityName,
    required this.receiptRefShort,
    required this.settledAtUtcBucket,
    required this.amountSats,
    this.isIncoming = false,
    this.statusLabel = 'Settled',
    this.counterpartyLabel = '',
    this.fiatCurrency,
    this.fiatMajorLabel,
    this.paymentMethodLabel = 'Lightning',
    this.publicMerchantQrText,
    this.thankYouLine = 'Thank you for supporting local circular trade.',
  });

  final String shopOrWalletLabel;
  final String communityName;
  final String receiptRefShort;
  final String settledAtUtcBucket;
  final int amountSats;
  final bool isIncoming;
  final String statusLabel;
  final String counterpartyLabel;
  final String? fiatCurrency;
  final String? fiatMajorLabel;
  final String paymentMethodLabel;
  final String? publicMerchantQrText;
  final String thankYouLine;

  static String _asciiSafeEscposText(String value) {
    // Convert harmless display punctuation & accented Latin characters to 58mm
    // thermal printable ASCII (0x20..=0x7E) (`CR-M23-NB-01`).
    // Intentionally leaves ALL control bytes (0x00..=0x1F, 0x7F, including ESC
    // 0x1B / GS 0x1D) and secrets untouched so Rust Tier-1 `format_escpos_receipt`
    // always fails closed on ESC/POS injection or PII.
    final String normalized = value
        .replaceAll('·', '-')
        .replaceAll('•', '*')
        .replaceAll('—', '-')
        .replaceAll('–', '-')
        .replaceAll('≈', '~')
        .replaceAll('…', '...');
    final StringBuffer out = StringBuffer();
    for (final int rune in normalized.runes) {
      if (rune <= 0x7F) {
        out.writeCharCode(rune);
      } else {
        out.write(_transliterateNonAsciiRune(rune));
      }
    }
    return out.toString();
  }

  static String _transliterateNonAsciiRune(int rune) {
    switch (rune) {
      case 0x00C0:
      case 0x00C1:
      case 0x00C2:
      case 0x00C3:
      case 0x00C4:
      case 0x00C5:
        return 'A';
      case 0x00E0:
      case 0x00E1:
      case 0x00E2:
      case 0x00E3:
      case 0x00E4:
      case 0x00E5:
        return 'a';
      case 0x00C7:
        return 'C';
      case 0x00E7:
        return 'c';
      case 0x00C8:
      case 0x00C9:
      case 0x00CA:
      case 0x00CB:
        return 'E';
      case 0x00E8:
      case 0x00E9:
      case 0x00EA:
      case 0x00EB:
        return 'e';
      case 0x00CC:
      case 0x00CD:
      case 0x00CE:
      case 0x00CF:
        return 'I';
      case 0x00EC:
      case 0x00ED:
      case 0x00EE:
      case 0x00EF:
        return 'i';
      case 0x00D1:
        return 'N';
      case 0x00F1:
        return 'n';
      case 0x00D2:
      case 0x00D3:
      case 0x00D4:
      case 0x00D5:
      case 0x00D6:
        return 'O';
      case 0x00F2:
      case 0x00F3:
      case 0x00F4:
      case 0x00F5:
      case 0x00F6:
        return 'o';
      case 0x00D9:
      case 0x00DA:
      case 0x00DB:
      case 0x00DC:
        return 'U';
      case 0x00F9:
      case 0x00FA:
      case 0x00FB:
      case 0x00FC:
        return 'u';
      case 0x00DD:
        return 'Y';
      case 0x00FD:
      case 0x00FF:
        return 'y';
      default:
        return '?';
    }
  }

  /// Exact 10-field wire JSON matching Rust `core_types::ReceiptDocument` (`#[serde(deny_unknown_fields)]`).
  Map<String, dynamic> toRustWireJson() => <String, dynamic>{
        'shop_or_wallet_label': _asciiSafeEscposText(shopOrWalletLabel),
        'community_name': _asciiSafeEscposText(communityName),
        'receipt_ref_short': _asciiSafeEscposText(receiptRefShort),
        'settled_at_utc_bucket': _asciiSafeEscposText(settledAtUtcBucket),
        'amount_sats': amountSats,
        'fiat_currency':
            fiatCurrency == null ? null : _asciiSafeEscposText(fiatCurrency!),
        'fiat_major_label': fiatMajorLabel == null
            ? null
            : _asciiSafeEscposText(fiatMajorLabel!),
        'payment_method_label': _asciiSafeEscposText(paymentMethodLabel),
        'public_merchant_qr_text': publicMerchantQrText,
        'thank_you_line': _asciiSafeEscposText(thankYouLine),
      };
}

/// Result of Tier-1 ESC/POS receipt formatting & zero-PII validation (`format_escpos_receipt`).
class FormattedEscposReceiptResult {
  const FormattedEscposReceiptResult({
    required this.success,
    this.escposBytes,
    this.byteLen = 0,
    required this.message,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final Uint8List? escposBytes;
  final int byteLen;
  final String message;
  final String? errorCode;
  final String? traceId;
}

/// Townsquare reply DTO (`ADR-0006` §10.1, `NIP-10` root/reply thread).
class TownsquareReplyItem {
  const TownsquareReplyItem({
    required this.id,
    required this.rootPostId,
    required this.authorPubkey,
    required this.authorName,
    required this.authorInitials,
    this.authorPictureUrl,
    required this.body,
    required this.timestampLabel,
    required this.createdAtUnix,
    this.isOwnReply = false,
  });

  final String id;
  final String rootPostId;
  final String authorPubkey;
  final String authorName;
  final String authorInitials;
  final String? authorPictureUrl;
  final String body;
  final String timestampLabel;
  final int createdAtUnix;
  final bool isOwnReply;
}

/// Hybrid chat group kind (`ADR-0006` §10.2).
enum ChatGroupKind {
  roleChannel('role_channel', 'Role Group'),
  privateE2ee('private_e2ee', 'Private Group · E2EE'),
  communityNip29('community_nip29', 'Community Group');

  const ChatGroupKind(this.wireName, this.label);
  final String wireName;
  final String label;

  static ChatGroupKind fromWire(Object? raw) {
    switch ((raw ?? '').toString().trim().toLowerCase()) {
      case 'role_channel':
      case 'rolechannel':
        return ChatGroupKind.roleChannel;
      case 'private_e2ee':
      case 'privatee2ee':
        return ChatGroupKind.privateE2ee;
      case 'community_nip29':
      case 'communitynip29':
      default:
        return ChatGroupKind.communityNip29;
    }
  }
}

/// Hybrid chat group visibility (`ADR-0006` §10.2).
enum ChatGroupVisibility {
  roleGated('role_gated', 'Role-gated'),
  openCommunity('open_community', 'Open in Community'),
  inviteOnly('invite_only', 'Invite-only');

  const ChatGroupVisibility(this.wireName, this.label);
  final String wireName;
  final String label;

  static ChatGroupVisibility fromWire(Object? raw) {
    switch ((raw ?? '').toString().trim().toLowerCase()) {
      case 'role_gated':
      case 'rolegated':
        return ChatGroupVisibility.roleGated;
      case 'invite_only':
      case 'inviteonly':
        return ChatGroupVisibility.inviteOnly;
      case 'open_community':
      case 'opencommunity':
      default:
        return ChatGroupVisibility.openCommunity;
    }
  }
}

/// Unified chat group model for Official Role Groups, Private E2EE Groups,
/// and Member Community Groups (`ADR-0006` §10.2).
class ChatGroupModel {
  const ChatGroupModel({
    required this.id,
    required this.name,
    required this.kind,
    required this.visibility,
    this.description = '',
    this.channelSlug,
    this.memberPubkeys = const <String>[],
    this.memberCount = 0,
    this.creatorPubkey,
    this.isJoined = false,
    this.isArchived = false,
    this.canWrite = true,
    this.canModerate = false,
    this.unreadCount = 0,
    this.lastMessagePreview,
    this.lastMessageUnix,
  });

  final String id;
  final String name;
  final ChatGroupKind kind;
  final ChatGroupVisibility visibility;
  final String description;
  final String? channelSlug;
  final List<String> memberPubkeys;
  final int memberCount;
  final String? creatorPubkey;
  final bool isJoined;
  final bool isArchived;
  final bool canWrite;
  final bool canModerate;
  final int unreadCount;
  final String? lastMessagePreview;
  final int? lastMessageUnix;

  ChatGroupModel copyWith({
    String? name,
    ChatGroupKind? kind,
    ChatGroupVisibility? visibility,
    String? description,
    String? channelSlug,
    List<String>? memberPubkeys,
    int? memberCount,
    String? creatorPubkey,
    bool? isJoined,
    bool? isArchived,
    bool? canWrite,
    bool? canModerate,
    int? unreadCount,
    String? lastMessagePreview,
    int? lastMessageUnix,
  }) {
    return ChatGroupModel(
      id: id,
      name: name ?? this.name,
      kind: kind ?? this.kind,
      visibility: visibility ?? this.visibility,
      description: description ?? this.description,
      channelSlug: channelSlug ?? this.channelSlug,
      memberPubkeys: memberPubkeys ?? this.memberPubkeys,
      memberCount: memberCount ?? this.memberCount,
      creatorPubkey: creatorPubkey ?? this.creatorPubkey,
      isJoined: isJoined ?? this.isJoined,
      isArchived: isArchived ?? this.isArchived,
      canWrite: canWrite ?? this.canWrite,
      canModerate: canModerate ?? this.canModerate,
      unreadCount: unreadCount ?? this.unreadCount,
      lastMessagePreview: lastMessagePreview ?? this.lastMessagePreview,
      lastMessageUnix: lastMessageUnix ?? this.lastMessageUnix,
    );
  }
}

/// Message inside a hybrid chat group (`ADR-0006` §10.2 & §14.4).
class GroupChatMessageModel {
  const GroupChatMessageModel({
    required this.id,
    required this.groupId,
    required this.senderPubkey,
    required this.senderName,
    required this.senderInitials,
    required this.body,
    required this.timestampLabel,
    required this.createdAtUnix,
    required this.isOutgoing,
    this.protocolLabel = 'Community Group',
    this.imageUrl,
    this.imageSha256,
    this.imageMime,
    this.localPhotoBytes,
  });

  final String id;
  final String groupId;
  final String senderPubkey;
  final String senderName;
  final String senderInitials;
  final String body;
  final String timestampLabel;
  final int createdAtUnix;
  final bool isOutgoing;
  final String protocolLabel;
  final String? imageUrl;
  final String? imageSha256;
  final String? imageMime;
  final Uint8List? localPhotoBytes;

  bool get hasPhoto =>
      (imageUrl != null && imageUrl!.trim().isNotEmpty) ||
      (localPhotoBytes != null && localPhotoBytes!.isNotEmpty);
}

/// Generic result for Townsquare post actions (repost, RSVP, delete, moderate).
class TownsquareActionResult {
  const TownsquareActionResult({
    required this.success,
    required this.message,
    this.errorCode,
    this.traceId,
    this.count,
    this.active,
  });

  final bool success;
  final String message;
  final String? errorCode;
  final String? traceId;
  final int? count;
  final bool? active;
}

/// Result for creating, joining, leaving, or archiving a chat group.
class ChatGroupOperationResult {
  const ChatGroupOperationResult({
    required this.success,
    required this.message,
    this.group,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final ChatGroupModel? group;
  final String? errorCode;
  final String? traceId;
}

/// Result for sending a message inside a hybrid chat group.
class GroupMessageOperationResult {
  const GroupMessageOperationResult({
    required this.success,
    required this.message,
    this.chatMessage,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final GroupChatMessageModel? chatMessage;
  final String? errorCode;
  final String? traceId;
}

// ============================================================================
// ADR-0006 §11 — Tab 5 Workshop Toolbox & Tab 6 Samsung-Style Settings DTOs
// ============================================================================

/// Distinguishes built-in expandable drawers from Board-signed external link tiles (`ADR-0006` §11.1).
enum WorkshopToolKind {
  builtinDrawer,
  externalLink;

  static WorkshopToolKind fromWire(String? raw) {
    final String lower = (raw ?? '').trim().toLowerCase();
    if (lower == 'external_link' || lower == 'externallink') {
      return WorkshopToolKind.externalLink;
    }
    return WorkshopToolKind.builtinDrawer;
  }
}

/// Role-gated Workshop toolbox tile (`ADR-0006` §11.1).
class WorkshopToolItem {
  const WorkshopToolItem({
    required this.id,
    required this.title,
    required this.subtitle,
    required this.iconId,
    required this.kind,
    this.drawerType,
    this.url,
    this.allowedRoles = const <String>[],
    this.category = 'community',
  });

  factory WorkshopToolItem.fromJson(Map<String, dynamic> json) {
    final List<String> roles = (json['allowed_roles'] as List<dynamic>? ??
            const <dynamic>[])
        .map((dynamic e) => e.toString().trim().toLowerCase())
        .where((String s) => s.isNotEmpty)
        .toList();
    final String rawDrawer = (json['drawer_type'] ?? '').toString().trim();
    final String rawUrl = (json['url'] ?? '').toString().trim();
    return WorkshopToolItem(
      id: (json['id'] ?? '').toString().trim(),
      title: (json['title'] ?? '').toString().trim(),
      subtitle: (json['subtitle'] ?? '').toString().trim(),
      iconId: (json['icon_id'] ?? 'wrench').toString().trim(),
      kind: WorkshopToolKind.fromWire(json['kind']?.toString()),
      drawerType: rawDrawer.isNotEmpty ? rawDrawer : null,
      url: rawUrl.isNotEmpty ? rawUrl : null,
      allowedRoles: List<String>.unmodifiable(roles),
      category: (json['category'] ?? 'community').toString().trim(),
    );
  }

  final String id;
  final String title;
  final String subtitle;
  final String iconId;
  final WorkshopToolKind kind;
  final String? drawerType;
  final String? url;
  final List<String> allowedRoles;
  final String category;
}

/// Verified community steward contact surfaced inside `Community Info & Stewards` (`ADR-0006` §11.1).
class WorkshopStewardContact {
  const WorkshopStewardContact({
    required this.pubkey,
    required this.displayName,
    required this.role,
    this.pictureUrl,
  });

  factory WorkshopStewardContact.fromJson(Map<String, dynamic> json) {
    final String rawPic = (json['picture_url'] ?? '').toString().trim();
    return WorkshopStewardContact(
      pubkey: (json['pubkey'] ?? '').toString().trim(),
      displayName: (json['display_name'] ?? 'Community Steward').toString().trim(),
      role: (json['role'] ?? 'moderator').toString().trim(),
      pictureUrl: rawPic.isNotEmpty ? rawPic : null,
    );
  }

  final String pubkey;
  final String displayName;
  final String role;
  final String? pictureUrl;
}

/// Board-authored community house rules, market schedule & steward roster (`ADR-0006` §11.1).
class WorkshopCommunityInfo {
  const WorkshopCommunityInfo({
    required this.communityName,
    this.houseRules = const <String>[],
    this.marketDays = '',
    this.emergencyNote,
    this.stewards = const <WorkshopStewardContact>[],
  });

  factory WorkshopCommunityInfo.fromJson(Map<String, dynamic> json) {
    final dynamic rawRules = json['house_rules'];
    final List<String> rules;
    if (rawRules is List<dynamic>) {
      rules = rawRules
          .map((dynamic e) => e.toString().trim())
          .where((String s) => s.isNotEmpty)
          .toList();
    } else if (rawRules is String && rawRules.trim().isNotEmpty) {
      rules = rawRules
          .split('\n')
          .map((String s) => s.trim())
          .where((String s) => s.isNotEmpty)
          .toList();
    } else {
      rules = const <String>[];
    }
    final List<WorkshopStewardContact> stewards =
        (json['stewards'] as List<dynamic>? ?? const <dynamic>[])
            .whereType<Map<String, dynamic>>()
            .map(WorkshopStewardContact.fromJson)
            .toList();
    final String rawEmergency =
        (json['emergency_note'] ?? '').toString().trim();
    final String rawSchedule =
        (json['market_schedule'] ?? json['market_days'] ?? '').toString().trim();
    return WorkshopCommunityInfo(
      communityName: (json['community_name'] ?? '').toString().trim(),
      houseRules: List<String>.unmodifiable(rules),
      marketDays: rawSchedule,
      emergencyNote: rawEmergency.isNotEmpty ? rawEmergency : null,
      stewards: List<WorkshopStewardContact>.unmodifiable(stewards),
    );
  }

  final String communityName;
  final List<String> houseRules;
  final String marketDays;
  final String? emergencyNote;
  final List<WorkshopStewardContact> stewards;
}

/// Complete role-filtered Workshop snapshot returned by `load_workshop_tools` (`ADR-0006` §11.1).
class WorkshopSnapshot {
  const WorkshopSnapshot({
    required this.aiEnabled,
    required this.tools,
    required this.communityInfo,
    required this.activeRole,
    required this.canIssuePhysicalQr,
  });

  factory WorkshopSnapshot.fromJson(Map<String, dynamic> json) {
    final List<WorkshopToolItem> tools =
        (json['tools'] as List<dynamic>? ?? const <dynamic>[])
            .whereType<Map<String, dynamic>>()
            .map(WorkshopToolItem.fromJson)
            .toList();
    final Map<String, dynamic> infoMap =
        (json['community_info'] as Map<String, dynamic>?) ??
            const <String, dynamic>{};
    return WorkshopSnapshot(
      aiEnabled: json['ai_enabled'] == true,
      tools: List<WorkshopToolItem>.unmodifiable(tools),
      communityInfo: WorkshopCommunityInfo.fromJson(infoMap),
      activeRole: (json['active_role'] ?? 'tourist').toString().trim(),
      canIssuePhysicalQr: json['can_issue_physical_qr'] == true,
    );
  }

  final bool aiEnabled;
  final List<WorkshopToolItem> tools;
  final WorkshopCommunityInfo communityInfo;
  final String activeRole;
  final bool canIssuePhysicalQr;
}

/// Ephemeral `90 s` physical face-to-face invite QR result (`ADR-0006` §11.1 #2).
class PhysicalQrInviteResult {
  const PhysicalQrInviteResult({
    required this.success,
    required this.message,
    this.qrPayload,
    this.tokenPreview,
    this.issuedAtUnix = 0,
    this.expiresAtUnix = 0,
    this.ttlSeconds = 90,
    this.activeCommunityName = '',
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final String? qrPayload;
  final String? tokenPreview;
  final int issuedAtUnix;
  final int expiresAtUnix;
  final int ttlSeconds;
  final String activeCommunityName;
  final String? errorCode;
  final String? traceId;
}

/// Plain-text Local AI Helper answer (`DAG-02` & `SEC-EXP-03`, `ADR-0006` §11.1 #2).
class LocalAiHelperResult {
  const LocalAiHelperResult({
    required this.success,
    this.answerPlainText = '',
    this.disclaimer =
        'Plain-text helper · Never accesses your wallet, keys, or private messages.',
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String answerPlainText;
  final String disclaimer;
  final String? errorCode;
  final String? traceId;
}

/// Formats raw snake_case / kebab-case OSM or shop categories into clean
/// human-readable title-case labels (`P1-1`: e.g. `printing_and_design` ->
/// `Printing & Design`, `coffee_shop` -> `Coffee Shop`, `hospital` -> `Hospital`).
String formatCategoryLabel(String raw) {
  final String trimmed = raw.trim();
  if (trimmed.isEmpty) return '';
  const Set<String> preserveAcronyms = <String>{
    'ATM',
    'BTC',
    'POS',
    'DIY',
    'ICT',
    'IT',
    'TV',
    'EV',
    'DJ',
  };
  final bool hasUnderscoreOrKebab =
      trimmed.contains('_') || trimmed.contains('-');
  final bool isAllLower = trimmed == trimmed.toLowerCase();
  if (!hasUnderscoreOrKebab && !isAllLower) {
    return trimmed;
  }
  final List<String> parts = trimmed
      .replaceAll('_', ' ')
      .replaceAll('-', ' ')
      .split(RegExp(r'\s+'))
      .where((String p) => p.isNotEmpty)
      .toList(growable: false);
  if (parts.isEmpty) return '';
  final List<String> formatted = <String>[];
  for (int i = 0; i < parts.length; i++) {
    final String lower = parts[i].toLowerCase();
    final String upper = parts[i].toUpperCase();
    if (lower == 'and' && i > 0 && i < parts.length - 1) {
      formatted.add('&');
    } else if (preserveAcronyms.contains(upper)) {
      formatted.add(upper);
    } else if (lower.length == 1) {
      formatted.add(upper);
    } else {
      formatted.add('${lower[0].toUpperCase()}${lower.substring(1)}');
    }
  }
  return formatted.join(' ');
}

/// Encrypted local notification & auto-lock preferences (`ADR-0006` §11.2, `settings_prefs_v1`).
class SettingsPreferencesModel {
  const SettingsPreferencesModel({
    this.notificationsEnabled = true,
    this.notifyChats = true,
    this.notifyPayments = true,
    this.notifyAnnouncements = true,
    this.notifyMarket = true,
    this.notifyClassroom = true,
    this.hideLockscreenPreview = true,
    this.quietHoursEnabled = false,
    this.quietStartHour = 22,
    this.quietEndHour = 7,
    this.autoLockSeconds = 300,
    this.languageCode = 'en',
    this.showDockLabels = false,
    this.readNotificationIds = const <String>[],
    this.lastActiveAtUnix,
    this.lockScreenQuickPayEnabled = false,
  });

  static const SettingsPreferencesModel defaults = SettingsPreferencesModel();
  static const int maxReadNotificationIds = 256;

  static const Set<String> supportedLanguageCodes = <String>{
    'en',
    'fr',
    'sw',
    'ur',
  };

  static String normalizeLanguageCode(Object? raw) {
    final String code = (raw ?? '').toString().trim().toLowerCase();
    return supportedLanguageCodes.contains(code) ? code : 'en';
  }

  /// Normalizes persisted read notification IDs (`P1-8`): iterates newest-to-oldest
  /// matching Rust `sanitize_read_notification_ids`, deduplicating to keep the newest
  /// occurrence, bounded to non-empty strings `<= 128` chars and FIFO-capped at `256`
  /// entries in chronological oldest-to-newest order.
  static List<String> normalizeReadNotificationIds(Iterable<Object?>? raw) {
    if (raw == null) return const <String>[];
    final List<Object?> items = raw.toList(growable: false);
    final List<String> newestFirst = <String>[];
    final Set<String> seen = <String>{};
    for (int i = items.length - 1; i >= 0; i--) {
      final String id = (items[i] ?? '').toString().trim();
      if (id.isEmpty || id.length > 128 || !seen.add(id)) {
        continue;
      }
      newestFirst.add(id);
      if (newestFirst.length >= maxReadNotificationIds) {
        break;
      }
    }
    return List<String>.unmodifiable(newestFirst.reversed);
  }

  factory SettingsPreferencesModel.fromJson(Map<String, dynamic> json) {
    final int rawStart = (json['quiet_start_hour'] as num?)?.toInt() ?? 22;
    final int rawEnd = (json['quiet_end_hour'] as num?)?.toInt() ?? 7;
    final int rawAutoLock = (json['auto_lock_seconds'] as num?)?.toInt() ?? 300;
    final Object? rawReadIds = json['read_notification_ids'];
    final int? rawLastActive = (json['last_active_at_unix'] as num?)?.toInt();
    return SettingsPreferencesModel(
      notificationsEnabled: (json['notifications_enabled'] as bool?) ?? true,
      notifyChats: (json['notify_chats'] as bool?) ?? true,
      notifyPayments: (json['notify_payments'] as bool?) ?? true,
      notifyAnnouncements: (json['notify_announcements'] as bool?) ?? true,
      notifyMarket: (json['notify_market'] as bool?) ?? true,
      notifyClassroom: (json['notify_classroom'] as bool?) ?? true,
      hideLockscreenPreview: (json['hide_lockscreen_preview'] as bool?) ?? true,
      quietHoursEnabled: (json['quiet_hours_enabled'] as bool?) ?? false,
      quietStartHour: rawStart.clamp(0, 23),
      quietEndHour: rawEnd.clamp(0, 23),
      autoLockSeconds:
          (rawAutoLock == 60 || rawAutoLock == 300 || rawAutoLock == 900)
              ? rawAutoLock
              : 300,
      languageCode: normalizeLanguageCode(json['language_code']),
      showDockLabels: (json['show_dock_labels'] as bool?) ?? false,
      readNotificationIds: rawReadIds is List<dynamic>
          ? normalizeReadNotificationIds(rawReadIds)
          : const <String>[],
      lastActiveAtUnix:
          rawLastActive != null && rawLastActive > 0 ? rawLastActive : null,
      lockScreenQuickPayEnabled:
          (json['lock_screen_quick_pay_enabled'] as bool?) ?? false,
    );
  }

  final bool notificationsEnabled;
  final bool notifyChats;
  final bool notifyPayments;
  final bool notifyAnnouncements;
  final bool notifyMarket;
  final bool notifyClassroom;
  final bool hideLockscreenPreview;
  final bool quietHoursEnabled;
  final int quietStartHour;
  final int quietEndHour;
  final int autoLockSeconds;
  final String languageCode;
  final bool showDockLabels;
  final List<String> readNotificationIds;
  final int? lastActiveAtUnix;
  final bool lockScreenQuickPayEnabled;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'notifications_enabled': notificationsEnabled,
        'notify_chats': notifyChats,
        'notify_payments': notifyPayments,
        'notify_announcements': notifyAnnouncements,
        'notify_market': notifyMarket,
        'notify_classroom': notifyClassroom,
        'hide_lockscreen_preview': hideLockscreenPreview,
        'quiet_hours_enabled': quietHoursEnabled,
        'quiet_start_hour': quietStartHour,
        'quiet_end_hour': quietEndHour,
        'auto_lock_seconds': autoLockSeconds,
        'language_code': languageCode,
        'show_dock_labels': showDockLabels,
        'read_notification_ids': readNotificationIds,
        if (lastActiveAtUnix != null && lastActiveAtUnix! > 0)
          'last_active_at_unix': lastActiveAtUnix,
        'lock_screen_quick_pay_enabled': lockScreenQuickPayEnabled,
      };

  SettingsPreferencesModel copyWith({
    bool? notificationsEnabled,
    bool? notifyChats,
    bool? notifyPayments,
    bool? notifyAnnouncements,
    bool? notifyMarket,
    bool? notifyClassroom,
    bool? hideLockscreenPreview,
    bool? quietHoursEnabled,
    int? quietStartHour,
    int? quietEndHour,
    int? autoLockSeconds,
    String? languageCode,
    bool? showDockLabels,
    List<String>? readNotificationIds,
    int? lastActiveAtUnix,
    bool clearLastActiveAtUnix = false,
    bool? lockScreenQuickPayEnabled,
  }) {
    return SettingsPreferencesModel(
      notificationsEnabled: notificationsEnabled ?? this.notificationsEnabled,
      notifyChats: notifyChats ?? this.notifyChats,
      notifyPayments: notifyPayments ?? this.notifyPayments,
      notifyAnnouncements: notifyAnnouncements ?? this.notifyAnnouncements,
      notifyMarket: notifyMarket ?? this.notifyMarket,
      notifyClassroom: notifyClassroom ?? this.notifyClassroom,
      hideLockscreenPreview:
          hideLockscreenPreview ?? this.hideLockscreenPreview,
      quietHoursEnabled: quietHoursEnabled ?? this.quietHoursEnabled,
      quietStartHour: (quietStartHour ?? this.quietStartHour).clamp(0, 23),
      quietEndHour: (quietEndHour ?? this.quietEndHour).clamp(0, 23),
      autoLockSeconds: autoLockSeconds ?? this.autoLockSeconds,
      languageCode: languageCode != null
          ? normalizeLanguageCode(languageCode)
          : this.languageCode,
      showDockLabels: showDockLabels ?? this.showDockLabels,
      readNotificationIds: readNotificationIds != null
          ? normalizeReadNotificationIds(readNotificationIds)
          : this.readNotificationIds,
      lastActiveAtUnix: clearLastActiveAtUnix
          ? null
          : (lastActiveAtUnix ?? this.lastActiveAtUnix),
      lockScreenQuickPayEnabled:
          lockScreenQuickPayEnabled ?? this.lockScreenQuickPayEnabled,
    );
  }
}

/// Strictly non-secret public snapshot captured BEFORE locking the vault
/// so the SunGold Lock Screen can offer opt-in Receive & Scan shortcuts (`Sprint N`)
/// while keeping balance, seed, pubkey, chats, and history 100% locked & zeroized.
class LockScreenQuickPayConfig {
  const LockScreenQuickPayConfig({
    this.enabled = false,
    this.personalLud16,
    this.shopLud16,
    this.shopName,
    this.fiatCurrency = 'KES',
    this.satsPerFiatMajorX100 = 0,
    this.rateFetchedAtUnix = 0,
    this.fiatDisplaySuppressedByUser = false,
    this.bitcoinNetwork = 'mainnet',
  });

  final bool enabled;
  final String? personalLud16;
  final String? shopLud16;
  final String? shopName;
  final String fiatCurrency;
  final int satsPerFiatMajorX100;
  final int rateFetchedAtUnix;
  final bool fiatDisplaySuppressedByUser;
  final String bitcoinNetwork;

  /// Maximum rate age (`24 h` = `86,400 s`) matching `classifyRateFreshness`.
  static const int maxRateAgeSeconds = 86400;

  bool get hasPersonalAddress =>
      personalLud16 != null && personalLud16!.trim().isNotEmpty;

  bool get hasShopAddress =>
      shopLud16 != null && shopLud16!.trim().isNotEmpty;

  String? activeAddressForSlot({required bool isShop}) {
    final String? raw = isShop ? shopLud16 : personalLud16;
    if (raw == null) return null;
    final String trimmed = raw.trim().toLowerCase();
    return trimmed.isEmpty ? null : trimmed;
  }

  /// True strictly when fiat display is not suppressed, rate is positive,
  /// and cached rate age is `<= 24 h` relative to [nowUnix].
  bool canShowFiatAmount(int nowUnix) {
    if (fiatDisplaySuppressedByUser ||
        satsPerFiatMajorX100 <= 0 ||
        rateFetchedAtUnix <= 0) {
      return false;
    }
    final int age = nowUnix - rateFetchedAtUnix;
    return age <= maxRateAgeSeconds;
  }

  /// Pure integer fixed-point conversion: whole fiat major unit -> sats
  /// (matching `BitcoinAmountSheet._fiatMinorToSats`).
  int? fiatMajorToSats(int fiatMajor) {
    if (satsPerFiatMajorX100 <= 0 || fiatMajor <= 0) {
      return null;
    }
    final int sats = (fiatMajor * satsPerFiatMajorX100 + 50) ~/ 100;
    return sats > 0 ? sats : null;
  }

  /// Pure integer fixed-point conversion: sats -> whole fiat major unit
  /// (matching `HomeSnapshot.fiatMajorForSats`).
  int? satsToFiatMajor(int sats, {int? nowUnix}) {
    if (fiatDisplaySuppressedByUser || satsPerFiatMajorX100 <= 0 || sats < 0) {
      return null;
    }
    if (nowUnix != null && !canShowFiatAmount(nowUnix)) {
      return null;
    }
    return (sats * 100) ~/ satsPerFiatMajorX100;
  }
}

/// Typed result for zero-vault locked LNURL-pay invoice generation (`Sprint N`).
class LockedQuickInvoiceResult {
  const LockedQuickInvoiceResult({
    required this.success,
    this.bolt11,
    this.verifyUrl,
    this.amountSats = 0,
    this.errorCode,
    this.message,
  });

  final bool success;
  final String? bolt11;
  final String? verifyUrl;
  final int amountSats;
  final String? errorCode;
  final String? message;
}

/// Typed non-secret LNURL-pay preview metadata (`Sprint O`, `resolve_lnurl_pay_preview`).
class LnurlPayPreviewResult {
  const LnurlPayPreviewResult({
    required this.success,
    this.canonicalLud16,
    this.minSendableSats = 0,
    this.maxSendableSats = 0,
    this.fixedAmountSats,
    this.description,
    this.errorCode,
  });

  final bool success;
  final String? canonicalLud16;
  final int minSendableSats;
  final int maxSendableSats;
  final int? fixedAmountSats;
  final String? description;
  final String? errorCode;
}

/// Generic status result for Settings custody/lifecycle actions (`ADR-0006` §11.2).
class SimpleActionResult {
  const SimpleActionResult({
    required this.success,
    required this.message,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final String? errorCode;
  final String? traceId;
}

/// Redacted PII-free diagnostics bundle returned by `build_safe_diagnostics` (`ADR-0006` §11.2).
class SafeDiagnosticsResult {
  const SafeDiagnosticsResult({
    required this.success,
    this.diagnosticsText = '',
    this.redactionVerified = true,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String diagnosticsText;
  final bool redactionVerified;
  final String? errorCode;
  final String? traceId;
}

/// Semantic category for an in-app Notification Center item (Sprint B3 & `ADR-0006` §14.5).
enum AppNotificationKind {
  dm,
  groupMessage,
  townsquarePost,
  eventRsvp,
  merchantClaim,
  classroom,
  walletPayment,
  moderationReport,
}

/// Immutable in-app notification row derived locally from `AppRuntimeFacade`
/// state (strictly zero private-message plaintext, zero secrets, zero PII).
class AppNotificationItem {
  const AppNotificationItem({
    required this.id,
    required this.kind,
    required this.title,
    required this.subtitle,
    required this.timestampUnix,
    required this.unread,
    required this.targetTab,
    this.peerPubkey,
    this.groupId,
    this.eventId,
    this.postId,
    this.claimId,
    this.courseId,
    this.paymentRequestTarget,
    this.paymentRequestSats,
  });

  final String id;
  final AppNotificationKind kind;
  final String title;
  final String subtitle;
  final int timestampUnix;
  final bool unread;
  final AppTab targetTab;
  final String? peerPubkey;
  final String? groupId;
  final String? eventId;
  final String? postId;
  final String? claimId;
  final String? courseId;
  final String? paymentRequestTarget;
  final int? paymentRequestSats;

  bool get hasPaymentRequest =>
      paymentRequestTarget != null && paymentRequestTarget!.trim().isNotEmpty;
}

/// International Nostr profile search match returned by `search_international_profiles` (`ADR-0006` §14.3).
class InternationalProfileSearchItem {
  const InternationalProfileSearchItem({
    required this.pubkey,
    required this.npub,
    required this.displayName,
    this.about = '',
    this.pictureUrl,
    this.nip05,
    this.lud16,
    this.isFollowing = false,
  });

  factory InternationalProfileSearchItem.fromJson(Map<String, dynamic> json) {
    String? optStr(Object? raw) {
      if (raw is! String) return null;
      final String t = raw.trim();
      return t.isEmpty ? null : t;
    }

    final String pk = (json['pubkey'] ?? '').toString().trim().toLowerCase();
    final String npub = (json['npub'] ?? '').toString().trim();
    final String name = (json['display_name'] ?? '').toString().trim();
    return InternationalProfileSearchItem(
      pubkey: pk,
      npub: npub.isNotEmpty ? npub : pk,
      displayName: name.isNotEmpty
          ? name
          : (pk.length >= 8 ? 'Nostr ${pk.substring(0, 8)}…' : 'Nostr User'),
      about: (json['about'] ?? '').toString().trim(),
      pictureUrl: optStr(json['picture_url']),
      nip05: optStr(json['nip05']),
      lud16: optStr(json['lud16']),
      isFollowing: json['is_following'] == true,
    );
  }

  final String pubkey;
  final String npub;
  final String displayName;
  final String about;
  final String? pictureUrl;
  final String? nip05;
  final String? lud16;
  final bool isFollowing;

  InternationalProfileSearchItem copyWith({
    bool? isFollowing,
  }) {
    return InternationalProfileSearchItem(
      pubkey: pubkey,
      npub: npub,
      displayName: displayName,
      about: about,
      pictureUrl: pictureUrl,
      nip05: nip05,
      lud16: lud16,
      isFollowing: isFollowing ?? this.isFollowing,
    );
  }
}

/// Result envelope for `search_international_profiles` (`ADR-0006` §14.3).
class InternationalProfileSearchResult {
  const InternationalProfileSearchResult({
    required this.success,
    this.profiles = const <InternationalProfileSearchItem>[],
    this.errorCode,
    this.message,
    this.traceId,
  });

  final bool success;
  final List<InternationalProfileSearchItem> profiles;
  final String? errorCode;
  final String? message;
  final String? traceId;
}

/// Result envelope for lazy on-demand 48-hour International `Trending` (`ADR-0006` §14.3).
class InternationalTrendingResult {
  const InternationalTrendingResult({
    required this.fetchedAtUnix,
    required this.cached,
    required this.items,
    this.success = true,
    this.errorCode,
    this.message,
    this.traceId,
  });

  final int fetchedAtUnix;
  final bool cached;
  final List<TownsquarePostItem> items;
  final bool success;
  final String? errorCode;
  final String? message;
  final String? traceId;

  List<TownsquarePostItem> get posts => items;
}

/// Lightweight Steward-only confidential moderation report summary
/// (`query_received_confidential_reports`, zero reporter identity).
class ConfidentialReportSummary {
  const ConfidentialReportSummary({
    required this.reportId,
    required this.category,
    required this.targetRef,
    this.isP0Urgent = false,
    required this.createdAtUnix,
  });

  final String reportId;
  final String category;
  final String targetRef;
  final bool isP0Urgent;
  final int createdAtUnix;
}

/// Verified preview of a Same-Relay Admin Dashboard QR/Code login challenge (`ADR-0006` §12).
class AdminQrLoginPreview {
  const AdminQrLoginPreview({
    required this.success,
    required this.message,
    this.challengeId,
    this.sasCode,
    this.relayOrigin,
    this.expiresAtUnix = 0,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final String? challengeId;
  final String? sasCode;
  final String? relayOrigin;
  final int expiresAtUnix;
  final String? errorCode;
  final String? traceId;
}

/// Final outcome of approving a Same-Relay Admin Dashboard login via NIP-98 (`ADR-0006` §12).
class AdminQrLoginResult {
  const AdminQrLoginResult({
    required this.success,
    required this.approved,
    required this.message,
    this.expiresAtUnix = 0,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final bool approved;
  final String message;
  final int expiresAtUnix;
  final String? errorCode;
  final String? traceId;
}

/// Canonical Member Shop Verification Claim model matching `ADR-0007` §10.3 #1 byte-for-byte.
class MerchantVerificationClaimModel {
  const MerchantVerificationClaimModel({
    required this.claimId,
    required this.claimantPubkey,
    this.osmNodeId,
    required this.requestedShopName,
    required this.requestedCategory,
    required this.requestedLandmark,
    this.requestedLatE5,
    this.requestedLonE5,
    this.stewardNote = '',
    required this.status,
    this.reviewedByPubkey,
    this.reviewReason = '',
    required this.createdAtUnix,
    required this.updatedAtUnix,
  });

  final String claimId;
  final String claimantPubkey;
  final int? osmNodeId;
  final String requestedShopName;
  final String requestedCategory;
  final String requestedLandmark;
  final int? requestedLatE5;
  final int? requestedLonE5;
  final String stewardNote;
  final String status;
  final String? reviewedByPubkey;
  final String reviewReason;
  final int createdAtUnix;
  final int updatedAtUnix;

  bool get isPending => status == 'pending';
  bool get isApproved => status == 'approved';
  bool get isRejected => status == 'rejected';
  bool get isWithdrawn => status == 'withdrawn';
  bool get isOsmLinked => osmNodeId != null && osmNodeId! > 0;

  static MerchantVerificationClaimModel? fromJson(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final Map<String, dynamic> m = Map<String, dynamic>.from(raw);
    final String claimId = (m['claim_id'] ?? '').toString().trim();
    final String claimantPubkey = (m['claimant_pubkey'] ?? '').toString().trim();
    final String shopName = (m['requested_shop_name'] ?? '').toString().trim();
    final String status = (m['status'] ?? '').toString().trim().toLowerCase();
    if (claimId.isEmpty || claimantPubkey.isEmpty || shopName.isEmpty || status.isEmpty) {
      return null;
    }
    return MerchantVerificationClaimModel(
      claimId: claimId,
      claimantPubkey: claimantPubkey,
      osmNodeId: (m['osm_node_id'] as num?)?.toInt(),
      requestedShopName: shopName,
      requestedCategory: (m['requested_category'] ?? 'merchant').toString().trim(),
      requestedLandmark: (m['requested_landmark'] ?? '').toString().trim(),
      requestedLatE5: (m['requested_lat_e5'] as num?)?.toInt(),
      requestedLonE5: (m['requested_lon_e5'] as num?)?.toInt(),
      stewardNote: (m['steward_note'] ?? '').toString(),
      status: status,
      reviewedByPubkey: m['reviewed_by_pubkey']?.toString().trim(),
      reviewReason: (m['review_reason'] ?? '').toString().trim(),
      createdAtUnix: (m['created_at_unix'] as num?)?.toInt() ?? 0,
      updatedAtUnix: (m['updated_at_unix'] as num?)?.toInt() ?? 0,
    );
  }
}

/// Typed outcome of submitting or withdrawing a Member Shop Verification Claim (`ADR-0007` §10.3).
class MerchantClaimSubmitResult {
  const MerchantClaimSubmitResult({
    required this.success,
    required this.message,
    this.claim,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final MerchantVerificationClaimModel? claim;
  final String? errorCode;
  final String? traceId;
}

/// Pending Zero-Custody Admin Phone Signing Request matching `ADR-0006` §13.3 #2 (Classroom `srq_`)
/// and §15.4 #6 (Governance `gsq_` for `kind:1` announcements & `kind:30078` official groups) byte-for-byte.
class PendingAdminSignRequestModel {
  const PendingAdminSignRequestModel({
    required this.reqId,
    required this.kind,
    required this.summaryLabel,
    required this.dSlug,
    required this.tags,
    required this.content,
    required this.createdAtUnix,
    required this.expiresAtUnix,
    this.pinAfterPublish = false,
  });

  final String reqId;
  final int kind;
  final String summaryLabel;
  final String dSlug;
  final List<List<String>> tags;
  final String content;
  final int createdAtUnix;
  final int expiresAtUnix;
  final bool pinAfterPublish;

  /// Canonical target slug alias matching `target_slug` on Governance sign requests (`gsq_`).
  String get targetSlug => dSlug;

  bool get isClassroom =>
      reqId.startsWith('srq_') || kind == 30004 || kind == 30023 || kind == 5;
  bool get isGovernance =>
      reqId.startsWith('gsq_') || kind == 1 || kind == 30078;
  bool get isCourse => kind == 30004;
  bool get isLesson => kind == 30023;
  bool get isPermanentDelete => kind == 5;
  bool get isAnnouncement => kind == 1;
  bool get isCommunityGroup => kind == 30078;

  String get kindLabel {
    switch (kind) {
      case 30004:
        return 'Course';
      case 30023:
        return 'Lesson';
      case 5:
        return 'Permanent Delete';
      case 1:
        return 'Announcement';
      case 30078:
        return 'Community Group';
      default:
        return 'Draft';
    }
  }

  /// Raw `["role", "<slug>"]` tag values on a `kind:30004` course draft.
  List<String> get rawRoleTags {
    final List<String> out = <String>[];
    for (final List<String> t in tags) {
      if (t.length >= 2 && t[0] == 'role') {
        final String v = t[1].trim().toLowerCase();
        if (v.isNotEmpty && !out.contains(v)) {
          out.add(v);
        }
      }
    }
    return List<String>.unmodifiable(out);
  }

  /// Human-readable role tag labels (e.g. `'Tourist'`, `'Neighbor'`, `'Verified Merchant'`).
  List<String> get roleDisplayLabels => rawRoleTags
      .map((String slug) {
        switch (slug) {
          case 'tourist':
            return 'Tourist';
          case 'probation_member':
            return 'Probation Member';
          case 'neighbor':
            return 'Neighbor';
          case 'program_member':
            return 'Program Member';
          case 'verified_merchant':
            return 'Verified Merchant';
          case 'educator':
            return 'Educator';
          case 'moderator':
            return 'Moderator';
          case 'board_admin':
            return 'Board Admin';
          case 'owner':
            return 'Owner';
          default:
            return slug;
        }
      })
      .toList(growable: false);

  static PendingAdminSignRequestModel? fromJson(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final Map<String, dynamic> m = Map<String, dynamic>.from(raw);
    final String reqId = (m['req_id'] ?? '').toString().trim();
    final int kind = (m['kind'] as num?)?.toInt() ?? 0;
    final String summaryLabel = (m['summary_label'] ?? '').toString().trim();
    final String dSlug = (m['d_slug'] ?? '').toString().trim();
    if (reqId.isEmpty ||
        (kind != 30004 && kind != 30023 && kind != 5) ||
        summaryLabel.isEmpty ||
        dSlug.isEmpty) {
      return null;
    }
    final List<List<String>> parsedTags = <List<String>>[];
    final Object? rawTags = m['tags'];
    if (rawTags is List<dynamic>) {
      for (final dynamic entry in rawTags) {
        if (entry is List<dynamic>) {
          parsedTags.add(entry.map((dynamic e) => e.toString()).toList());
        }
      }
    }
    return PendingAdminSignRequestModel(
      reqId: reqId,
      kind: kind,
      summaryLabel: summaryLabel,
      dSlug: dSlug,
      tags: List<List<String>>.unmodifiable(parsedTags),
      content: (m['content'] ?? '').toString(),
      createdAtUnix: (m['created_at_unix'] as num?)?.toInt() ?? 0,
      expiresAtUnix: (m['expires_at_unix'] as num?)?.toInt() ?? 0,
    );
  }

  /// Parses a Governance phone signing request (`gsq_`, `kind:1` or `kind:30078`, `ADR-0006` §15.4 #6).
  static PendingAdminSignRequestModel? fromGovernanceJson(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final Map<String, dynamic> m = Map<String, dynamic>.from(raw);
    final String reqId = (m['req_id'] ?? '').toString().trim();
    final int kind = (m['kind'] as num?)?.toInt() ?? 0;
    final String summaryLabel = (m['summary_label'] ?? '').toString().trim();
    final String targetSlug =
        (m['target_slug'] ?? m['d_slug'] ?? '').toString().trim();
    if (!RegExp(r'^gsq_[0-9a-f]{24}$').hasMatch(reqId) ||
        (kind != 1 && kind != 30078) ||
        summaryLabel.isEmpty ||
        targetSlug.isEmpty) {
      return null;
    }
    final List<List<String>> parsedTags = <List<String>>[];
    final Object? rawTags = m['tags'];
    if (rawTags is List<dynamic>) {
      for (final dynamic entry in rawTags) {
        if (entry is List<dynamic>) {
          parsedTags.add(entry.map((dynamic e) => e.toString()).toList());
        }
      }
    }
    final bool pinAfterPublish =
        kind == 1 && (m['pin_after_publish'] == true || m['pin_after_publish'] == 1);
    return PendingAdminSignRequestModel(
      reqId: reqId,
      kind: kind,
      summaryLabel: summaryLabel,
      dSlug: targetSlug,
      tags: List<List<String>>.unmodifiable(parsedTags),
      content: (m['content'] ?? '').toString(),
      createdAtUnix: (m['created_at_unix'] as num?)?.toInt() ?? 0,
      expiresAtUnix: (m['expires_at_unix'] as num?)?.toInt() ?? 0,
      pinAfterPublish: pinAfterPublish,
    );
  }
}

/// Typed outcome of locally BIP-340 signing & publishing a Classroom or Governance phone signing
/// request (`ADR-0006` §13.3 & §15.4).
class AdminSignCompleteResult {
  const AdminSignCompleteResult({
    required this.success,
    required this.message,
    this.reqId,
    this.status,
    this.eventId,
    this.kind,
    this.dSlug,
    this.deletedCount,
    this.deletedCoords = const <String>[],
    this.deletedEventIds = const <String>[],
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final String? reqId;
  final String? status;
  final String? eventId;
  final int? kind;
  final String? dSlug;
  final int? deletedCount;
  final List<String> deletedCoords;
  final List<String> deletedEventIds;
  final String? errorCode;
  final String? traceId;

  String? get targetSlug => dSlug;
}

// ---- Sprint J Wave 1 DTOs (`ADR-0006` §19 Amendment 12) ----

/// Admin-only remote invite issuance result (`issue_admin_remote_invite`, `ADR-0006` §19.1 #2).
class AdminRemoteInviteResult {
  const AdminRemoteInviteResult({
    required this.success,
    required this.message,
    this.inviteCode,
    this.inviteUri,
    this.targetRole = 'neighbor',
    this.expiresAtUnix = 0,
    this.maxUses = 1,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final String? inviteCode;
  final String? inviteUri;
  final String targetRole;
  final int expiresAtUnix;
  final int maxUses;
  final String? errorCode;
  final String? traceId;
}

/// Strictly `LocalCommunity`-scoped community member entry (`load_community_member_directory`,
/// `ADR-0006` §19.1 #3, `R-03`, `A-P0-6`, `NEG-01`).
class CommunityMemberEntry {
  const CommunityMemberEntry({
    required this.pubkey,
    required this.npub,
    required this.displayName,
    this.handle,
    this.pictureUrl,
    this.lud16,
    this.isVerifiedMerchant = false,
    this.isCommunitySteward = false,
  });

  static CommunityMemberEntry? fromJson(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final Map<String, dynamic> m = Map<String, dynamic>.from(raw);
    final String pubkey = (m['pubkey'] ?? '').toString().trim();
    if (pubkey.isEmpty) return null;
    final String npub = (m['npub'] ?? '').toString().trim();
    final String displayName = (m['display_name'] ?? '').toString().trim();
    final String handle = (m['handle'] ?? '').toString().trim();
    final String pictureUrl = (m['picture_url'] ?? '').toString().trim();
    final String lud16 = (m['lud16'] ?? '').toString().trim();
    return CommunityMemberEntry(
      pubkey: pubkey,
      npub: npub,
      displayName: displayName.isNotEmpty
          ? displayName
          : (handle.isNotEmpty ? handle : 'Neighbor'),
      handle: handle.isNotEmpty ? handle : null,
      pictureUrl: pictureUrl.isNotEmpty ? pictureUrl : null,
      lud16: lud16.isNotEmpty ? lud16 : null,
      isVerifiedMerchant: m['is_verified_merchant'] == true,
      isCommunitySteward: m['is_community_steward'] == true,
    );
  }

  final String pubkey;
  final String npub;
  final String displayName;
  final String? handle;
  final String? pictureUrl;
  final String? lud16;
  final bool isVerifiedMerchant;
  final bool isCommunitySteward;

  bool get hasPaymentAddress => lud16 != null && lud16!.trim().isNotEmpty;
}

class CommunityMemberDirectoryResult {
  const CommunityMemberDirectoryResult({
    required this.success,
    required this.communityName,
    required this.members,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String communityName;
  final List<CommunityMemberEntry> members;
  final String? errorCode;
  final String? traceId;
}

/// Privacy-preserving passive app update check result (`check_app_update`, `ADR-0006` §19.2 #1, `R-06`).
class AppUpdateCheckResult {
  const AppUpdateCheckResult({
    required this.success,
    this.updateAvailable = false,
    this.latestVersion = '',
    this.latestBuildNumber = 0,
    this.downloadUrlArm64 = '',
    this.downloadUrlArmeabi = '',
    this.sha256Arm64 = '',
    this.sha256Armeabi = '',
    this.releaseNotesShort = '',
    this.checkedAtUnix = 0,
    this.errorCode,
    this.traceId,
  });

  factory AppUpdateCheckResult.fromJson(
    Map<String, dynamic> json, {
    String? traceId,
  }) {
    return AppUpdateCheckResult(
      success: true,
      updateAvailable: json['update_available'] == true,
      latestVersion: (json['latest_version'] ?? '').toString().trim(),
      latestBuildNumber: (json['latest_build_number'] as num?)?.toInt() ?? 0,
      downloadUrlArm64: (json['download_url_arm64'] ?? '').toString().trim(),
      downloadUrlArmeabi:
          (json['download_url_armeabi'] ?? '').toString().trim(),
      sha256Arm64: (json['sha256_arm64'] ?? '').toString().trim(),
      sha256Armeabi: (json['sha256_armeabi'] ?? '').toString().trim(),
      releaseNotesShort: (json['release_notes_short'] ?? '').toString().trim(),
      checkedAtUnix: (json['checked_at_unix'] as num?)?.toInt() ?? 0,
      traceId: traceId,
    );
  }

  final bool success;
  final bool updateAvailable;
  final String latestVersion;
  final int latestBuildNumber;
  final String downloadUrlArm64;
  final String downloadUrlArmeabi;
  final String sha256Arm64;
  final String sha256Armeabi;
  final String releaseNotesShort;
  final int checkedAtUnix;
  final String? errorCode;
  final String? traceId;

  String preferredDownloadUrl({bool preferArm64 = true}) {
    if (preferArm64 && downloadUrlArm64.isNotEmpty) return downloadUrlArm64;
    if (downloadUrlArmeabi.isNotEmpty) return downloadUrlArmeabi;
    return downloadUrlArm64;
  }

  /// Derives the validated download host dynamically without hardcoding domain literals (`INV-M23-06`).
  String get downloadHost {
    final Uri? uri = Uri.tryParse(preferredDownloadUrl());
    return (uri != null && uri.host.isNotEmpty) ? uri.host.toLowerCase() : '';
  }
}

/// Typed result for 12-word Bitcoin-wallet-only restore (`restore_wallet_only_from_mnemonic`,
/// `ADR-0006` §19.2 #3, `A-P0-4`, `SEC-SJ-05`).
class WalletOnlyRestoreResult {
  const WalletOnlyRestoreResult({
    required this.success,
    required this.message,
    this.pubkeyHex,
    this.npub,
    this.walletBackupState = 'active',
    this.nostrBackupConfirmed = false,
    this.hasPersonalVault = false,
    this.walletOnlyRestore = true,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String message;
  final String? pubkeyHex;
  final String? npub;
  final String walletBackupState;
  final bool nostrBackupConfirmed;
  final bool hasPersonalVault;
  final bool walletOnlyRestore;
  final String? errorCode;
  final String? traceId;
}

/// PIN-gated 12-word recovery reveal result (`reveal_recovery_mnemonic`, `ADR-0006` §19.2 #3, `SEC-SJ-05`).
///
/// Callers MUST invoke [wipeWords] on dismiss, lifecycle pause/inactive, or `dispose()`.
class RecoveryMnemonicRevealResult {
  RecoveryMnemonicRevealResult({
    required this.success,
    required this.message,
    List<String> words = const <String>[],
    this.errorCode,
    this.traceId,
  }) : _words = List<String>.of(words);

  final bool success;
  final String message;
  final List<String> _words;
  final String? errorCode;
  final String? traceId;

  List<String> get words => List<String>.unmodifiable(_words);

  void wipeWords() {
    for (int i = 0; i < _words.length; i++) {
      _words[i] = '';
    }
    _words.clear();
  }

  @override
  String toString() =>
      'RecoveryMnemonicRevealResult(success: $success, wordCount: ${_words.length}, '
      'errorCode: $errorCode)';
}

/// Live engagement counters for a Townsquare note (`hydrate_townsquare_engagement`, `R-10`).
class TownsquareNoteEngagement {
  const TownsquareNoteEngagement({
    this.replyCount = 0,
    this.repostCount = 0,
    this.likeCount = 0,
    this.zapTotalSats = 0,
  });

  factory TownsquareNoteEngagement.fromJson(Map<String, dynamic> json) {
    return TownsquareNoteEngagement(
      replyCount: (json['reply_count'] as num?)?.toInt() ?? 0,
      repostCount: (json['repost_count'] as num?)?.toInt() ?? 0,
      likeCount: (json['like_count'] as num?)?.toInt() ?? 0,
      zapTotalSats: (json['zap_total_sats'] as num?)?.toInt() ?? 0,
    );
  }

  final int replyCount;
  final int repostCount;
  final int likeCount;
  final int zapTotalSats;
}

/// Bounded quoted-note preview (`max_quote_depth = 1`, `hydrate_townsquare_engagement`, `R-14`).
class QuotedNotePreview {
  const QuotedNotePreview({
    required this.eventId,
    required this.pubkey,
    required this.authorName,
    this.authorPictureUrl,
    required this.contentPreview,
    this.createdAtUnix = 0,
  });

  static QuotedNotePreview? fromJson(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final Map<String, dynamic> m = Map<String, dynamic>.from(raw);
    final String eventId = (m['event_id'] ?? '').toString().trim().toLowerCase();
    final String pubkey = (m['pubkey'] ?? '').toString().trim().toLowerCase();
    if (eventId.isEmpty || pubkey.isEmpty) return null;
    final String authorName = (m['author_name'] ?? '').toString().trim();
    final String pictureUrl = (m['author_picture_url'] ?? '').toString().trim();
    final String preview = (m['content_preview'] ?? '').toString().trim();
    return QuotedNotePreview(
      eventId: eventId,
      pubkey: pubkey,
      authorName: authorName.isNotEmpty ? authorName : 'Neighbor',
      authorPictureUrl: pictureUrl.isNotEmpty ? pictureUrl : null,
      contentPreview: preview,
      createdAtUnix: (m['created_at'] as num?)?.toInt() ?? 0,
    );
  }

  final String eventId;
  final String pubkey;
  final String authorName;
  final String? authorPictureUrl;
  final String contentPreview;
  final int createdAtUnix;
}

class TownsquareEngagementHydrationResult {
  const TownsquareEngagementHydrationResult({
    required this.success,
    required this.scope,
    this.engagement = const <String, TownsquareNoteEngagement>{},
    this.quotedNotes = const <String, QuotedNotePreview>{},
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String scope;
  final Map<String, TownsquareNoteEngagement> engagement;
  final Map<String, QuotedNotePreview> quotedNotes;
  final String? errorCode;
  final String? traceId;
}

/// Historical BTC/Fiat rate series (`load_bitcoin_rate_history`, `ADR-0006` §19.3 #2, `R-11`).
class BitcoinRateHistoryResult {
  const BitcoinRateHistoryResult({
    required this.success,
    required this.currency,
    required this.timeframe,
    this.points = const <RateHistoryPoint>[],
    this.deltaBps,
    this.isOfflineFallback = false,
    this.suppressedSatsOnly = false,
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final String currency;
  final String timeframe;
  final List<RateHistoryPoint> points;
  final int? deltaBps;
  final bool isOfflineFallback;
  final bool suppressedSatsOnly;
  final String? errorCode;
  final String? traceId;
}

/// Non-secret outbox queue metadata item (`inspect_outbox_queue`, `ADR-0006` §19.3 #5, `P1-7`).
/// Contains ZERO event content, gift-wrap payloads, or zap memos!
class OutboxQueueItem {
  const OutboxQueueItem({
    required this.outboxId,
    required this.scope,
    required this.kind,
    required this.relayHost,
    required this.attempts,
    this.lastErrorCode,
    required this.createdAtUnix,
  });

  static OutboxQueueItem? fromJson(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final Map<String, dynamic> m = Map<String, dynamic>.from(raw);
    final String outboxId = (m['outbox_id'] ?? '').toString().trim();
    if (outboxId.isEmpty) return null;
    final String err = (m['last_error_code'] ?? '').toString().trim();
    return OutboxQueueItem(
      outboxId: outboxId,
      scope: (m['scope'] ?? 'local_community').toString().trim(),
      kind: (m['kind'] as num?)?.toInt() ?? 0,
      relayHost: (m['relay_host'] ?? '').toString().trim(),
      attempts: (m['attempts'] as num?)?.toInt() ?? 0,
      lastErrorCode: err.isNotEmpty ? err : null,
      createdAtUnix: (m['created_at_unix'] as num?)?.toInt() ?? 0,
    );
  }

  final String outboxId;
  final String scope;
  final int kind;
  final String relayHost;
  final int attempts;
  final String? lastErrorCode;
  final int createdAtUnix;
}

class OutboxInspectResult {
  const OutboxInspectResult({
    required this.success,
    this.items = const <OutboxQueueItem>[],
    this.errorCode,
    this.traceId,
  });

  final bool success;
  final List<OutboxQueueItem> items;
  final String? errorCode;
  final String? traceId;
}
