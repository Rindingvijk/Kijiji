/// Tier-2 Application DTOs for Bitcoin Babies · Kimbo, Ruiru (Master-Shell v2).
///
/// Pure Dart data models shared between `AppRuntimeFacade` and Tier-3 Presentation.
/// Zero Flutter UI imports and zero Tier-1 crypto/FFI imports.

enum TownsquarePostKind { note, discount, event, article }

enum TownsquareFilter { all, discounts, photos, events }

enum MarketSection { products, merchants }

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

class WalletOperationResult {
  const WalletOperationResult({
    required this.success,
    required this.message,
    this.errorCode,
    this.invoiceOrReceipt,
    this.traceId,
  });

  final bool success;
  final String message;
  final String? errorCode;
  final String? invoiceOrReceipt;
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
    required this.zapsSats,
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
  });

  final String id;
  final TownsquarePostKind kind;
  final String authorName;
  final String authorInitials;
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

  TownsquarePostItem copyWith({int? zapsSats}) {
    return TownsquarePostItem(
      id: id,
      kind: kind,
      authorName: authorName,
      authorInitials: authorInitials,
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
    );
  }
}

class MarketProductItem {
  const MarketProductItem({
    required this.id,
    required this.name,
    required this.merchantName,
    required this.priceSats,
    required this.category,
    this.discountTag,
  });

  final String id;
  final String name;
  final String merchantName;
  final int priceSats;
  final String category;
  final String? discountTag;
}

class MarketMerchantItem {
  const MarketMerchantItem({
    required this.id,
    required this.name,
    required this.specialty,
    required this.neighborhood,
    required this.acceptsSpark,
    required this.verified,
  });

  final String id;
  final String name;
  final String specialty;
  final String neighborhood;
  final bool acceptsSpark;
  final bool verified;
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
