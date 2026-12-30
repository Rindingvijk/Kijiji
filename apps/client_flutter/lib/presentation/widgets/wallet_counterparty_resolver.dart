/// Pure Tier-3 Wallet Payment Counterparty & Profile Resolver (`Sprint M` M4).
///
/// Resolves each [WalletActivityItem] against known Kijiji/Nostr [UserProfileModel]s
/// and saved [WalletContactItem]s in deterministic priority order:
/// 1. Exact case-insensitive `pubkey` match (`tx.counterpartyPubkey`) -> matched profile
/// 2. Exact case-insensitive address match (`tx.counterpartyAddress`) against known
///    profiles (`lud16`, `communityAliasLud16`, `externalByoLud16`) -> matched profile
/// 3. Exact case-insensitive address/pubkey match against saved [WalletContactItem]s
/// 4. Clean formatted raw address (`naomi@getkijiji.com` in full; long `spark1...` /
///    `bc1...` middle-ellipsized as `spark1q9…4k2m`)
/// 5. Graceful fallback (`Incoming Payment` / `Outgoing Payment`).
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`,
/// `lib/core/security/`, or `rust_ffi_runtime_facade.dart` imports.

import '../../application/app_runtime_facade.dart';

/// Resolved counterparty metadata for display on Wallet rows, Paper Receipts,
/// and the `"Received!"` celebration overlay.
class ResolvedWalletCounterparty {
  const ResolvedWalletCounterparty({
    required this.displayName,
    required this.hasRealCounterparty,
    this.formattedAddress,
    this.rawAddress,
    this.matchedProfile,
    this.matchedContact,
    this.memo,
  });

  final String displayName;
  final bool hasRealCounterparty;
  final String? formattedAddress;
  final String? rawAddress;
  final UserProfileModel? matchedProfile;
  final WalletContactItem? matchedContact;
  final String? memo;
}

/// Returns `true` for generic placeholder labels that should not be rendered as
/// a real sender name (e.g., on the `"Received!"` celebration screen).
bool isGenericWalletCounterpartyLabel(String? raw) {
  final String norm = (raw ?? '').trim().toLowerCase();
  return norm.isEmpty ||
      norm == 'incoming payment' ||
      norm == 'outgoing payment' ||
      norm == 'neighbor payment' ||
      norm == 'received bitcoin' ||
      norm == 'sent bitcoin' ||
      norm == 'unknown';
}

/// Formats long non-LNURL payment addresses (`spark1...`, `bc1...`, `lnurl1...`)
/// cleanly with middle-ellipsis (`spark1q9…4k2m`), while keeping short Lightning
/// Addresses (`naomi@getkijiji.com`, `alice@blink.sv`) readable in full.
String formatCompactWalletAddress(String raw) {
  final String clean = raw.trim();
  if (clean.isEmpty) return '';
  if (clean.contains('@') && clean.length <= 36) {
    return clean;
  }
  if (clean.length <= 20) {
    return clean;
  }
  return '${clean.substring(0, 8)}…${clean.substring(clean.length - 4)}';
}

bool _profileMatchesAddress(UserProfileModel profile, String lowerAddress) {
  final List<String?> candidates = <String?>[
    profile.lud16,
    profile.permanentLud16,
    profile.communityAliasLud16,
  ];
  for (final String? candidate in candidates) {
    if (candidate != null && candidate.trim().toLowerCase() == lowerAddress) {
      return true;
    }
  }
  return false;
}

/// Resolves [tx] against [knownProfiles] and [walletContacts] cleanly.
ResolvedWalletCounterparty resolveWalletCounterparty(
  WalletActivityItem tx, {
  List<UserProfileModel> knownProfiles = const <UserProfileModel>[],
  List<WalletContactItem> walletContacts = const <WalletContactItem>[],
}) {
  final String? rawAddress = (tx.counterpartyAddress ?? '').trim().isNotEmpty
      ? tx.counterpartyAddress!.trim()
      : null;
  final String? lowerAddress = rawAddress?.toLowerCase();
  final String? lowerPubkey = (tx.counterpartyPubkey ?? '').trim().isNotEmpty
      ? tx.counterpartyPubkey!.trim().toLowerCase()
      : null;
  final String? memo =
      (tx.memo ?? '').trim().isNotEmpty ? tx.memo!.trim() : null;

  UserProfileModel? matchedProfile;
  WalletContactItem? matchedContact;

  // 1. Exact pubkey match against known Kijiji/Nostr profiles
  if (lowerPubkey != null) {
    for (final UserProfileModel profile in knownProfiles) {
      if (profile.pubkey.trim().toLowerCase() == lowerPubkey) {
        matchedProfile = profile;
        break;
      }
    }
  }

  // 2. Exact case-insensitive lud16/address match against known profiles
  if (matchedProfile == null && lowerAddress != null) {
    for (final UserProfileModel profile in knownProfiles) {
      if (_profileMatchesAddress(profile, lowerAddress)) {
        matchedProfile = profile;
        break;
      }
    }
  }

  // 3. Saved WalletContactItem match (by address or pubkey)
  for (final WalletContactItem contact in walletContacts) {
    final bool addrHit = lowerAddress != null &&
        contact.lud16.trim().toLowerCase() == lowerAddress;
    final bool pkHit = lowerPubkey != null &&
        (contact.pubkey ?? '').trim().toLowerCase() == lowerPubkey;
    if (addrHit || pkHit) {
      matchedContact = contact;
      break;
    }
  }

  // If contact carries a pubkey, also link the matching profile when available
  if (matchedProfile == null &&
      matchedContact != null &&
      (matchedContact.pubkey ?? '').trim().isNotEmpty) {
    final String contactPk = matchedContact.pubkey!.trim().toLowerCase();
    for (final UserProfileModel profile in knownProfiles) {
      if (profile.pubkey.trim().toLowerCase() == contactPk) {
        matchedProfile = profile;
        break;
      }
    }
  }

  final String? effectiveRawAddress = rawAddress ??
      ((matchedContact != null && matchedContact.lud16.trim().isNotEmpty)
          ? matchedContact.lud16.trim()
          : (matchedProfile?.lud16?.trim().isNotEmpty == true
              ? matchedProfile!.lud16!.trim()
              : null));
  final String? formattedAddress = effectiveRawAddress != null
      ? formatCompactWalletAddress(effectiveRawAddress)
      : null;

  final String fallbackGeneric =
      tx.isIncoming ? 'Incoming Payment' : 'Outgoing Payment';

  if (matchedProfile != null && matchedProfile.displayName.trim().isNotEmpty) {
    return ResolvedWalletCounterparty(
      displayName: matchedProfile.displayName.trim(),
      hasRealCounterparty: true,
      formattedAddress: formattedAddress,
      rawAddress: effectiveRawAddress,
      matchedProfile: matchedProfile,
      matchedContact: matchedContact,
      memo: memo,
    );
  }

  if (matchedContact != null && matchedContact.displayName.trim().isNotEmpty) {
    return ResolvedWalletCounterparty(
      displayName: matchedContact.displayName.trim(),
      hasRealCounterparty: true,
      formattedAddress: formattedAddress,
      rawAddress: effectiveRawAddress,
      matchedProfile: matchedProfile,
      matchedContact: matchedContact,
      memo: memo,
    );
  }

  if (formattedAddress != null && formattedAddress.isNotEmpty) {
    return ResolvedWalletCounterparty(
      displayName: formattedAddress,
      hasRealCounterparty: true,
      formattedAddress: formattedAddress,
      rawAddress: effectiveRawAddress,
      memo: memo,
    );
  }

  final String cleanLegacy = tx.counterparty.trim();
  if (!isGenericWalletCounterpartyLabel(cleanLegacy)) {
    return ResolvedWalletCounterparty(
      displayName: cleanLegacy,
      hasRealCounterparty: true,
      memo: memo,
    );
  }

  return ResolvedWalletCounterparty(
    displayName: fallbackGeneric,
    hasRealCounterparty: false,
    memo: memo,
  );
}
