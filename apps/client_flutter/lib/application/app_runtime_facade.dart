/// Tier-2 Replaceable Dart Application Facade (`ADR-0002` §4 #1, `QA-P3-02`, `CR-S0-02`).
///
/// Decouples 100% of Tier-3 Flutter Presentation (`lib/presentation/**`) from BOTH
/// Tier-1 Security Guards (`lib/core/security/**`) AND live Rust `cdylib` (`crates/app-runtime`)
/// bindings so Presentation has ZERO direct Tier-1 imports (`DAG-03`).

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import '../core/security/native_security_channels.dart'
    show ScreenSecurityChannel;
import '../core/security/security_guards.dart';
import 'community_models.dart';
import 'dm_payment_request_parser.dart';
import 'external_link_launcher.dart';
import 'external_media_link_sanitizer.dart';
import 'image_picker_service.dart';
import 'pos_display_session_client.dart';

export '../core/security/security_guards.dart'
    show RateFreshnessBand, WalletBackupState, WebAuthMode;
export 'admin_login_deeplink_bridge.dart';
export 'app_deeplink_bridge.dart';
export 'biometric_auth_bridge.dart';
export 'community_models.dart';
export 'dm_payment_request_parser.dart';
export 'external_link_launcher.dart';
export 'external_media_link_sanitizer.dart';
export 'image_picker_service.dart';
export 'pos_display_session_client.dart';
export 'qr_scanner_bridge.dart';
export 'text_polish_service.dart';

/// Payout target classification matching Rust `core_protocol_engine::commerce::PayoutTargetClass` (`SEC-P4S6-SPEC-04`).
enum PayoutTargetClass {
  /// Reusable merchant target pinned in `merchant_payout_pins` (unified `lud16`/`https://.../.well-known/lnurlp/...`, static Spark, L1).
  reusableMerchantTarget,

  /// Single-use ephemeral mainnet BOLT11 invoice (`lnbc...`); enforces 72h relay check but NEVER overwrites merchant pins.
  ephemeralBolt11Mainnet,
}

/// Canonicalized payout target + domain-separated SHA-256 digest (`SEC-P4S6-SPEC-04`).
class ClassifiedPayoutTarget {
  const ClassifiedPayoutTarget({
    required this.targetClass,
    required this.targetSha256,
    required this.canonicalTarget,
    this.recipientDomain,
  });

  final PayoutTargetClass targetClass;
  final String targetSha256;
  final String canonicalTarget;
  final String? recipientDomain;

  bool get isEphemeralBolt11 =>
      targetClass == PayoutTargetClass.ephemeralBolt11Mainnet;
}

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
    this.communityShortName = 'Local Hub',
    this.cityWeatherCode = 'rainy',
    this.cityTemperatureCelsius = 23,
    this.memberDisplayName = 'Grace Wanjiku',
    this.memberNpubShort = 'npub1q8x…9k4m',
    this.completedLessons = 3,
    this.totalLessons = 5,
    this.shopPubkey =
        'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
    this.activeWalletSlot = ProfileSlot.personal,
    this.hasShopVault = false,
    this.shopBalanceSats = 0,
    this.platformLnurlDomain = '',
    this.bitcoinNetwork = 'mainnet',
    this.liveSparkEnabled = false,
    this.liveSparkConnected = false,
    this.walletBackendMode = 'offline_pilot_preview',
    this.liveLnurlEnabled = false,
    this.sparkSyncError,
    this.sparkLnurlDomain,
    this.fiatDisplaySuppressedByUser = false,
    this.balanceDisplayInFiat = false,
    this.preferredCurrencyOverride,
    this.quickZapDefaultSats = defaultQuickZapSats,
    this.rateHistory = const <RateHistoryPoint>[],
    this.rateDeltaBps,
    this.marketCategories = marketListingCategories,
  });

  final String communityName;
  final String communityShortName;

  /// City-level Zero-GPS weather code sourced strictly from Community Relay (`SEC-P1-002`).
  final String cityWeatherCode;

  /// City-level Zero-GPS temperature (°C) broadcast by the Community Server (`SEC-P1-002`).
  final int cityTemperatureCelsius;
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
  final ProfileSlot activeWalletSlot;
  final bool hasShopVault;
  final int shopBalanceSats;
  final String platformLnurlDomain;
  final String bitcoinNetwork;
  final bool liveSparkEnabled;
  final bool liveSparkConnected;
  final String walletBackendMode;
  final bool liveLnurlEnabled;
  final String? sparkSyncError;
  final String? sparkLnurlDomain;
  final bool fiatDisplaySuppressedByUser;
  final bool balanceDisplayInFiat;
  final String? preferredCurrencyOverride;
  final int quickZapDefaultSats;
  final List<RateHistoryPoint> rateHistory;
  final int? rateDeltaBps;

  /// Community-configurable Market categories (hydrated from active community; defaults to 12 categories).
  final List<String> marketCategories;

  List<String> get effectiveMarketCategories =>
      resolveMarketCategories(marketCategories);

  int get activeBalanceSats =>
      activeWalletSlot == ProfileSlot.shop && hasShopVault
          ? shopBalanceSats
          : balanceSats;

  int? get activeBalanceFiatMajor => fiatMajorForSats(activeBalanceSats);

  RateFreshnessBand get rateFreshness => classifyRateFreshness(
        fetchedAtUnix: rateFetchedAtUnix,
        nowUnix: nowUnix,
      );

  /// Alias for [rateFreshness] used by amount-sheet callers.
  RateFreshnessBand get fiatRateFreshness => rateFreshness;

  bool get isWalletUnlocked =>
      WalletActivationGuard.canReceiveOrSend(walletBackupState);

  /// True strictly when an unlocked live Spark wallet is unreachable or
  /// reporting a sync error (`DC-FC3-02`). NEVER true while `LockedUnbacked`.
  bool get isLiveSparkOutage =>
      isWalletUnlocked &&
      liveSparkEnabled &&
      (!liveSparkConnected ||
          (sparkSyncError != null && sparkSyncError!.trim().isNotEmpty));

  /// Pure integer fiat major estimate for 1,000 sats (returns null when >24h or user suppressed).
  int? get fiatMajorFor1000Sats {
    if (fiatDisplaySuppressedByUser ||
        rateFreshness == RateFreshnessBand.suppressedSatsOnly24h ||
        satsPerFiatMajorX100 <= 0) {
      return null;
    }
    return (1000 * 100) ~/ satsPerFiatMajorX100;
  }

  /// Pure integer fiat major estimate for the current wallet balance (null when >24h or user suppressed).
  int? get balanceFiatMajor {
    if (fiatDisplaySuppressedByUser ||
        rateFreshness == RateFreshnessBand.suppressedSatsOnly24h ||
        satsPerFiatMajorX100 <= 0) {
      return null;
    }
    return (balanceSats * 100) ~/ satsPerFiatMajorX100;
  }

  /// Pure integer fiat major estimate for any sats amount (null when >24h or user suppressed).
  int? fiatMajorForSats(int sats) {
    if (fiatDisplaySuppressedByUser ||
        rateFreshness == RateFreshnessBand.suppressedSatsOnly24h ||
        satsPerFiatMajorX100 <= 0) {
      return null;
    }
    return (sats * 100) ~/ satsPerFiatMajorX100;
  }

  double get classroomProgress =>
      totalLessons <= 0 ? 0.0 : (completedLessons / totalLessons).clamp(0.0, 1.0);

  int get classroomProgressPercent => (classroomProgress * 100).round();
}

/// Live Spark-rate price-anchoring helpers for Market listings.
///
/// - `SAT`-anchored listings keep [MarketProductItem.priceSats] fixed while fiat
///   moves live with the current exchange rate (or `null` when suppressed/`SATS_ONLY`).
/// - Fiat-anchored listings matching [HomeSnapshot.fiatCurrency] keep fiat fixed at
///   [MarketProductItem.priceAmountStr] while sats move live with the Spark rate
///   (falling back safely to [MarketProductItem.priceSats] when the rate is suppressed >24h).
extension MarketProductPriceAnchoring on MarketProductItem {
  static int? _parsePriceAmountMinor(String? raw) {
    if (raw == null) return null;
    final String clean = raw.trim().replaceAll(',', '');
    if (clean.isEmpty || !RegExp(r'^[0-9]+(?:\.[0-9]{1,2})?$').hasMatch(clean)) {
      return null;
    }
    final List<String> parts = clean.split('.');
    final int? major = int.tryParse(parts[0]);
    if (major == null || major < 0 || major > 999999999999) return null;
    int minor = 0;
    if (parts.length == 2) {
      final String frac = parts[1];
      minor = frac.length == 1
          ? (int.tryParse(frac) ?? 0) * 10
          : (int.tryParse(frac) ?? 0);
    }
    return major * 100 + minor;
  }

  bool get isSatsAnchored {
    final String c = currency.trim().toUpperCase();
    return c.isEmpty || c == 'SAT' || c == 'SATS';
  }

  /// Resolves the live satoshi display/payment amount for this listing under [snap].
  int resolveDisplaySats(HomeSnapshot snap) {
    if (isSatsAnchored) {
      return priceSats;
    }
    final String itemCur = currency.trim().toUpperCase();
    final String snapCur = snap.fiatCurrency.trim().toUpperCase();
    if (itemCur != snapCur) {
      return priceSats;
    }
    if (snap.rateFreshness == RateFreshnessBand.suppressedSatsOnly24h ||
        snap.satsPerFiatMajorX100 <= 0) {
      return priceSats;
    }
    final int? fiatMinor = _parsePriceAmountMinor(priceAmountStr);
    if (fiatMinor == null || fiatMinor <= 0) {
      return priceSats;
    }
    final int computed =
        (fiatMinor * snap.satsPerFiatMajorX100 + 5000) ~/ 10000;
    return computed > 0 ? computed : priceSats;
  }

  /// Resolves the live local-fiat major estimate for this listing under [snap]
  /// (returns `null` when fiat display is suppressed by user or `> 24h` stale).
  int? resolveDisplayFiatMajor(HomeSnapshot snap) {
    if (snap.fiatDisplaySuppressedByUser ||
        snap.rateFreshness == RateFreshnessBand.suppressedSatsOnly24h ||
        snap.satsPerFiatMajorX100 <= 0) {
      return null;
    }
    if (isSatsAnchored) {
      return snap.fiatMajorForSats(priceSats);
    }
    final String itemCur = currency.trim().toUpperCase();
    final String snapCur = snap.fiatCurrency.trim().toUpperCase();
    if (itemCur == snapCur) {
      final int? fiatMinor = _parsePriceAmountMinor(priceAmountStr);
      if (fiatMinor != null && fiatMinor > 0) {
        return (fiatMinor + 50) ~/ 100;
      }
    }
    return snap.fiatMajorForSats(priceSats);
  }
}

/// Replaceable abstract facade backed by `crates/app-runtime` in production and
/// `FakeAppRuntimeFacade` in offline headless `flutter test`.
abstract class AppRuntimeFacade {
  bool get isWebSurface;
  WebAuthMode get webAuthMode;

  /// Whether live network transport (`wss://` / `https://`) is active on this runtime.
  bool get isLiveNetworkEnabled => false;

  /// Whether this runtime is operating in zero-mockup Live Community Mode.
  bool get isLiveCommunityMode => false;

  /// Active community's verified HTTPS Blossom media origin (for example
  /// `https://media.community.example`), or `null` when no community is active.
  ///
  /// Used by both Tier-2 facade parsing and Tier-3 presentation widgets with
  /// [sanitizePinnedBlossomImageUrl] so remote avatars/banners are strictly
  /// origin-pinned (`SEC-B1-02`, `SEC-B1-04`).
  String? get activeBlossomOriginUrl => null;

  /// Active community's validated public FQDN relay host (for example
  /// `relay.community.example`), used for strictly local client-side map tile
  /// URL construction (`ADR-0007`, `SEC-ADR07-01`).
  String? get activeRelayHost => null;

  /// Single swappable platform LNURL domain hydrated from Rust runtime snapshots
  /// (`DEFAULT_PLATFORM_LNURL_DOMAIN`, `INV-M23-06`).
  String get platformLnurlDomain;

  /// Optional active community alias LNURL domain (Mode A/B), or `null` when unavailable.
  String? get optionalCommunityAliasDomain => null;

  /// Returns `true` when [lud16] uses the runtime-provided permanent [platformDomain]
  /// case-insensitively (`INV-M23-06` — zero hardcoded platform domain literals).
  static bool isPermanentPlatformLnurlAddress(
    String? lud16, {
    required String platformDomain,
  }) {
    if (lud16 == null) return false;
    final String cleanPlatform = platformDomain.trim().toLowerCase();
    if (cleanPlatform.isEmpty || !isValidPublicFqdn(cleanPlatform)) {
      return false;
    }
    final String? canonical = validateLud16FormatStrict(lud16);
    if (canonical == null) return false;
    final int atIdx = canonical.indexOf('@');
    if (atIdx <= 0 || atIdx != canonical.lastIndexOf('@')) return false;
    final String domain = canonical.substring(atIdx + 1);
    return domain == cleanPlatform;
  }

  static final RegExp _forbiddenBlossomUrlChars = RegExp(
    r'[\s\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]',
  );
  static final RegExp _canonicalBlossomSha256Path = RegExp(
    r'^/blossom/[0-9a-f]{64}$',
  );

  static String? _parsePinnedHttpsOriginHost(String? rawOrigin) {
    if (rawOrigin == null) return null;
    final String trimmed = rawOrigin.trim();
    if (trimmed.isEmpty ||
        trimmed.length > 2048 ||
        !trimmed.toLowerCase().startsWith('https://') ||
        trimmed.contains(r'\') ||
        trimmed.contains('@') ||
        trimmed.contains('?') ||
        trimmed.contains('#') ||
        trimmed.contains('%') ||
        _forbiddenBlossomUrlChars.hasMatch(trimmed)) {
      return null;
    }
    final Uri? uri = Uri.tryParse(trimmed);
    if (uri == null ||
        uri.scheme.toLowerCase() != 'https' ||
        !uri.hasAuthority ||
        uri.userInfo.isNotEmpty ||
        uri.hasQuery ||
        uri.hasFragment ||
        (uri.hasPort && uri.port != 443) ||
        (uri.path.isNotEmpty && uri.path != '/')) {
      return null;
    }
    final String host = uri.host.toLowerCase();
    if (!isValidPublicFqdn(host)) {
      return null;
    }
    final String withoutScheme = trimmed.substring('https://'.length);
    final String rawAuthority = withoutScheme.endsWith('/')
        ? withoutScheme.substring(0, withoutScheme.length - 1)
        : withoutScheme;
    if (rawAuthority.contains('/')) {
      return null;
    }
    final String rawAuthorityLower = rawAuthority.toLowerCase();
    if (rawAuthorityLower != host && rawAuthorityLower != '$host:443') {
      return null;
    }
    return host;
  }

  /// Fail-closed Blossom image URL validator (`SEC-B1-02`, `SEC-B1-04`).
  ///
  /// Parity with Rust `validate_pinned_community_blossom_url`:
  /// - Rejects null/empty, whitespace/control/BiDi/backslash/percent chars,
  ///   `userInfo`, query/fragment, non-`https` scheme, explicit ports other than
  ///   `443`, IP literals, and non-public FQDNs.
  /// - Validates [allowedBlossomOriginUrl] with the identical HTTPS + public FQDN
  ///   + port-443 checks and requires exact lowercase host equality.
  /// - Requires path strictly matching `^/blossom/[0-9a-f]{64}$`.
  /// - Returns canonical `https://<allowedHost>/blossom/<64hex>` or `null`.
  static String? sanitizePinnedBlossomImageUrl(
    String? rawUrl, {
    required String? allowedBlossomOriginUrl,
  }) {
    final String? allowedHost =
        _parsePinnedHttpsOriginHost(allowedBlossomOriginUrl);
    if (allowedHost == null || rawUrl == null) {
      return null;
    }
    final String trimmed = rawUrl.trim();
    if (trimmed.isEmpty ||
        trimmed.length > 2048 ||
        !trimmed.toLowerCase().startsWith('https://') ||
        trimmed.contains(r'\') ||
        trimmed.contains('@') ||
        trimmed.contains('?') ||
        trimmed.contains('#') ||
        trimmed.contains('%') ||
        _forbiddenBlossomUrlChars.hasMatch(trimmed)) {
      return null;
    }
    final Uri? uri = Uri.tryParse(trimmed);
    if (uri == null ||
        uri.scheme.toLowerCase() != 'https' ||
        !uri.hasAuthority ||
        uri.userInfo.isNotEmpty ||
        uri.hasQuery ||
        uri.hasFragment ||
        (uri.hasPort && uri.port != 443)) {
      return null;
    }
    final String host = uri.host.toLowerCase();
    if (!isValidPublicFqdn(host) || host != allowedHost) {
      return null;
    }
    final String withoutScheme = trimmed.substring('https://'.length);
    final int slashIdx = withoutScheme.indexOf('/');
    if (slashIdx <= 0) {
      return null;
    }
    final String rawAuthority =
        withoutScheme.substring(0, slashIdx).toLowerCase();
    final String rawPath = withoutScheme.substring(slashIdx);
    if (rawAuthority != allowedHost && rawAuthority != '$allowedHost:443') {
      return null;
    }
    if (!_canonicalBlossomSha256Path.hasMatch(rawPath)) {
      return null;
    }
    return 'https://$allowedHost$rawPath';
  }

  /// Resolves either a pinned `https://<allowedHost>/blossom/<64hex>` URL or a
  /// canonical `blossom://<64hex>` reference to `https://<allowedHost>/blossom/<64hex>`,
  /// strictly passing the result through [sanitizePinnedBlossomImageUrl].
  ///
  /// Returns `null` when [allowedBlossomOriginUrl] is missing/invalid (e.g.
  /// International scope where external unpinned images are strictly forbidden)
  /// or when [rawRef] does not match the active community's pinned Blossom host.
  static String? resolvePinnedBlossomImageUrl(
    String? rawRef, {
    required String? allowedBlossomOriginUrl,
  }) {
    if (rawRef == null || allowedBlossomOriginUrl == null) {
      return null;
    }
    final String trimmed = rawRef.trim();
    if (trimmed.isEmpty) {
      return null;
    }
    if (trimmed.startsWith('blossom://')) {
      final String? digest = extractBlossomSha256(trimmed);
      final String? allowedHost =
          _parsePinnedHttpsOriginHost(allowedBlossomOriginUrl);
      if (digest == null || allowedHost == null) {
        return null;
      }
      return sanitizePinnedBlossomImageUrl(
        'https://$allowedHost/blossom/$digest',
        allowedBlossomOriginUrl: allowedBlossomOriginUrl,
      );
    }
    return sanitizePinnedBlossomImageUrl(
      trimmed,
      allowedBlossomOriginUrl: allowedBlossomOriginUrl,
    );
  }

  /// Resolves a display image URL (`pictureUrl`, `bannerUrl`, `authorPictureUrl`)
  /// respecting scope & privacy invariants (`SEC-B1-02`, `SEC-S106-01`, `NEG-01`):
  /// - For `LocalCommunity` (`isInternational == false`):
  ///   - Always tries [sanitizePinnedBlossomImageUrl] against [allowedBlossomOriginUrl] first.
  ///   - When [allowPublicHttps] is `false` (default — private attachments & Shop media),
  ///     fails closed (`null`) for any non-pinned URL.
  ///   - When [allowPublicHttps] is `true` (opt-in — Personal avatars/covers synced via
  ///     Decision A1/A2 Public Blossom or imported from public Nostr), validates
  ///     `https://` public FQDN while blocking [privateCommunityHosts] AND the
  ///     [allowedBlossomOriginUrl] host (never falling back to unauthenticated fetches
  ///     against a private community host).
  /// - For `International` (`isInternational == true`):
  ///   - Returns `null` when [showInternationalImages] is `false` (zero external fetches).
  ///   - Validates `https://` public FQDN & blocks [privateCommunityHosts] via
  ///     [ExternalMediaLinkSanitizer.sanitizeUrl] (`forceImageKind: true`) when `true`.
  static String? resolveDisplayImageUrl(
    String? rawUrl, {
    required bool isInternational,
    required bool showInternationalImages,
    required String? allowedBlossomOriginUrl,
    Set<String> privateCommunityHosts = const <String>{},
    bool allowPublicHttps = false,
  }) {
    if (rawUrl == null || rawUrl.trim().isEmpty) {
      return null;
    }
    if (isInternational) {
      if (!showInternationalImages) {
        return null;
      }
      return ExternalMediaLinkSanitizer.sanitizeUrl(
        rawUrl,
        forceImageKind: true,
        blockedHosts: privateCommunityHosts,
      )?.url;
    }
    final String? pinned = sanitizePinnedBlossomImageUrl(
      rawUrl,
      allowedBlossomOriginUrl: allowedBlossomOriginUrl,
    );
    if (pinned != null) {
      return pinned;
    }
    if (!allowPublicHttps) {
      return null;
    }
    final Set<String> blocked = <String>{...privateCommunityHosts};
    final String? allowedHost =
        _parsePinnedHttpsOriginHost(allowedBlossomOriginUrl);
    if (allowedHost != null) {
      blocked.add(allowedHost);
    }
    return ExternalMediaLinkSanitizer.sanitizeUrl(
      rawUrl,
      forceImageKind: true,
      blockedHosts: blocked,
    )?.url;
  }

  static final RegExp _canonicalHex64Pattern = RegExp(r'^[0-9a-f]{64}$');
  static final RegExp _canonicalRootSha256Path = RegExp(r'^/[0-9a-f]{64}$');

  /// Extracts a canonical 64-char lowercase SHA-256 digest from a bare 64-hex string,
  /// `blossom://<64hex>`, `/blossom/<64hex>`, `/<64hex>`, `https://<allowedHost>/blossom/<64hex>`,
  /// or `https://<allowedHost>/<64hex>` (`C2`, `SEC-B1-02`, `SEC-M22-SPEC-02`).
  ///
  /// Fails closed (`null`) for off-origin `https://` URLs, plaintext `http://`,
  /// non-443 ports, userinfo, query/fragment, or malformed hashes.
  static String? extractPinnedBlossomSha256(
    String? urlOrSha256, {
    required String? allowedBlossomOriginUrl,
  }) {
    if (urlOrSha256 == null) return null;
    final String trimmed = urlOrSha256.trim();
    if (trimmed.isEmpty ||
        trimmed.length > 2048 ||
        _forbiddenBlossomUrlChars.hasMatch(trimmed)) {
      return null;
    }
    final String lower = trimmed.toLowerCase();
    if (_canonicalHex64Pattern.hasMatch(lower)) {
      return lower;
    }
    if (lower.startsWith('blossom://')) {
      final String digest = lower.substring('blossom://'.length);
      return _canonicalHex64Pattern.hasMatch(digest) ? digest : null;
    }
    if (trimmed.startsWith('/')) {
      if (trimmed.contains('?') ||
          trimmed.contains('#') ||
          trimmed.contains('%') ||
          trimmed.contains(r'\') ||
          trimmed.contains('..')) {
        return null;
      }
      if (_canonicalBlossomSha256Path.hasMatch(lower)) {
        return lower.substring('/blossom/'.length);
      }
      if (_canonicalRootSha256Path.hasMatch(lower)) {
        return lower.substring(1);
      }
      return null;
    }
    final String? pinnedBlossomUrl = sanitizePinnedBlossomImageUrl(
      trimmed,
      allowedBlossomOriginUrl: allowedBlossomOriginUrl,
    );
    if (pinnedBlossomUrl != null) {
      return extractBlossomSha256(pinnedBlossomUrl);
    }
    // Also permit canonical `https://<allowedHost>/<64hex>` strictly pinned to active origin.
    final String? allowedHost =
        _parsePinnedHttpsOriginHost(allowedBlossomOriginUrl);
    if (allowedHost == null ||
        !lower.startsWith('https://') ||
        trimmed.contains(r'\') ||
        trimmed.contains('@') ||
        trimmed.contains('?') ||
        trimmed.contains('#') ||
        trimmed.contains('%')) {
      return null;
    }
    final Uri? uri = Uri.tryParse(trimmed);
    if (uri == null ||
        uri.scheme.toLowerCase() != 'https' ||
        !uri.hasAuthority ||
        uri.userInfo.isNotEmpty ||
        uri.hasQuery ||
        uri.hasFragment ||
        (uri.hasPort && uri.port != 443)) {
      return null;
    }
    final String host = uri.host.toLowerCase();
    if (!isValidPublicFqdn(host) || host != allowedHost) {
      return null;
    }
    final String withoutScheme = trimmed.substring('https://'.length);
    final int slashIdx = withoutScheme.indexOf('/');
    if (slashIdx <= 0) return null;
    final String rawAuthority =
        withoutScheme.substring(0, slashIdx).toLowerCase();
    final String rawPath = withoutScheme.substring(slashIdx).toLowerCase();
    if (rawAuthority != allowedHost && rawAuthority != '$allowedHost:443') {
      return null;
    }
    if (!_canonicalRootSha256Path.hasMatch(rawPath)) {
      return null;
    }
    return rawPath.substring(1);
  }

  /// Canonical authoritative merchant role wire tags (`MED-05`).
  static const Set<String> authoritativeMerchantRoleTags = <String>{
    'verified_merchant',
    'verifiedmerchant',
    'merchant_owner',
    'merchant_staff',
    'shop_manager',
    'cashier_pos',
  };

  /// Canonical authoritative community steward role wire tags (`MED-05`).
  static const Set<String> authoritativeStewardRoleTags = <String>{
    'owner',
    'community_owner',
    'board_admin',
    'boardadmin',
    'moderator',
    'steward',
    'community_steward',
  };

  static bool isAuthoritativeMerchantRoleTag(String? role) {
    final String norm = (role ?? '').trim().toLowerCase();
    return norm.isNotEmpty && authoritativeMerchantRoleTags.contains(norm);
  }

  static bool isAuthoritativeStewardRoleTag(String? role) {
    final String norm = (role ?? '').trim().toLowerCase();
    return norm.isNotEmpty && authoritativeStewardRoleTags.contains(norm);
  }

  /// Strict merchant-only check (`ADR-0006` §19.2 #2, `R-07`: `Owner != VerifiedMerchant`).
  ///
  /// Matches ONLY authoritative merchant/staff flags or roles (`verified_merchant`,
  /// `merchant_owner`, `merchant_staff`, `shop_manager`, `cashier_pos`) — NEVER
  /// `owner`, `board_admin`, `moderator`, or `community_steward`.
  static bool isAuthoritativeMerchantOnlyProfile(UserProfileModel profile) {
    if (profile.isVerifiedMerchant) {
      return true;
    }
    final String? authRole = profile.authoritativeRole?.trim().toLowerCase();
    if (authRole != null && authRole.isNotEmpty) {
      return authoritativeMerchantRoleTags.contains(authRole);
    }
    return false;
  }

  /// Returns `true` when [profile] represents an authoritative Verified Merchant / Shop
  /// or Community Steward (`Owner` / `BoardAdmin` / `Moderator`), enforcing the
  /// `Tourist` direct-message recipient allowlist (`ADR-0006` §10.4, `SEC-T4-03`, `MED-05`, `SEC-SB-01`).
  ///
  /// Strictly trusts ONLY authoritative verification flags / roles — NEVER self-asserted
  /// remote `isShopProfile` or free-text `roleBadge` strings!
  static bool isVerifiedMerchantOrStewardProfile(UserProfileModel profile) {
    if (profile.isVerifiedMerchant || profile.isCommunitySteward) {
      return true;
    }
    final String? authRole = profile.authoritativeRole?.trim().toLowerCase();
    if (authRole != null && authRole.isNotEmpty) {
      return authoritativeMerchantRoleTags.contains(authRole) ||
          authoritativeStewardRoleTags.contains(authRole);
    }
    return false;
  }

  /// Returns `true` when [relayUrl] is empty or targets a reserved RFC 2606
  /// placeholder domain (`.example`, `.invalid`, `.test`) rather than a live
  /// community relay.
  static bool isPlaceholderRelayUrl(String? relayUrl) {
    if (relayUrl == null) return true;
    final String clean = relayUrl.trim();
    if (clean.isEmpty) return true;
    final Uri? uri = Uri.tryParse(clean);
    final String host = (uri != null && uri.host.isNotEmpty ? uri.host : clean)
        .trim()
        .toLowerCase()
        .replaceAll(RegExp(r'\.+$'), '');
    if (host.isEmpty) return true;
    return host.endsWith('.example') ||
        host.endsWith('.invalid') ||
        host.endsWith('.test') ||
        host == 'example' ||
        host == 'invalid' ||
        host == 'test';
  }

  /// Canonical owner shop pubkey (`SEC-P4S4-02`: real loaded vault pubkey on live FFI).
  String get activeShopPubkey;

  HomeSnapshot loadHomeSnapshot();
  List<DirectoryCard7Fields> loadPublicDirectory();
  String? tryRequestReceiveInvoice(int amountSats);
  String? tryRequestSendPayment(String target, int amountSats);
  String formatL1AddressChunks(String address);

  /// Interactive Wallet & Sovereign Backup Kit actions routed cleanly via Tier-2 Facade.
  List<WalletActivityItem> loadWalletActivities();
  List<WalletActivityItem> loadWalletActivitiesForSlot(ProfileSlot slot);
  List<WalletActivityItem> get shopActivities =>
      loadWalletActivitiesForSlot(ProfileSlot.shop);
  ProfileSlot get activeWalletSlot => ProfileSlot.personal;
  bool get hasShopVault => false;
  WalletBackupState get shopBackupState => loadHomeSnapshot().walletBackupState;
  int get shopBalanceSats => 0;
  UserProfileModel? get shopProfile => null;
  List<RateHistoryPoint> get rateHistory => const <RateHistoryPoint>[];
  int? get rateDeltaBps => null;
  String? get preferredCurrencyOverride => null;
  bool get fiatDisplaySuppressedByUser => false;
  int get quickZapDefaultSats => defaultQuickZapSats;
  String? get fallbackNotice => null;
  void clearFallbackNotice() {}

  WalletOperationResult setActiveWalletSlot(ProfileSlot slot);
  FiatRateRefreshResult refreshFiatRates();

  /// Non-blocking async fiat rate refresh (executes live HTTP fetch off the UI
  /// thread in `RustFfiRuntimeFacade`, falling back cleanly to [refreshFiatRates]
  /// in offline facades/test doubles).
  Future<FiatRateRefreshResult> refreshFiatRatesAsync() =>
      Future<FiatRateRefreshResult>.value(refreshFiatRates());
  WalletOperationResult configureFiatPreferences(String? currency);
  WalletOperationResult configureQuickZapDefault(int amountSats);
  SmartSendClassificationResult classifyPaymentTarget(String raw);
  ReceiveAddressResult createReceiveAddress({
    required ProfileSlot slot,
    required String rail,
  });
  ProfileOperationResult claimCommunityLnurlAlias({
    required ProfileSlot slot,
    required String handle,
    bool setActive = false,
  });
  ProfileOperationResult selectActiveLightningAddress({
    required ProfileSlot slot,
    required ActiveLightningAddressSource source,
  });
  HomeTilesSnapshot loadHomeTiles();
  FormattedEscposReceiptResult formatEscposReceipt(ReceiptDocumentModel receipt);

  WalletOperationResult createReceiveInvoice(
    int amountSats, {
    String memo = '',
    ProfileSlot slot = ProfileSlot.personal,
  });
  WalletOperationResult executeSendPayment(
    String target,
    int amountSats, {
    String memo = '',
    String? merchantPubkey,
    int? relayPayoutTargetUpdatedAtUnix,
    String? confirmedTargetSha256,
    String? idempotencyKey,
    ProfileSlot slot = ProfileSlot.personal,
    bool confirmedShopWallet = false,
    int? maxFeeSats,
    bool confirmedDustExitWarning = false,
  });

  /// Non-blocking async send payment (`R-13`, `SEC-SJ-09`): runs through the existing
  /// `_RustFfiWorkerIsolate` + `_inFlightFfiOps` / `_disposing` UAF barrier on live FFI.
  Future<WalletOperationResult> executeSendPaymentAsync(
    String target,
    int amountSats, {
    String memo = '',
    String? merchantPubkey,
    int? relayPayoutTargetUpdatedAtUnix,
    String? confirmedTargetSha256,
    String? idempotencyKey,
    ProfileSlot slot = ProfileSlot.personal,
    bool confirmedShopWallet = false,
    int? maxFeeSats,
    bool confirmedDustExitWarning = false,
  }) =>
      Future<WalletOperationResult>.value(
        executeSendPayment(
          target,
          amountSats,
          memo: memo,
          merchantPubkey: merchantPubkey,
          relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
          confirmedTargetSha256: confirmedTargetSha256,
          idempotencyKey: idempotencyKey,
          slot: slot,
          confirmedShopWallet: confirmedShopWallet,
          maxFeeSats: maxFeeSats,
          confirmedDustExitWarning: confirmedDustExitWarning,
        ),
      );

  /// Signed NIP-57 Zap execution (`SEC-P4S5-CODE-06` (a)(b), `ARCH-P4S6-001` §1.3).
  WalletOperationResult sendNip57Zap({
    required String recipientPubkey,
    required String recipientLud16,
    required int amountSats,
    required String scope,
    String? originScope,
    String? targetEventId,
    String? targetAddress,
    String? channelScope,
    String comment = '',
    bool isShopSlot = false,
    int? relayPayoutTargetUpdatedAtUnix,
    String? confirmedTargetSha256,
    String? idempotencyKey,
    int? maxFeeSats,
  });

  /// Non-blocking async NIP-57 Zap (`R-13`, `SEC-SJ-09`): runs through the existing
  /// `_RustFfiWorkerIsolate` + `_inFlightFfiOps` / `_disposing` UAF barrier on live FFI.
  Future<WalletOperationResult> sendNip57ZapAsync({
    required String recipientPubkey,
    required String recipientLud16,
    required int amountSats,
    required String scope,
    String? originScope,
    String? targetEventId,
    String? targetAddress,
    String? channelScope,
    String comment = '',
    bool isShopSlot = false,
    int? relayPayoutTargetUpdatedAtUnix,
    String? confirmedTargetSha256,
    String? idempotencyKey,
    int? maxFeeSats,
  }) =>
      Future<WalletOperationResult>.value(
        sendNip57Zap(
          recipientPubkey: recipientPubkey,
          recipientLud16: recipientLud16,
          amountSats: amountSats,
          scope: scope,
          originScope: originScope,
          targetEventId: targetEventId,
          targetAddress: targetAddress,
          channelScope: channelScope,
          comment: comment,
          isShopSlot: isShopSlot,
          relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
          confirmedTargetSha256: confirmedTargetSha256,
          idempotencyKey: idempotencyKey,
          maxFeeSats: maxFeeSats,
        ),
      );

  /// Pre-broadcast Bitcoin-only payment fee quote (`ADR-0006` §18.2 #4, `SEC-FC-06`).
  Future<PaymentQuoteResult> preparePaymentQuote({
    ProfileSlot slot = ProfileSlot.personal,
    required String target,
    int? amountSats,
  });

  /// Explicit live Spark wallet balance & payment sync (`ADR-0006` §18.2, `DC-FC3-02`).
  Future<HomeSnapshot> syncWalletBalance({
    ProfileSlot slot = ProfileSlot.personal,
  });

  /// Returns durable persisted incoming payment IDs already acknowledged for the
  /// one-time yellow `"Received!"` celebration overlay (`Sprint M` M2).
  Set<String> loadAcknowledgedIncomingPaymentIds() => const <String>{};

  /// Returns durable persisted incoming payment celebration watermark (Unix seconds, `Sprint M` M2).
  int loadAcknowledgedIncomingWatermarkUnix() => 0;

  /// Persists acknowledged incoming payment IDs and watermark so the yellow celebration
  /// overlay never replays across app restarts or historical wallet syncs (`Sprint M` M2).
  void acknowledgeIncomingPayments({
    required List<String> paymentIds,
    required int watermarkUnix,
  }) {}

  /// Opt-in neutral platform `@<platformLnurlDomain>` NIP-05 sync (`ADR-0006` §18.3 #1).
  Future<PlatformNip05SyncResult> syncPlatformNip05({
    required ProfileSlot slot,
    required String handle,
    required bool exposePublicNip05,
  });

  /// Releases the caller's neutral platform `@<platformLnurlDomain>` NIP-05 mapping.
  Future<PlatformNip05SyncResult> releasePlatformNip05({
    required ProfileSlot slot,
  });

  /// Returns whether the slot has explicitly opted in to public platform NIP-05 exposure (default `false`).
  bool isPlatformNip05PubliclyExposed({required bool isShop}) => false;

  /// Configures an opt-in Breez Spark API key strictly in RAM (`SEC-FC-04`, empty string clears).
  WalletOperationResult configureSparkApiKey(
    String apiKey, {
    bool isUserOverride = true,
  });

  /// Non-secret status flag indicating whether a custom Spark API key is currently active in RAM.
  bool get hasCustomSparkApiKeyOverride => false;

  /// True once the user has explicitly saved or cleared a Spark API key override in Settings.
  bool get userExplicitlyManagedSparkApiKey => false;

  /// Whether one-tap demo backup unlock is permitted (`true` for offline fake only; `false` on live Rust FFI).
  bool get supportsDemoBackupUnlock => false;
  void completeDemoBackupUnlock();

  /// Slice 4 Interactive 12-Word Sovereign Backup Kit, 3-Word Quiz & NIP-49 Card Export.
  BackupWordsResult fetchBackupWords();
  List<int> generateBackupQuizIndices();
  WalletOperationResult submitBackupQuiz(List<int> indices, List<String> words);
  WalletOperationResult unlockSpendPin(String pin);
  WalletOperationResult unlockShopSpendPin(String pin);

  /// Unlocks Personal or Shop Spend PIN directly from mutable UTF-8 [pinBytes]
  /// without allocating an immutable Dart `String` (`SEC-SJ-01`, `BiometricAuthBridge`).
  /// Unconditionally wipes [pinBytes] in `finally`.
  WalletOperationResult unlockSpendPinBytes(
    Uint8List pinBytes, {
    ProfileSlot slot = ProfileSlot.personal,
  });
  WalletOperationResult exportNostrBackupCard(String passphrase);

  /// Read/write community feed, market, and classroom projections.
  List<TownsquarePostItem> loadTownsquareFeed({required TownsquareScope scope});
  WalletOperationResult zapTownsquarePost(
    String postId,
    int sats, {
    String? confirmedTargetSha256,
    int? relayPayoutTargetUpdatedAtUnix,
  });
  TownsquarePublishResult publishTownsquarePost({
    required TownsquareScope scope,
    TownsquareScope? originScope,
    String channelH = 'general',
    required String content,
    int? discountPercent,
    TownsquarePostKind? postKind,
    ProfileSlot? authorSlot,
    List<Uint8List>? photoBytesList,
    List<String>? imageRefs,
    String? linkedListingId,
    int? discountExpiresAtUnix,
    String? eventTitle,
    int? eventStartUnix,
    String? eventLocationLabel,
    bool pinAnnouncement = false,
    String? replyToPostId,
    String? replyToAuthorPubkey,
  });

  /// Upload-first async Townsquare publisher (`C4`): stages & uploads any attached
  /// photos BEFORE signing the Nostr `kind: 1` event so the event embeds Rust's
  /// authoritative post-EXIF-strip `blossom://<sha256>` (or verified public URL for
  /// International) and surfaces real upload errors instead of swallowing them.
  Future<TownsquarePublishResult> publishTownsquarePostWithPhotos({
    required TownsquareScope scope,
    TownsquareScope? originScope,
    String channelH = 'general',
    required String content,
    int? discountPercent,
    TownsquarePostKind? postKind,
    ProfileSlot? authorSlot,
    List<Uint8List>? photoBytesList,
    List<String>? imageRefs,
    String? linkedListingId,
    int? discountExpiresAtUnix,
    String? eventTitle,
    int? eventStartUnix,
    String? eventLocationLabel,
    bool pinAnnouncement = false,
    String? replyToPostId,
    String? replyToAuthorPubkey,
  });

  /// Townsquare replies, reposts, event RSVPs, bookmarks, moderation, mutes & role helpers (`ADR-0006` §10).
  List<TownsquareReplyItem> loadTownsquareReplies(String postId);
  TownsquarePublishResult replyToTownsquarePost({
    required String rootPostId,
    required TownsquareScope scope,
    required String content,
    String? rootAuthorPubkey,
  });
  /// Default public Blossom server for Worldwide International media uploads (`ADR-0006` §10.6 #5).
  static const String defaultPublicBlossomServerUrl =
      'https://blossom.primal.net';

  /// Canonical ordered Public Blossom fallback servers (`ADR-0006` §14.2).
  static const List<String> publicBlossomFallbackUrls = <String>[
    'https://blossom.primal.net',
    'https://blossom.band',
    'https://cdn.satellite.earth',
  ];

  /// Computes the deduplicated ordered Public Blossom candidate chain (`<= 3` origins)
  /// with user-configured [primaryUrl] first and automatic public fallbacks next,
  /// strictly excluding any private community host in [blockedHosts] (`ADR-0006` §14.2).
  static List<String> publicBlossomFallbackChainFor(
    String primaryUrl, {
    Set<String> blockedHosts = const <String>{},
  }) {
    final List<String> out = <String>[];
    final Set<String> seen = <String>{};
    final Iterable<String> rawCandidates = <String>[
      primaryUrl,
      ...publicBlossomFallbackUrls,
    ];
    for (final String raw in rawCandidates) {
      if (out.length >= 3) break;
      final Uri? parsed = Uri.tryParse(raw.trim());
      if (parsed == null || parsed.scheme.toLowerCase() != 'https') continue;
      final String host = parsed.host.trim().toLowerCase();
      if (host.isEmpty || blockedHosts.contains(host)) continue;
      final String canon = 'https://$host';
      if (seen.add(canon)) {
        out.add(canon);
      }
    }
    return List<String>.unmodifiable(out);
  }

  TownsquareActionResult repostTownsquarePost({
    required String postId,
    required TownsquareScope scope,
  });
  TownsquareActionResult toggleLikeTownsquarePost({
    required String postId,
    required TownsquareScope scope,
  });
  String get publicBlossomServerUrl;
  bool get showInternationalImages;

  /// Lowercase hosts of active and all joined private community relays & Blossom servers
  /// excluded from public International `Image.network` fetches (`SEC-S106-01`).
  Set<String> get privateCommunityHosts;

  TownsquareActionResult configureInternationalMedia({
    String? publicBlossomServerUrl,
    bool? showInternationalImages,
  });

  /// Uploads an EXIF-stripped staged image file to the user's configured `BUD-02`/`BUD-03`
  /// public Blossom server for `PublicInternational` posts (`ADR-0006` §10.6 #5).
  Future<BlossomUploadResultDto> uploadPublicBlossomImageFile({
    required String stagedFilePath,
    required String mime,
  });

  /// Stages & uploads 1–4 EXIF-stripped compressed photos to the configured public Blossom
  /// server (`BUD-02`), caching bytes in volatile RAM and returning verified `https://` URLs.
  Future<TownsquarePhotoUploadBatchResult> uploadInternationalPostPhotos(
    List<Uint8List> photos,
  );

  /// Stages & uploads 1–4 EXIF-stripped photos to the active community's Class `B-1`
  /// Blossom server (`C4`), caching bytes under Rust's authoritative post-EXIF-strip
  /// `sha256` and returning canonical `blossom://<rust_sha256>` references.
  Future<TownsquarePhotoUploadBatchResult> uploadCommunityPhotos(
    List<Uint8List> photos,
  );
  TownsquareActionResult toggleEventRsvp({
    required String eventPostId,
    required bool going,
  });
  bool toggleSaveTownsquarePost({
    required String postId,
    required bool saved,
  });
  Set<String> loadSavedTownsquarePostIds();
  TownsquareActionResult deleteTownsquarePost({
    required String postId,
    required TownsquareScope scope,
  });
  TownsquareActionResult moderateTownsquarePost({
    required String postId,
    required String action,
    String? reason,
  });
  bool toggleMutePubkey({
    required String pubkey,
    required bool muted,
  });
  Set<String> loadMutedPubkeys();

  bool get touristCanPostGeneral;
  bool get isActiveMemberTourist;
  bool get isActiveMemberSteward;
  bool get canPublishAnnouncements;
  bool get canPublishMerchantDeals;

  /// Hybrid Chats & Group Chats (`ADR-0006` §10.2).
  List<ChatGroupModel> loadChatGroups();
  ChatGroupOperationResult createChatGroup({
    required String name,
    required ChatGroupKind kind,
    ChatGroupVisibility visibility = ChatGroupVisibility.openCommunity,
    String description = '',
    List<String> memberPubkeys = const <String>[],
    String? slug,
  });
  ChatGroupOperationResult joinOrLeaveChatGroup({
    required String groupId,
    required bool join,
  });
  List<GroupChatMessageModel> loadGroupChatMessages(String groupId);
  GroupMessageOperationResult sendGroupChatMessage({
    required String groupId,
    required String content,
    String? imageUrl,
    String? imageSha256,
    String? imageMime,
    Uint8List? localPhotoBytes,
  });
  ChatGroupOperationResult archiveChatGroup({
    required String groupId,
    required String reason,
  });
  void markChatThreadRead(String threadId);
  int getUnreadCountForThread(String threadId);
  int get totalUnreadChatsCount;
  List<MarketProductItem> loadMarketProducts();
  List<MarketProductItem> loadMarketListings();
  int get cachedListingPhotoCount;
  MarketListingPublishResult publishMarketListing({
    required String title,
    String description = '',
    required int priceSats,
    String? priceAmountStr,
    String? currency,
    String? category,
    String? discountLabel,
    Uint8List? photoBytes,
    List<Uint8List>? photoBytesList,
    List<String>? retainedImageRefs,
    List<String>? tags,
    MarketStockMode stockMode = MarketStockMode.singleItem,
    MarketFulfillmentMode fulfillmentMode = MarketFulfillmentMode.pickup,
    MarketPaymentPreference paymentPreference =
        MarketPaymentPreference.payAtPickup,
    String? pickupArea,
    String? listingId,
    ProfileSlot? authorSlot,
    bool? isShopSlot,
  });

  /// Upload-first async Market listing publisher (`C4`): stages & uploads any attached
  /// photos via Rust Class `B-1` Blossom BEFORE signing `kind: 30402` so the signed
  /// event embeds Rust's authoritative post-EXIF-strip `blossom://<sha256>` and
  /// surfaces real upload errors instead of swallowing them.
  Future<MarketListingPublishResult> publishMarketListingWithPhotos({
    required String title,
    String description = '',
    required int priceSats,
    String? priceAmountStr,
    String? currency,
    String? category,
    String? discountLabel,
    Uint8List? photoBytes,
    List<Uint8List>? photoBytesList,
    List<String>? retainedImageRefs,
    List<String>? tags,
    MarketStockMode stockMode = MarketStockMode.singleItem,
    MarketFulfillmentMode fulfillmentMode = MarketFulfillmentMode.pickup,
    MarketPaymentPreference paymentPreference =
        MarketPaymentPreference.payAtPickup,
    String? pickupArea,
    String? listingId,
    ProfileSlot? authorSlot,
    bool? isShopSlot,
  });
  MarketListingPublishResult updateMarketListingStatus(
    String listingId,
    MarketListingStatus status,
  );
  MarketListingPublishResult renewMarketListing(String listingId);
  MarketListingPublishResult deleteMarketListing(String listingId);
  MarketProductItem addMarketProduct({
    required String name,
    required int priceSats,
    required String category,
    bool hasTenPercentDeal = false,
  });
  /// Deduplicates combined verified community & OpenStreetMap merchant lists,
  /// preserving community-verified entries over external entries (`ADR-0007` §9).
  static List<MarketMerchantItem> mergeAndDeduplicateMapMerchants(
    List<MarketMerchantItem> primary,
    List<MarketMerchantItem> secondary,
  ) {
    final List<MarketMerchantItem> merged = <MarketMerchantItem>[];
    final Set<String> seenIds = <String>{};
    final Set<String> seenPubkeys = <String>{};
    void addAll(List<MarketMerchantItem> items) {
      for (final MarketMerchantItem item in items) {
        final String idKey = item.id.trim().toLowerCase();
        if (idKey.isNotEmpty && !seenIds.add(idKey)) {
          continue;
        }
        final String? pkKey = item.merchantPubkey?.trim().toLowerCase();
        if (pkKey != null && pkKey.isNotEmpty && !seenPubkeys.add(pkKey)) {
          continue;
        }
        merged.add(item);
      }
    }

    addAll(primary);
    addAll(secondary);
    return List<MarketMerchantItem>.unmodifiable(merged);
  }

  List<MarketMerchantItem> loadMarketMerchants();
  List<MarketMerchantItem> loadRegionalMapMerchants() =>
      const <MarketMerchantItem>[];
  List<MarketMerchantItem> loadAllMapMerchants() =>
      mergeAndDeduplicateMapMerchants(
        loadMarketMerchants(),
        loadRegionalMapMerchants(),
      );
  CommunityMapConfig? loadCommunityMapConfig() => null;

  /// Refreshes community & OpenStreetMap merchant pins from the active relay
  /// (`C7b`, `ADR-0007` §9 — strictly zero GPS and zero server `tile_url_template`).
  Future<bool> refreshCommunityMapMerchants() async => true;

  List<ClassroomTrackItem> loadClassroomTracks();
  void markClassroomLessonCompleted(String lessonId);

  /// Fail-closed safe external HTTPS browser launcher (`ExternalLinkLauncher`).
  Future<bool> openExternalHttpsUrl(
    String url, {
    Set<String> blockedHosts = const <String>{},
  });

  /// Redesigned Classroom (`ADR-0006` §9): per-course role access, offline save,
  /// multi-question `quiz_schema_v1`, automatic E2EE `NIP-17` progress receipts,
  /// encrypted Educator Homework/Q&A, and `NIP-58` profile certificates.
  List<String> loadActiveMemberRoles();
  List<ClassroomCourseModel> loadClassroomCourses({
    List<String>? callerRolesOverride,
  });
  bool recordClassroomCourseOpened(String courseId);
  List<ClassroomCertificateModel> loadClassroomCertificates();
  List<ClassroomCertificateModel> loadProfileVisibleCertificates(String pubkey);
  ClassroomLessonCompletionResult completeClassroomLesson({
    required String courseId,
    required String lessonId,
    Map<String, String> quizAnswers = const <String, String>{},
  });
  ClassroomHomeworkResult submitClassroomHomework({
    required String courseId,
    required String lessonId,
    required String messagePlainText,
    String? attachmentSha256,
  });
  bool toggleCourseOfflineSaved({
    required String courseId,
    required bool savedOffline,
  });
  bool toggleCertificateOnProfile({
    required String certificateId,
    required bool showOnProfile,
  });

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

  /// Strictly read-only 2nd-screen Customer POS Display state (ZERO keys/balance!).
  PosDisplayInvoiceState loadPosDisplayState();
  void publishToPosDisplay({
    required int amountSats,
    required String invoice,
    String? itemMemo,
  });
  void markPosDisplayPaid();
  void clearPosDisplay();
  String rotatePosDisplayToken();
  String buildPosDisplayShareUrl({
    String? baseOrigin,
  });

  /// Generates a fresh 128-bit lowercase read-only Customer POS Display token
  /// matching `^pos_[0-9a-f]{32}$` (strictly independent of any wallet keys/pubkeys).
  static String generateReadOnlyPosDisplayToken() {
    final Random rng = Random.secure();
    final StringBuffer hex = StringBuffer('pos_');
    for (int i = 0; i < 16; i++) {
      hex.write(rng.nextInt(256).toRadixString(16).padLeft(2, '0'));
    }
    return hex.toString();
  }

  /// Formats a strictly token-only read-only share URL: `$normalizedOrigin/?pos_display=<token>`.
  ///
  /// Security invariant (`SEC-P4S6-SPEC-05`, `A-P0-5`): emits ONLY `?pos_display=<token>` with
  /// ZERO `inv=`, `sats=`, `fiat=`, `currency=`, or `shop=` query parameters and ZERO `.example`
  /// fallback domains (falling back to canonical `https://<fallbackDomain>`).
  static String buildShareUrlForPosDisplay(
    String origin,
    String token, {
    String fallbackDomain = 'getkijiji.com',
  }) {
    final String cleanToken = token.trim();
    if (!isValidPosDisplayToken(cleanToken)) {
      throw ArgumentError.value(
        token,
        'token',
        'POS display token must match ^pos_[0-9a-f]{32}\$',
      );
    }
    final String cleanFallbackHost = isValidPublicFqdn(fallbackDomain.trim())
        ? fallbackDomain.trim().toLowerCase()
        : 'getkijiji.com';
    final Uri fallback = Uri.parse('https://$cleanFallbackHost');
    final Uri? candidate = Uri.tryParse(origin.trim());
    final Uri parsed = (candidate != null &&
            candidate.scheme == 'https' &&
            candidate.host.isNotEmpty &&
            candidate.userInfo.isEmpty)
        ? candidate
        : fallback;
    final String normalizedOrigin = parsed.hasPort
        ? '${parsed.scheme}://${parsed.host}:${parsed.port}'
        : '${parsed.scheme}://${parsed.host}';
    return '$normalizedOrigin/?pos_display=$cleanToken';
  }

  /// Detects when an outbound payment targets a merchant belonging to a different
  /// community than the currently active home community so the UI can offer an
  /// organic, non-blocking "Switch Community?" prompt (never silent auto-switch).
  ///
  /// Security (`SEC-FT1-06`): matches strictly on structured payment [target]
  /// (NEVER untrusted free-form memo) and emits `demoInviteCode` ONLY when
  /// [allowDemoInviteCode] is explicitly enabled (offline demo fake only).
  static CrossCommunitySwitchHint? detectCrossCommunitySwitchHint({
    required String activeCommunityId,
    required String target,
    required bool allowDemoInviteCode,
    List<CommunitySummaryModel> knownCommunities =
        const <CommunitySummaryModel>[],
    String? platformDomain,
  }) {
    final String activeNorm = activeCommunityId.trim().toLowerCase();
    final String targetNorm = target.trim().toLowerCase();
    if (targetNorm.isEmpty) {
      return null;
    }

    for (final CommunitySummaryModel comm in knownCommunities) {
      final String commIdNorm = comm.id.trim().toLowerCase();
      if (commIdNorm == activeNorm) continue;
      final String domainNorm = comm.lnurlDomain.trim().toLowerCase();
      final String shortFirst =
          comm.shortName.split(',').first.trim().toLowerCase();
      if ((domainNorm.isNotEmpty && targetNorm.contains(domainNorm)) ||
          (shortFirst.length >= 4 && targetNorm.contains(shortFirst))) {
        return CrossCommunitySwitchHint(
          communityId: comm.id,
          communityName: comm.name,
          relayUrl: comm.relayUrl,
          demoInviteCode: allowDemoInviteCode
              ? (commIdNorm.contains('kilifi')
                  ? 'KIJIJI-KILIFI-2026'
                  : (commIdNorm.contains('kijiji') ? 'KILIFI-KIJIJI-2026' : null))
              : null,
        );
      }
    }

    if (activeNorm.contains('kijiji') &&
        (targetNorm.contains('kilifi.circular.example') ||
            targetNorm.contains('kilifi'))) {
      return CrossCommunitySwitchHint(
        communityId: 'kilifi_circular',
        communityName: 'Kilifi Circular Economy',
        relayUrl: 'wss://kilifi.circular.example',
        demoInviteCode: allowDemoInviteCode ? 'KIJIJI-KILIFI-2026' : null,
      );
    }

    final String cleanPlatformDomain = (platformDomain ?? '').trim().toLowerCase();
    if (activeNorm.contains('kilifi') &&
        (targetNorm.contains('kijiji') ||
            (cleanPlatformDomain.isNotEmpty &&
                targetNorm.contains(cleanPlatformDomain)))) {
      return CrossCommunitySwitchHint(
        communityId: 'kijiji-local',
        communityName: 'Kijiji Community',
        relayUrl: 'wss://relay.kijiji.example',
        demoInviteCode: allowDemoInviteCode ? 'KILIFI-KIJIJI-2026' : null,
      );
    }

    return null;
  }

  /// Overwrites volatile key and image byte buffers with zeroes on lock/wipe/dispose.
  ///
  /// Safely ignores `UnsupportedError` on read-only typed-data views.
  static void zeroizeByteBuffer(Uint8List? bytes) {
    if (bytes == null || bytes.isEmpty) {
      return;
    }
    try {
      bytes.fillRange(0, bytes.length, 0);
    } on UnsupportedError {
      // Read-only typed-data view (e.g., `_UnmodifiableUint8ArrayView`).
    }
  }

  /// Canonical Market search tag validator matching Rust `core_protocol_engine::commerce` (`C3`).
  ///
  /// Strips a single optional leading `#`, lowercases, enforces `2..=24` ASCII `[a-z0-9-]`
  /// with no leading/trailing `-`, and rejects reserved trust words (`verified`, `official`,
  /// `steward`, `admin`, `moderator`). Returns normalized tag or `null` if invalid.
  static String? normalizeAndValidateMarketTag(String raw) {
    final String stripped =
        raw.trim().replaceFirst(RegExp(r'^#'), '').trim().toLowerCase();
    if (stripped.length < 2 || stripped.length > 24) {
      return null;
    }
    if (stripped.startsWith('-') || stripped.endsWith('-')) {
      return null;
    }
    if (!RegExp(r'^[a-z0-9-]+$').hasMatch(stripped)) {
      return null;
    }
    if (containsReservedMarketDiscountWord(stripped)) {
      return null;
    }
    return stripped;
  }

  /// Strict public FQDN check matching Rust `core_protocol_engine::ssrf::is_valid_public_fqdn` (`SEC-P4S6-SPEC-09`).
  static bool isValidPublicFqdn(String domain) {
    if (domain.isEmpty ||
        domain.length > 253 ||
        !domain.contains('.') ||
        domain.startsWith('.') ||
        domain.endsWith('.') ||
        domain == 'localhost' ||
        domain.endsWith('.localhost') ||
        domain.endsWith('.local') ||
        domain.endsWith('.internal') ||
        domain.endsWith('.arpa') ||
        domain.endsWith('.lan') ||
        domain.endsWith('.home') ||
        domain.endsWith('.onion') ||
        domain.endsWith('.corp') ||
        domain.endsWith('.intranet')) {
      return false;
    }
    for (int i = 0; i < domain.length; i++) {
      if (domain.codeUnitAt(i) > 0x7F) return false;
    }
    final List<String> labels = domain.split('.');
    for (final String label in labels) {
      if (label.isEmpty ||
          label.length > 63 ||
          label.startsWith('-') ||
          label.endsWith('-') ||
          label.startsWith('xn--')) {
        return false;
      }
      for (int i = 0; i < label.length; i++) {
        final int c = label.codeUnitAt(i);
        final bool ok = (c >= 97 && c <= 122) ||
            (c >= 48 && c <= 57) ||
            c == 45;
        if (!ok) return false;
      }
    }
    final String tld = labels.last;
    if (tld.length < 2) return false;
    for (int i = 0; i < tld.length; i++) {
      final int c = tld.codeUnitAt(i);
      if (c < 97 || c > 122) return false;
    }
    return true;
  }

  /// Strict `lud16` validator matching Rust `validate_lud16_format` (`SEC-FT2-03`).
  ///
  /// Returns canonical lowercase `user@public.fqdn` or `null` if invalid.
  static String? validateLud16FormatStrict(String raw) {
    final String trimmed = raw.trim();
    if (trimmed.isEmpty ||
        trimmed.contains('://') ||
        trimmed.contains('/') ||
        trimmed.contains('?') ||
        trimmed.contains('#') ||
        trimmed.contains(r'\')) {
      return null;
    }
    for (int i = 0; i < trimmed.length; i++) {
      final int c = trimmed.codeUnitAt(i);
      if (c <= 0x20 || c >= 0x7F) return null;
    }
    final String lower = trimmed.toLowerCase();
    final int atIdx = lower.indexOf('@');
    if (atIdx <= 0 || atIdx != lower.lastIndexOf('@')) {
      return null;
    }
    final String user = lower.substring(0, atIdx);
    final String domain = lower.substring(atIdx + 1);
    if (user.isEmpty ||
        user.length > 64 ||
        user.startsWith('.') ||
        user.endsWith('.') ||
        user.startsWith('-') ||
        user.endsWith('-') ||
        user.contains('..')) {
      return null;
    }
    for (int i = 0; i < user.length; i++) {
      final int c = user.codeUnitAt(i);
      final bool ok = (c >= 97 && c <= 122) ||
          (c >= 48 && c <= 57) ||
          c == 46 ||
          c == 95 ||
          c == 45;
      if (!ok) return null;
    }
    if (!isValidPublicFqdn(domain)) {
      return null;
    }
    return lower;
  }

  /// Validates the local handle part of a `lud16` / `/.well-known/lnurlp/<local>` target.
  static bool isValidLud16LocalPart(String local) {
    if (local.isEmpty ||
        local.length > 64 ||
        local.startsWith('.') ||
        local.endsWith('.') ||
        local.startsWith('-') ||
        local.endsWith('-') ||
        local.contains('..')) {
      return false;
    }
    for (int i = 0; i < local.length; i++) {
      final int c = local.codeUnitAt(i);
      final bool ok = (c >= 97 && c <= 122) ||
          (c >= 48 && c <= 57) ||
          c == 46 ||
          c == 95 ||
          c == 45;
      if (!ok) return false;
    }
    return true;
  }

  /// Returns `true` when [channelScope] represents a restricted community channel
  /// (e.g., maternal, cohort, board, steward, private) whose zap comments MUST be
  /// stripped before leaving the device to an external/Mode B/Mode C LNURL server.
  static bool isRestrictedChannelScope(String? channelScope) {
    if (channelScope == null) return false;
    final String lower = channelScope.trim().toLowerCase();
    if (lower.isEmpty ||
        lower == 'general' ||
        lower == 'public' ||
        lower == 'townsquare' ||
        lower == 'announcements' ||
        lower == 'market') {
      return false;
    }
    return true;
  }

  /// Normalizes a RelayScope wire string (`LOCAL_COMMUNITY` / `local_community` /
  /// `PUBLIC_INTERNATIONAL` / `public_international`) or returns `null` if invalid.
  static String? normalizeRelayScopeWire(String raw) {
    switch (raw.trim().toLowerCase()) {
      case 'local_community':
      case 'community':
        return 'local_community';
      case 'public_international':
      case 'international':
        return 'public_international';
      default:
        return null;
    }
  }

  /// Domain-separated SHA-256 classification matching Rust `core_protocol_engine::commerce::classify_and_hash_payout_target_v1` (`SEC-P4S6-SPEC-04`).
  ///
  /// - `LightningAddress` (`local@domain`) and `https://domain[:443]/.well-known/lnurlp/local[/]`
  ///   BOTH canonicalize identically to `https://{domain_lower}/.well-known/lnurlp/{local_lower}`.
  /// - Reusable digest: `SHA-256("pca:payout-target:v1:" + canonical)`.
  /// - Ephemeral mainnet BOLT11 digest: `SHA-256("pca:payout-target:v1:bolt11:" + inv_lower)`.
  ///
  /// Throws [FormatException] carrying a canonical `ErrorCode` string if [rawTarget] uses
  /// plaintext `http://` (`WALLET_PLAINTEXT_HTTP_LNURL_BLOCKED`) or fails strict LNURL SSRF
  /// checks when [strictLnurlOnly] is `true`.
  static ClassifiedPayoutTarget classifyAndHashPayoutTargetV1(
    String rawTarget, {
    bool strictLnurlOnly = false,
  }) {
    final String trimmed = rawTarget.trim();
    if (trimmed.isEmpty) {
      throw const FormatException('WALLET_INVOICE_MALFORMED');
    }
    final String lower = trimmed.toLowerCase();
    if (lower.startsWith('http://')) {
      throw const FormatException('WALLET_PLAINTEXT_HTTP_LNURL_BLOCKED');
    }

    // 1. Unified Lightning Address (`local@domain`) -> `https://{domain}/.well-known/lnurlp/{local}`
    if (trimmed.contains('@') && !lower.startsWith('https://')) {
      final String? validLud16 = validateLud16FormatStrict(trimmed);
      if (validLud16 == null) {
        final int atIdx = lower.indexOf('@');
        if (atIdx > 0 && atIdx == lower.lastIndexOf('@')) {
          final String domain = lower.substring(atIdx + 1);
          if (!isValidPublicFqdn(domain)) {
            throw const FormatException('WALLET_LNURL_SSRF_BLOCKED');
          }
        }
        throw const FormatException('HANDLE_FORMAT_INVALID');
      }
      final int atIdx = validLud16.indexOf('@');
      final String local = validLud16.substring(0, atIdx);
      final String domain = validLud16.substring(atIdx + 1);
      final String canonical = 'https://$domain/.well-known/lnurlp/$local';
      final String digest = sha256Hex(
        Uint8List.fromList(utf8.encode('pca:payout-target:v1:$canonical')),
      );
      return ClassifiedPayoutTarget(
        targetClass: PayoutTargetClass.reusableMerchantTarget,
        targetSha256: digest,
        canonicalTarget: canonical,
        recipientDomain: domain,
      );
    }

    // 2. Unified HTTPS LNURL (`https://domain[:443]/.well-known/lnurlp/local[/]`)
    if (lower.startsWith('https://')) {
      if (trimmed.length > 2048 ||
          trimmed.contains(r'\') ||
          trimmed.contains('#') ||
          trimmed.contains('@') ||
          RegExp(r'[\s\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]')
              .hasMatch(trimmed)) {
        throw const FormatException('WALLET_LNURL_SSRF_BLOCKED');
      }
      final Uri? uri = Uri.tryParse(trimmed);
      if (uri == null ||
          uri.scheme.toLowerCase() != 'https' ||
          uri.userInfo.isNotEmpty ||
          (uri.hasPort && uri.port != 443)) {
        throw const FormatException('WALLET_LNURL_SSRF_BLOCKED');
      }
      final String domain = uri.host.toLowerCase();
      if (!isValidPublicFqdn(domain)) {
        throw const FormatException('WALLET_LNURL_SSRF_BLOCKED');
      }
      String path = uri.path;
      if (path.length > 1 && path.endsWith('/')) {
        path = path.substring(0, path.length - 1);
      }
      const String wellKnownPrefix = '/.well-known/lnurlp/';
      final String lowerPath = path.toLowerCase();
      if (lowerPath.startsWith(wellKnownPrefix)) {
        final String local = lowerPath.substring(wellKnownPrefix.length);
        if (local.contains('/') || !isValidLud16LocalPart(local) || uri.hasQuery) {
          throw const FormatException('HANDLE_FORMAT_INVALID');
        }
        final String canonical = 'https://$domain$wellKnownPrefix$local';
        final String digest = sha256Hex(
          Uint8List.fromList(utf8.encode('pca:payout-target:v1:$canonical')),
        );
        return ClassifiedPayoutTarget(
          targetClass: PayoutTargetClass.reusableMerchantTarget,
          targetSha256: digest,
          canonicalTarget: canonical,
          recipientDomain: domain,
        );
      }
      if (strictLnurlOnly) {
        throw const FormatException('WALLET_LNURL_SSRF_BLOCKED');
      }
      final String canonical =
          'https://$domain$path${uri.hasQuery ? '?${uri.query}' : ''}';
      final String digest = sha256Hex(
        Uint8List.fromList(utf8.encode('pca:payout-target:v1:$canonical')),
      );
      return ClassifiedPayoutTarget(
        targetClass: PayoutTargetClass.reusableMerchantTarget,
        targetSha256: digest,
        canonicalTarget: canonical,
        recipientDomain: domain,
      );
    }

    if (strictLnurlOnly) {
      if (trimmed.contains('://')) {
        throw const FormatException('WALLET_LNURL_SSRF_BLOCKED');
      }
      throw const FormatException('HANDLE_FORMAT_INVALID');
    }

    // 3. Ephemeral mainnet BOLT11 invoice (`lnbc...`, optional `lightning:` scheme)
    final String stripped = lower.startsWith('lightning:')
        ? trimmed.substring('lightning:'.length).trim()
        : trimmed;
    final String strippedLower = stripped.toLowerCase();
    if (strippedLower.startsWith('lnbc') &&
        !strippedLower.startsWith('lnbcrt')) {
      final String digest = sha256Hex(
        Uint8List.fromList(
          utf8.encode('pca:payout-target:v1:bolt11:$strippedLower'),
        ),
      );
      return ClassifiedPayoutTarget(
        targetClass: PayoutTargetClass.ephemeralBolt11Mainnet,
        targetSha256: digest,
        canonicalTarget: strippedLower,
      );
    }

    // 4. Static Spark (`spark1...`) & Bech32/Bech32m L1 (`bc1...`) -> lowercase; Base58 (`1...`/`3...`) -> exact case
    final String canonical;
    if (lower.startsWith('spark1') || lower.startsWith('bc1')) {
      canonical = lower;
    } else if (trimmed.startsWith('1') || trimmed.startsWith('3')) {
      canonical = trimmed;
    } else {
      canonical = lower;
    }
    final String digest = sha256Hex(
      Uint8List.fromList(utf8.encode('pca:payout-target:v1:$canonical')),
    );
    return ClassifiedPayoutTarget(
      targetClass: PayoutTargetClass.reusableMerchantTarget,
      targetSha256: digest,
      canonicalTarget: canonical,
    );
  }

  /// Checks whether a `member_p2p` free-text discount badge contains any reserved trust word (`SEC-FT2-05`).
  static bool containsReservedMarketDiscountWord(String raw) {
    final String lower = raw.toLowerCase();
    for (final String word in reservedMarketDiscountTrustWords) {
      if (lower.contains(word)) {
        return true;
      }
    }
    return false;
  }

  /// Extracts canonical 64-lower-hex SHA-256 digest from `blossom://<64hex>` or `https://<host>/blossom/<64hex>`.
  static String? extractBlossomSha256(String? imageRef) {
    if (imageRef == null || imageRef.trim().isEmpty) return null;
    final String clean = imageRef.trim();
    if (clean.startsWith('blossom://')) {
      final String digest = clean.substring('blossom://'.length);
      return RegExp(r'^[0-9a-f]{64}$').hasMatch(digest) ? digest : null;
    }
    final int idx = clean.indexOf('/blossom/');
    if (idx > 0) {
      final String digest = clean.substring(idx + '/blossom/'.length);
      return RegExp(r'^[0-9a-f]{64}$').hasMatch(digest) ? digest : null;
    }
    return null;
  }

  /// `OQ-EXP-04` Web Companion Session methods routed cleanly through Tier-2 Application layer.
  void pairWebViaNip46({required String encryptionScheme});
  void connectWebNip07({required bool extensionPresent});
  void lockAndWipeWebSession();
  void dispose();

  /// Slice M2.2 Sovereign Account Provisioning (user-chosen `4..=12` digit Spend PIN, `0` defaults),
  /// Existing Account Import (`ncryptsec1...` / `nsec1...` + optional 12-word Bitcoin wallet restore),
  /// Live NIP-11 / Relay Sync / Outbox / Blossom Media & Graceful Drain (`ARCH-M2S2-001` §2).
  WalletOperationResult provisionSovereignAccount(String spendPin);
  Future<WalletOperationResult> importSovereignAccount({
    required String spendPin,
    required String nostrKey,
    String? nostrPassphrase,
    String? walletMnemonic,
  });
  Future<Nip11CommunityPreviewDto> fetchCommunityNip11Preview(String relayUrl);
  Future<JoinCommunityLiveResultDto> joinCommunityLive({
    required String relayUrl,
    Uint8List? inviteCodeUtf8,
    String? expectedBlossomUrl,
  });
  Future<SyncActiveCommunityResultDto> syncActiveCommunity({
    bool includePublicInternational = true,
    bool flushOutboxFirst = true,
  });
  Future<FlushOutboxResultDto> flushOutbox();
  Future<SyncStatusDto> querySyncStatus();
  Future<BlossomUploadResultDto> uploadBlossomImageFile({
    required String stagedFilePath,
    required String mime,
    String storageClass = 'B-1',
  });
  Future<BlossomFetchResultDto> fetchBlossomImageFile({
    required String sha256,
    String storageClass = 'B-1',
    String? blossomUrl,
  });

  /// Instant synchronous RAM cache lookup for a Class `B-1` Blossom image (`C2`)
  /// preventing image flicker across widget rebuilds. Returns `null` on cache miss.
  Uint8List? peekCachedBlossomImageBytes(String urlOrSha256);

  /// Authenticated Class `B-1` Blossom image fetcher (`C2`): resolves `blossom://<hex>`,
  /// `https://<activeBlossomHost>/blossom/<hex>`, `/<hex>`, or bare 64-hex `sha256`,
  /// checks the bounded LRU RAM cache (`<= 48` images), deduplicates in-flight fetches,
  /// invokes Rust `fetch_blossom_image_file` with `X-Nostr-Auth` `kind:27235` +
  /// `storage_class: "B-1"`, validates & caches bytes in RAM, and returns `Uint8List?`.
  Future<Uint8List?> fetchAuthenticatedBlossomImage(String urlOrSha256);

  /// Copies sensitive secret text via Android's `ScreenSecurityGuard` channel
  /// (`EXTRA_IS_SENSITIVE` + timed auto-clear) without exposing Tier-1 channels to
  /// Tier-3 Presentation (`DAG-03`).
  Future<bool> copySensitiveToClipboard(
    String text, {
    int autoClearSeconds = 60,
  });

  /// Authoritatively checks whether [profile] belongs to a Verified Merchant/Shop or
  /// Community Steward (`Owner`/`BoardAdmin`/`Moderator`) using structured slot/role
  /// fields rather than fragile free-text substring matching (`MED-05`).
  bool isAuthoritativeMerchantOrSteward(UserProfileModel profile);

  /// Strict merchant-only check (`R-07`: `Owner != VerifiedMerchant`).
  bool isAuthoritativeMerchantOnly(UserProfileModel profile) =>
      AppRuntimeFacade.isAuthoritativeMerchantOnlyProfile(profile);

  Future<void> disposeAndDrain();

  /// Completes native device-reset storage & Keystore MSK wipe (`SEC-SA-02`, `CR-A-01`).
  ///
  /// Callers MUST invoke this strictly AFTER `await disposeAndDrain()` so the SQLite
  /// DB/WAL is cleanly closed before wiping `KeystoreVaultBridge` MSK & vault artifacts.
  /// Returns `true` when the native wipe succeeded (or on Web/offline fake).
  Future<bool> completeNativeDeviceResetStorageWipe();

  /// Slice 5 Profiles, Wallet-Linked Lightning Addresses (`lud16`), Multi-Community,
  /// Relays, Private NIP-17 DMs, Wallet Contacts & Confidential Reports.
  UserProfileModel loadOwnProfile({required bool isShop});
  UserProfileModel? loadPublicProfile(
    String pubkey, {
    TownsquareScope? scope,
  });

  /// Returns `true` when [pubkey] is known strictly from Public International
  /// Nostr relays rather than the private LocalCommunity profile set.
  /// Defaults to `false` so all LocalCommunity profiles remain strictly Blossom-pinned.
  bool isInternationalProfile(String pubkey) => false;
  UserProfileModel? findProfileByLud16OrName(String query);
  UserProfileModel? loadVerifiedLinkedProfile(UserProfileModel profile);
  List<UserProfileModel> loadKnownProfiles();

  /// Enforces strict bidirectional Shop <-> Owner reciprocity (`SEC-P4S5-CODE-02`, `SEC-SB-01`)
  /// AND requires the Shop side to be authoritatively verified before any UI surface may
  /// render `"Verified Linked Shop"` / `"Verified Shop Owner"`.
  static UserProfileModel? resolveVerifiedLinkedProfile(
    AppRuntimeFacade facade,
    UserProfileModel profile,
  ) {
    final String? rawLinkedKey = profile.isShopProfile
        ? profile.linkedOwnerPubkey
        : profile.linkedShopPubkey;
    final String? linkedKey = rawLinkedKey?.trim();
    if (linkedKey == null || linkedKey.isEmpty) {
      return null;
    }
    final UserProfileModel? linkedProfile = facade.loadPublicProfile(linkedKey);
    if (linkedProfile == null) {
      return null;
    }
    if (linkedProfile.pubkey == profile.pubkey) {
      return null;
    }
    if (linkedProfile.isShopProfile == profile.isShopProfile) {
      return null;
    }
    final bool reciprocalMatch = profile.isShopProfile
        ? linkedProfile.linkedShopPubkey?.trim() == profile.pubkey
        : linkedProfile.linkedOwnerPubkey?.trim() == profile.pubkey;
    if (!reciprocalMatch) {
      return null;
    }
    final UserProfileModel shopSide =
        profile.isShopProfile ? profile : linkedProfile;
    final bool shopAuthoritativelyVerified = shopSide.isVerifiedMerchant ||
        AppRuntimeFacade.isAuthoritativeMerchantRoleTag(
          shopSide.authoritativeRole,
        ) ||
        (facade.isAuthoritativeMerchantOrSteward(shopSide) &&
            !shopSide.isCommunitySteward);
    return shopAuthoritativelyVerified ? linkedProfile : null;
  }
  bool isFollowingPubkey(String pubkey);
  bool toggleFollowPubkey(String pubkey);

  /// Strictly isolated `PublicInternational` Nostr social graph (`international_followed_pubkeys_v1`,
  /// `ADR-0006` §14.3, `NEG-01` — NEVER shares state with local community `isFollowingPubkey`!).
  List<String> loadPublicFollowedPubkeys() => const <String>[];

  bool isFollowingPublicPubkey(String pubkey) {
    final String norm = pubkey.trim().toLowerCase();
    if (norm.isEmpty) return false;
    return loadPublicFollowedPubkeys().contains(norm);
  }

  bool togglePublicFollowPubkey(String pubkey);

  /// Lazy on-demand 48-hour decentralized `Trending` International feed (`ADR-0006` §14.3).
  Future<InternationalTrendingResult> loadInternationalTrending48h({
    bool forceRefresh = false,
  });

  /// Searches public International Nostr profiles by `npub1...`/64-hex or NIP-50 name (`ADR-0006` §14.3).
  Future<InternationalProfileSearchResult> searchInternationalProfiles(
    String query,
  );
  ProfileOperationResult reserveLightningHandle({
    required bool isShop,
    required String handle,
  });
  ProfileOperationResult setCustomByoLightningAddress({
    required bool isShop,
    required String lud16,
  });
  ProfileOperationResult resetToCommunityLightningAddress({
    required bool isShop,
  });
  ProfileOperationResult updateOwnProfile({
    required bool isShop,
    required String displayName,
    required String about,
    String? pictureAssetPath,
    String? bannerAssetPath,
    String? publicPictureUrl,
    String? publicBannerUrl,
    bool clearPicture = false,
    bool clearBanner = false,
    String? website,
    String? neighborhoodLabel,
    String? linkedShopPubkey,
    String? linkedOwnerPubkey,
  });

  /// Validates (magic-byte allowlist + <= 2 MiB + EXIF/metadata strip) and stores
  /// profile/cover photo bytes strictly in volatile RAM (wiped on lock/dispose).
  ProfileOperationResult updateOwnProfileImageBytes({
    required bool isShop,
    Uint8List? pictureBytes,
    Uint8List? bannerBytes,
    bool clearPicture = false,
    bool clearBanner = false,
  });

  /// Updates the local volatile RAM preview AND, when connected in Live Community Mode
  /// with native storage configured, stages the EXIF-stripped photo inside the app's
  /// private `media_staging/` directory, uploads it to Blossom (`B-1`), and publishes
  /// the updated `kind: 0` profile with the resulting HTTPS Blossom URL.
  ///
  /// Optional [displayName], [about], [website], and [neighborhoodLabel] overrides
  /// preserve the user's unsaved form inputs when uploading a photo (`C3 #4`).
  Future<ProfileOperationResult> uploadAndSaveOwnProfilePhoto({
    required bool isShop,
    required PickedProfileImage image,
    required bool isBanner,
    String? displayName,
    String? about,
    String? website,
    String? neighborhoodLabel,
  });

  /// Queries public Nostr relays for the user's own `kind:0` profile metadata
  /// and hydrates empty/default Personal profile fields & external `lud16`
  /// (`hydrate_own_profile_from_public_relays`, Sprint D Decision A1/A2).
  Future<ProfileHydrationResult> hydrateOwnProfileFromPublicRelays();

  /// Persists the Personal profile's dual-scope Public Nostr sync preference
  /// (`set_sync_profile_to_public_nostr`, Sprint D Decision A1; Shop is always community-only).
  ProfileOperationResult setSyncProfileToPublicNostr(bool enabled);
  List<CommunitySummaryModel> loadJoinedCommunities();
  CommunitySummaryModel loadActiveCommunity();
  CommunitySummaryModel previewClosedCommunityByInvite(String inviteCode);
  CommunityOperationResult joinCommunityWithInvite({
    required String relayUrl,
    required String inviteCode,
  });
  CommunityOperationResult switchActiveCommunity(String communityId);
  List<String> loadPublicRelays();
  CommunityOperationResult addPublicRelay(String wssUrl);
  void removePublicRelay(String wssUrl);
  List<PrivateDmMessage> loadPrivateDms({String? peerPubkey});
  DmOperationResult sendPrivateDm({
    required String recipientPubkey,
    required String content,
    String protocol = 'nip17',
  });
  List<WalletContactItem> loadWalletContacts();
  WalletContactItem addWalletContact({
    required String displayName,
    required String lud16,
    String roleBadge = 'Neighbor',
    String? pubkey,
  });
  bool removeWalletContact(String contactId);
  ReportOperationResult submitConfidentialReport({
    required String category,
    required String targetRef,
  });

  /// Steward-only received confidential moderation reports (`query_received_confidential_reports`).
  List<ConfidentialReportSummary> loadReceivedConfidentialReports() =>
      const <ConfidentialReportSummary>[];

  /// Marks an in-app notification ID as read locally (`ADR-0006` §14.5).
  void markNotificationRead(String notificationId) {}

  /// Returns `true` iff [notificationId] has been marked read in the active session.
  bool isNotificationRead(String notificationId) => false;

  /// Hook allowing demo fixtures to suppress static pre-seeded demo alerts without
  /// affecting any real live synced events (`RustFfiRuntimeFacade` always returns `false`).
  bool isSuppressedSeededNotification(String notificationId) => false;

  /// Synchronous cache of pending merchant claims for Steward (`Owner | BoardAdmin`) notifications.
  List<MerchantVerificationClaimModel>
      loadCachedPendingMerchantClaimsForNotifications() =>
          const <MerchantVerificationClaimModel>[];

  /// Synchronous cache of the caller's own merchant claim for notification alerts.
  MerchantVerificationClaimModel? loadCachedMyMerchantClaimForNotifications() =>
      null;

  /// Synchronous cache of pending Classroom phone signing requests for notification alerts.
  List<PendingAdminSignRequestModel>
      loadCachedPendingAdminSignRequestsForNotifications() =>
          const <PendingAdminSignRequestModel>[];

  /// Derives bounded (`<= 40`), newest-first, zero-PII in-app notifications from live facade state.
  List<AppNotificationItem> loadNotifications() =>
      AppRuntimeFacade.deriveNotifications(this);

  /// Shared deterministic zero-PII Notification Center aggregator used by all facades.
  static List<AppNotificationItem> deriveNotifications(
    AppRuntimeFacade facade,
  ) {
    SettingsPreferencesModel prefs = SettingsPreferencesModel.defaults;
    try {
      prefs = facade.loadSettingsPreferences();
    } on Object {
      prefs = SettingsPreferencesModel.defaults;
    }
    if (!prefs.notificationsEnabled) {
      return const <AppNotificationItem>[];
    }

    const int maxItems = 40;
    final List<AppNotificationItem> items = <AppNotificationItem>[];
    final HomeSnapshot snap = facade.loadHomeSnapshot();
    final int nowUnix = snap.nowUnix;
    final Set<String> muted = facade
        .loadMutedPubkeys()
        .map((String s) => s.trim().toLowerCase())
        .where((String s) => s.isNotEmpty)
        .toSet();
    final UserProfileModel ownPersonal = facade.loadOwnProfile(isShop: false);
    final String ownPersonalPk = ownPersonal.pubkey.trim().toLowerCase();
    final String ownHandle = (ownPersonal.handle ?? '').trim().toLowerCase();
    final String? ownShopPk = snap.hasShopVault || snap.isMerchantOrStaff
        ? facade.loadOwnProfile(isShop: true).pubkey.trim().toLowerCase()
        : null;
    final Set<String> activeRoles = facade
        .loadActiveMemberRoles()
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();

    void addIfAllowed(AppNotificationItem item) {
      if (facade.isSuppressedSeededNotification(item.id)) return;
      items.add(item);
    }

    // 1. Unread / recent incoming 1-on-1 DMs (zero decrypted plaintext preview!).
    if (prefs.notifyChats) {
      final Map<String, PrivateDmMessage> latestDmByPeer =
          <String, PrivateDmMessage>{};
      for (final PrivateDmMessage dm in facade.loadPrivateDms()) {
        if (dm.isOutgoing) continue;
        if (isClassroomProgressEnvelope(dm.body)) continue;
        final String peerKey = dm.peerPubkey.trim();
        if (peerKey.isEmpty || muted.contains(peerKey.toLowerCase())) continue;
        final PrivateDmMessage? existing = latestDmByPeer[peerKey];
        final int dmTs = dm.createdAtUnix ?? 0;
        final int existingTs = existing?.createdAtUnix ?? -1;
        if (existing == null || dmTs >= existingTs) {
          latestDmByPeer[peerKey] = dm;
        }
      }
      for (final MapEntry<String, PrivateDmMessage> entry
          in latestDmByPeer.entries) {
        final String peerPubkey = entry.key;
        final PrivateDmMessage latest = entry.value;
        final int unreadCount = facade.getUnreadCountForThread(peerPubkey);
        final String notifId = 'notif_dm_${peerPubkey}_${latest.id}';
        final String title = latest.peerName.trim().isNotEmpty
            ? _clampNotificationText(latest.peerName.trim(), 56)
            : 'Neighbor';
        final ChatPaymentCardMatch? payCard =
            scanLinearChatPaymentRequest(latest.body);
        final String subtitle = payCard != null
            ? (payCard.verifiedAmountSats != null
                ? 'Payment request · ${formatGroupedInt(payCard.verifiedAmountSats!)} sats'
                : 'Payment request')
            : (unreadCount > 1
                ? '$unreadCount new encrypted messages'
                : (unreadCount == 1
                    ? 'New private encrypted message'
                    : 'Recent private encrypted message'));
        addIfAllowed(
          AppNotificationItem(
            id: notifId,
            kind: AppNotificationKind.dm,
            title: title,
            subtitle: subtitle,
            timestampUnix: latest.createdAtUnix ?? nowUnix,
            unread: unreadCount > 0 && !facade.isNotificationRead(notifId),
            targetTab: AppTab.townsquare,
            peerPubkey: peerPubkey,
            paymentRequestTarget: payCard?.paymentTarget,
            paymentRequestSats: payCard?.verifiedAmountSats,
          ),
        );
      }

      // 2. Unread Chat Group messages (respecting muted pubkeys).
      for (final ChatGroupModel grp in facade.loadChatGroups()) {
        if (!grp.isJoined || grp.isArchived) continue;
        final int unreadCount = facade.getUnreadCountForThread(grp.id);
        if (unreadCount <= 0) continue;
        final List<GroupChatMessageModel> groupMsgs =
            facade.loadGroupChatMessages(grp.id);
        int latestUnix = grp.lastMessageUnix ?? nowUnix;
        if (groupMsgs.isNotEmpty) {
          int? nonMutedTs;
          for (final GroupChatMessageModel msg in groupMsgs) {
            if (msg.isOutgoing) continue;
            if (muted.contains(msg.senderPubkey.trim().toLowerCase())) continue;
            if (nonMutedTs == null || msg.createdAtUnix > nonMutedTs) {
              nonMutedTs = msg.createdAtUnix;
            }
          }
          if (nonMutedTs == null) continue;
          latestUnix = nonMutedTs;
        }
        final String notifId = 'notif_group_${grp.id}_$latestUnix';
        addIfAllowed(
          AppNotificationItem(
            id: notifId,
            kind: AppNotificationKind.groupMessage,
            title: _clampNotificationText(grp.name.trim(), 56),
            subtitle: unreadCount == 1
                ? '1 new message in group'
                : '$unreadCount new messages in group',
            timestampUnix: latestUnix,
            unread: !facade.isNotificationRead(notifId),
            targetTab: AppTab.townsquare,
            groupId: grp.id,
          ),
        );
      }
    }

    // 3. Community Townsquare replies, @mentions & upcoming RSVP'd events (`ADR-0006` §14.5).
    if (prefs.notifyAnnouncements) {
      final List<TownsquarePostItem> communityPosts =
          facade.loadTownsquareFeed(scope: TownsquareScope.community);
      for (final TownsquarePostItem post in communityPosts) {
        final String authorPkLower =
            (post.authorPubkey ?? '').trim().toLowerCase();
        if (authorPkLower.isNotEmpty && muted.contains(authorPkLower)) continue;

        // 3a. Replies to own Townsquare posts
        if (post.isOwnPost) {
          for (final TownsquareReplyItem reply
              in facade.loadTownsquareReplies(post.id)) {
            final String replyAuthorLower =
                reply.authorPubkey.trim().toLowerCase();
            if (replyAuthorLower.isEmpty ||
                replyAuthorLower == ownPersonalPk ||
                (ownShopPk != null && replyAuthorLower == ownShopPk) ||
                muted.contains(replyAuthorLower)) {
              continue;
            }
            final String notifId = 'notif_ts_reply_${post.id}_${reply.id}';
            final String who = reply.authorName.trim().isNotEmpty
                ? _clampNotificationText(reply.authorName.trim(), 32)
                : 'A neighbor';
            final String snippet = prefs.hideLockscreenPreview
                ? 'Replied to your Townsquare post'
                : _clampNotificationText(reply.body, 56);
            addIfAllowed(
              AppNotificationItem(
                id: notifId,
                kind: AppNotificationKind.townsquarePost,
                title: '$who replied to your post',
                subtitle: snippet.isNotEmpty
                    ? snippet
                    : 'Open thread in Townsquare',
                timestampUnix:
                    reply.createdAtUnix > 0 ? reply.createdAtUnix : nowUnix,
                unread: !facade.isNotificationRead(notifId),
                targetTab: AppTab.townsquare,
                postId: post.id,
              ),
            );
          }
        }

        // 3b. Direct @handle mentions in Community Townsquare
        if (!post.isOwnPost && ownHandle.isNotEmpty) {
          final String bodyLower = post.body.toLowerCase();
          final RegExp mentionRe = RegExp(
            '(^|[^a-z0-9_])@${RegExp.escape(ownHandle)}(?![a-z0-9_])',
          );
          if (mentionRe.hasMatch(bodyLower)) {
            final String notifId = 'notif_ts_mention_${post.id}';
            final String who = post.authorName.trim().isNotEmpty
                ? _clampNotificationText(post.authorName.trim(), 32)
                : 'A neighbor';
            addIfAllowed(
              AppNotificationItem(
                id: notifId,
                kind: AppNotificationKind.townsquarePost,
                title: '$who mentioned you',
                subtitle: prefs.hideLockscreenPreview
                    ? 'Mentioned you in Community Townsquare'
                    : _clampNotificationText(post.body, 56),
                timestampUnix:
                    post.createdAtUnix > 0 ? post.createdAtUnix : nowUnix,
                unread: !facade.isNotificationRead(notifId),
                targetTab: AppTab.townsquare,
                postId: post.id,
              ),
            );
          }
        }

        // 3c. Upcoming community events the user RSVP'd Going to.
        if (post.kind != TownsquarePostKind.event || !post.isGoing) continue;
        final int evUnix =
            (post.eventStartUnix != null && post.eventStartUnix! > 0)
                ? post.eventStartUnix!
                : post.createdAtUnix;
        if (post.eventStartUnix != null &&
            post.eventStartUnix! > 0 &&
            evUnix < nowUnix - 3600) {
          continue;
        }
        final String rawTitle = (post.eventTitle ?? post.body).trim();
        final String title = rawTitle.isNotEmpty
            ? _clampNotificationText(rawTitle, 64)
            : 'Community Event';
        final String whenLabel = (post.eventMeta ?? '').trim();
        final String subtitle = whenLabel.isNotEmpty
            ? "You RSVP'd Going · ${_clampNotificationText(whenLabel, 48)}"
            : "You RSVP'd Going · Upcoming event";
        addIfAllowed(
          AppNotificationItem(
            id: 'notif_event_${post.id}',
            kind: AppNotificationKind.eventRsvp,
            title: title,
            subtitle: subtitle,
            timestampUnix: evUnix > 0 ? evUnix : nowUnix,
            unread: false,
            targetTab: AppTab.townsquare,
            eventId: post.id,
          ),
        );
      }
    }

    // 4. Recent incoming Bitcoin/Lightning wallet payments (Personal + Shop).
    if (prefs.notifyPayments) {
      final Set<String> seenWalletIds = <String>{};
      final List<WalletActivityItem> walletActivities = <WalletActivityItem>[
        ...facade.loadWalletActivitiesForSlot(ProfileSlot.personal),
        if (snap.hasShopVault || snap.isMerchantOrStaff)
          ...facade.loadWalletActivitiesForSlot(ProfileSlot.shop),
      ];
      for (final WalletActivityItem act in walletActivities) {
        if (!act.isIncoming || !seenWalletIds.add(act.id)) continue;
        final String notifId = 'notif_wallet_${act.id}';
        final String counterparty = act.counterparty.trim();
        final String subtitle =
            (!prefs.hideLockscreenPreview && counterparty.isNotEmpty)
                ? 'From ${_clampNotificationText(counterparty, 48)}'
                : 'Incoming Bitcoin payment';
        addIfAllowed(
          AppNotificationItem(
            id: notifId,
            kind: AppNotificationKind.walletPayment,
            title: 'Received ${act.amountSats} sats',
            subtitle: subtitle,
            timestampUnix: act.timestampUnix ?? nowUnix,
            unread: !facade.isNotificationRead(notifId),
            targetTab: AppTab.wallet,
          ),
        );
      }
    }

    // 5. Merchant Verification Claims (`Owner | BoardAdmin` pending queue & own status, `ADR-0006` §14.5).
    if (prefs.notifyMarket) {
      final bool isOwnerOrBoard =
          activeRoles.contains('owner') || activeRoles.contains('board_admin');
      if (isOwnerOrBoard) {
        for (final MerchantVerificationClaimModel claim
            in facade.loadCachedPendingMerchantClaimsForNotifications()) {
          if (claim.status.trim().toLowerCase() != 'pending') continue;
          final String notifId = 'notif_claim_pending_${claim.claimId}';
          final String shopTitle =
              _clampNotificationText(claim.requestedShopName, 44);
          addIfAllowed(
            AppNotificationItem(
              id: notifId,
              kind: AppNotificationKind.merchantClaim,
              title: 'Shop verification request',
              subtitle: shopTitle.isNotEmpty
                  ? '$shopTitle · Pending review'
                  : 'Pending merchant verification claim',
              timestampUnix: claim.updatedAtUnix > 0
                  ? claim.updatedAtUnix
                  : (claim.createdAtUnix > 0 ? claim.createdAtUnix : nowUnix),
              unread: !facade.isNotificationRead(notifId),
              targetTab: AppTab.market,
              claimId: claim.claimId,
            ),
          );
        }
      }
      final MerchantVerificationClaimModel? myClaim =
          facade.loadCachedMyMerchantClaimForNotifications();
      if (myClaim != null &&
          myClaim.status.trim().toLowerCase() != 'withdrawn') {
        final String st = myClaim.status.trim().toLowerCase();
        final String notifId = 'notif_my_claim_${myClaim.claimId}_$st';
        final String title = switch (st) {
          'approved' => 'Shop verification approved',
          'rejected' => 'Shop verification update',
          _ => 'Shop verification pending',
        };
        final String shopLabel =
            _clampNotificationText(myClaim.requestedShopName, 44);
        addIfAllowed(
          AppNotificationItem(
            id: notifId,
            kind: AppNotificationKind.merchantClaim,
            title: title,
            subtitle: shopLabel.isNotEmpty
                ? '$shopLabel · Open Market Merchants'
                : 'View status in Market Merchants',
            timestampUnix: myClaim.updatedAtUnix > 0
                ? myClaim.updatedAtUnix
                : (myClaim.createdAtUnix > 0 ? myClaim.createdAtUnix : nowUnix),
            unread: !facade.isNotificationRead(notifId),
            targetTab: AppTab.market,
            claimId: myClaim.claimId,
          ),
        );
      }
    }

    // 6. Classroom pending signing requests (`Owner | BoardAdmin | Educator`, `ADR-0006` §14.5).
    if (prefs.notifyClassroom && facade.canSignClassroomAdminRequests) {
      for (final PendingAdminSignRequestModel req
          in facade.loadCachedPendingAdminSignRequestsForNotifications()) {
        final String notifId = 'notif_classroom_sign_${req.reqId}';
        final String label = _clampNotificationText(req.summaryLabel, 48);
        addIfAllowed(
          AppNotificationItem(
            id: notifId,
            kind: AppNotificationKind.classroom,
            title: 'Classroom ${req.kindLabel.toLowerCase()} awaiting signature',
            subtitle: label.isNotEmpty
                ? '$label · Tap to review'
                : 'Approve and sign from your phone',
            timestampUnix:
                req.createdAtUnix > 0 ? req.createdAtUnix : nowUnix,
            unread: !facade.isNotificationRead(notifId),
            targetTab: AppTab.classroom,
            courseId: req.dSlug,
          ),
        );
      }
    }

    // 7. Confidential Steward moderation reports (Stewards only; strictly zero PII).
    if (facade.isActiveMemberSteward) {
      for (final ConfidentialReportSummary report
          in facade.loadReceivedConfidentialReports()) {
        final String notifId = 'notif_report_${report.reportId}';
        final String catLabel = safeReportCategoryLabel(report.category);
        addIfAllowed(
          AppNotificationItem(
            id: notifId,
            kind: AppNotificationKind.moderationReport,
            title: report.isP0Urgent
                ? 'Urgent confidential report'
                : 'Confidential moderation report',
            subtitle: 'Category: $catLabel · Review in Workshop',
            timestampUnix:
                report.createdAtUnix > 0 ? report.createdAtUnix : nowUnix,
            unread: !facade.isNotificationRead(notifId),
            targetTab: AppTab.workshop,
          ),
        );
      }
    }

    items.sort((AppNotificationItem a, AppNotificationItem b) {
      final int cmp = b.timestampUnix.compareTo(a.timestampUnix);
      return cmp != 0 ? cmp : a.id.compareTo(b.id);
    });
    if (items.length > maxItems) {
      return List<AppNotificationItem>.unmodifiable(items.sublist(0, maxItems));
    }
    return List<AppNotificationItem>.unmodifiable(items);
  }

  static String _clampNotificationText(String raw, int maxChars) {
    final String singleLine = raw.replaceAll(RegExp(r'\s+'), ' ').trim();
    if (singleLine.length <= maxChars) return singleLine;
    return '${singleLine.substring(0, maxChars - 1)}…';
  }

  /// Maps all 8 Rust confidential report wire category tags to safe display labels (`CR-SB-05`).
  static String safeReportCategoryLabel(String rawCategory) {
    switch (rawCategory.trim().toLowerCase()) {
      case 'spam':
        return 'Spam';
      case 'scam_payment':
      case 'scam_or_phishing':
      case 'scam':
      case 'fraud':
        return 'Scam / Phishing';
      case 'harassment':
      case 'abuse':
        return 'Harassment';
      case 'illegal_csam':
      case 'csam_or_illegal':
      case 'illegal':
      case 'csam':
      case 'nudity':
        return 'Critical Safety';
      case 'impersonation':
        return 'Impersonation';
      case 'physical_safety':
      case 'safety':
      case 'p0_safety':
        return 'Physical Safety';
      case 'doxxing_pii':
        return 'Privacy / Doxxing';
      case 'misleading_offer':
        return 'Misleading Offer';
      default:
        return 'Community Report';
    }
  }

  /// ADR-0006 §11 — Tab 5 Workshop Toolbox & Tab 6 Samsung-Style Settings.
  WorkshopSnapshot loadWorkshopTools();
  PhysicalQrInviteResult issuePhysicalQrInvite();

  /// Non-blocking worker-isolated wrapper for `issue_physical_qr_invite` (`CR-SJ-B4`).
  Future<PhysicalQrInviteResult> issuePhysicalQrInviteAsync() async =>
      issuePhysicalQrInvite();
  LocalAiHelperResult askLocalAiHelper(String prompt);

  /// ADR-0006 §12 — Same-Relay Admin Dashboard QR/Code Login.
  /// Strictly gated to `Owner | BoardAdmin | Moderator | Educator` with anti-phishing origin pinning.
  Future<AdminQrLoginPreview> resolveAdminQrLogin(String input);
  Future<AdminQrLoginResult> approveAdminQrLogin({
    required String challengeId,
    required String sasCode,
  });

  /// True when the active community member is eligible to submit a shop verification claim
  /// (`ADR-0007` §10.3, `SEC-SF-02`): non-`Tourist`, non-delegated shop staff (`shop_manager` /
  /// `cashier_pos`), and does not already own a verified community shop.
  bool get canClaimMerchantShop {
    final Set<String> roles = loadActiveMemberRoles()
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    if (roles.isEmpty) return false;
    if (roles.every((String r) => r == 'tourist')) return false;
    final bool barredRole = roles.any(
      (String r) =>
          r == 'verified_merchant' ||
          r == 'merchant_owner' ||
          r == 'shop_manager' ||
          r == 'cashier_pos',
    );
    return !barredRole;
  }

  /// True when the active community member is eligible to sign & publish Module 3 Classroom
  /// courses/lessons (`ADR-0006` §13.1): strictly `Owner | BoardAdmin | Educator` (`Moderator` denied).
  bool get canSignClassroomAdminRequests {
    final Set<String> roles = loadActiveMemberRoles()
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    return roles.contains('owner') ||
        roles.contains('board_admin') ||
        roles.contains('educator');
  }

  /// True when the active community member is eligible to sign & publish Governance
  /// announcements (`kind:1`) and official NIP-29 groups (`kind:30078`) (`ADR-0006` §15.4 #6):
  /// strictly `Owner | BoardAdmin` (`Moderator` and `Educator` denied).
  bool get canSignGovernanceAdminRequests {
    final Set<String> roles = loadActiveMemberRoles()
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    return roles.contains('owner') || roles.contains('board_admin');
  }

  /// ADR-0007 §10.3 — Anti-Hijack Member Shop Verification Claims.
  Future<MerchantClaimSubmitResult> submitMerchantClaim({
    int? osmNodeId,
    required String shopName,
    String? shopCategory,
    required String landmarkLabel,
    String? stewardNote,
  });
  Future<MerchantVerificationClaimModel?> loadMyMerchantClaim();
  Future<MerchantClaimSubmitResult> withdrawMyMerchantClaim();

  /// ADR-0006 §13.3 — Zero-Custody Phone Signing Queue for Classroom (`Owner | BoardAdmin | Educator`).
  Future<List<PendingAdminSignRequestModel>> loadPendingAdminSignRequests();
  Future<AdminSignCompleteResult> approveAndSignAdminRequest(
    PendingAdminSignRequestModel request,
  );

  /// ADR-0006 §15.3 & §15.5 — Best-effort privacy-first anonymous Townsquare report signal.
  Future<bool> submitTownsquareReportSignal({
    required String targetEventId,
    required String category,
  });

  /// ADR-0006 §15.4 & §15.5 — Zero-Custody Phone Signing Queue for Governance (`Owner | BoardAdmin` ONLY).
  Future<List<PendingAdminSignRequestModel>> loadPendingGovernanceSignRequests();
  Future<AdminSignCompleteResult> approveAndSignGovernanceRequest(
    PendingAdminSignRequestModel request,
  );
  SettingsPreferencesModel loadSettingsPreferences();
  SettingsPreferencesModel updateSettingsPreferences({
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
    bool? lockScreenQuickPayEnabled,
  });

  /// Sprint N: Zero-vault SSRF-pinned LNURL-pay invoice request (`request_locked_lnurl_invoice`).
  Future<LockedQuickInvoiceResult> requestLockedLnurlInvoice({
    required String lud16,
    required int amountSats,
  });

  /// Sprint N: Zero-vault SSRF-pinned LUD-21 payment status verification (`verify_locked_lnurl_payment`).
  Future<bool> verifyLockedLnurlPayment({
    required String verifyUrl,
  });

  /// Sprint O: Persists whether the Wallet balance header leads with local fiat (`true`) or sats (`false`).
  bool setBalanceDisplayInFiat(bool displayInFiat);

  /// Sprint O: Resolves SSRF-pinned LNURL-pay metadata (`resolve_lnurl_pay_preview`) for Send preview/fixed-amount prefill.
  Future<LnurlPayPreviewResult> resolveLnurlPayPreview(String target);
  SimpleActionResult changeSpendPin({
    required String currentPin,
    required String newPin,
    ProfileSlot slot = ProfileSlot.personal,
  });
  SimpleActionResult leaveActiveCommunity();
  SimpleActionResult resetDeviceToOnboarding({
    required bool confirmBackupAcknowledged,
    required String confirmWipePhrase,
    String? spendPin,
  });
  SafeDiagnosticsResult buildSafeDiagnostics({
    String appVersion = '0.5.0-beta',
    String platform = 'client',
    String? lastTraceId,
  });

  // ---- Sprint J Wave 1 Commands (`ADR-0006` §19 Amendment 12) ----

  /// True strictly for authoritative `Owner | BoardAdmin | Moderator` (`ADR-0006` §19.1 #2).
  bool get canIssueAdminRemoteInvites {
    final Set<String> roles = loadActiveMemberRoles()
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    return roles.contains('owner') ||
        roles.contains('board_admin') ||
        roles.contains('moderator');
  }

  /// Roles the active admin is permitted to grant via remote invite (`steward_can_issue_role`).
  List<String> get grantableAdminInviteRoles {
    final Set<String> roles = loadActiveMemberRoles()
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    if (roles.contains('owner') || roles.contains('board_admin')) {
      return const <String>[
        'neighbor',
        'probation_member',
        'educator',
        'program_member',
        'verified_merchant',
      ];
    }
    if (roles.contains('moderator')) {
      return const <String>[
        'neighbor',
        'probation_member',
      ];
    }
    return const <String>[];
  }

  /// Admin-only remote invite code issuance (`issue_admin_remote_invite`, `ADR-0006` §19.1 #2).
  Future<AdminRemoteInviteResult> issueAdminRemoteInvite({
    required String targetRole,
    required int ttlSeconds,
    int maxUses = 1,
  });

  /// Strictly `LocalCommunity`-scoped neighbor directory (`load_community_member_directory`,
  /// `ADR-0006` §19.1 #3, `R-03`, `A-P0-6`, `NEG-01`).
  Future<CommunityMemberDirectoryResult> loadCommunityMemberDirectory();

  /// Privacy-preserving passive update check (`check_app_update`, `ADR-0006` §19.2 #1, `R-06`).
  Future<AppUpdateCheckResult> checkAppUpdate({
    required String currentVersion,
    required int currentBuildNumber,
    bool forceRefresh = false,
  });

  /// 12-word Bitcoin-wallet-only restore with independent CSPRNG Nostr key (`ADR-0006` §19.2 #3,
  /// `A-P0-4`, `SEC-SJ-05`). Transports BOTH buffers strictly via `dispatchUtf8Bytes` and wipes
  /// them unconditionally in `finally`.
  Future<WalletOnlyRestoreResult> restoreWalletOnlyFromMnemonic({
    required Uint8List mnemonicBytes,
    required Uint8List spendPinBytes,
  });

  /// PIN-gated 12-word recovery mnemonic reveal (`reveal_recovery_mnemonic`, `ADR-0006` §19.2 #3,
  /// `SEC-SJ-05`). Requires fresh Scrypt Spend PIN verification via `dispatchUtf8Bytes` and wipes
  /// [spendPinBytes] unconditionally in `finally`.
  Future<RecoveryMnemonicRevealResult> revealRecoveryMnemonic({
    ProfileSlot slot = ProfileSlot.personal,
    required Uint8List spendPinBytes,
  });

  /// Batched, bounded Townsquare engagement & quoted-note hydration (`hydrate_townsquare_engagement`,
  /// `ADR-0006` §19.3 #1, `R-10`, `R-14`, `SEC-SJ-06`).
  Future<TownsquareEngagementHydrationResult> hydrateTownsquareEngagement({
    required TownsquareScope scope,
    required List<String> eventIds,
    List<String> quotedEventIds = const <String>[],
  });

  /// On-demand historical BTC/Fiat rate series (`load_bitcoin_rate_history`, `ADR-0006` §19.3 #2,
  /// `R-11`, `SEC-SJ-08`). Returns suppressed empty series with `0` network egress in `SATS_ONLY`.
  Future<BitcoinRateHistoryResult> loadBitcoinRateHistory({
    required String currency,
    required String timeframe,
    bool forceRefresh = false,
  });

  /// Provisions an independent Shop Wallet vault with its own Shop Spend PIN (`A-P0-5`).
  WalletOperationResult provisionShopWallet(String initialShopPin);

  /// Authenticated non-secret outbox queue metadata inspector (`inspect_outbox_queue`, `P1-7`).
  Future<OutboxInspectResult> inspectOutboxQueue();

  /// Removes & zeroizes one stuck outbox envelope (`clear_outbox_item`, `P1-7`, `SEC-SJ-09`).
  Future<SimpleActionResult> clearOutboxItem(String outboxId);
}

/// Volatile RAM-only bounded photo preview cache for `kind: 30402` Market listings (`SEC-FT2-04`).
///
/// Strictly enforces BOTH `<= 32` entries AND `<= 16 MiB` total bytes with FIFO eviction,
/// owned `Uint8List.fromList` copies (preventing external aliasing), and unconditional zeroization
/// on eviction, overwrite, session lock/wipe, and facade dispose.
class BoundedListingPhotoCache {
  static const int maxEntries = 32;
  static const int maxTotalBytes = 16 * 1024 * 1024;

  final Map<String, Uint8List> _entries = <String, Uint8List>{};
  int _totalBytes = 0;

  int get count => _entries.length;
  int get totalBytes => _totalBytes;

  Uint8List? get(String sha256HexKey) => _entries[sha256HexKey];

  static bool _bytesEqual(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    for (int i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  /// Stores an owned copy of [sourceBytes] under [sha256HexKey], evicting & zeroizing
  /// oldest entries if needed to stay within [maxEntries] and [maxTotalBytes].
  ///
  /// If [sha256HexKey] already holds the identical content-addressed bytes (`CR-FT2-02`),
  /// promotes the existing live buffer to MRU without allocating or zeroizing it.
  Uint8List? putOwnedCopy(String sha256HexKey, Uint8List sourceBytes) {
    if (sourceBytes.isEmpty || sourceBytes.length > maxTotalBytes) {
      return null;
    }
    final Uint8List? current = _entries[sha256HexKey];
    if (current != null && _bytesEqual(current, sourceBytes)) {
      final Uint8List existing = _entries.remove(sha256HexKey)!;
      _entries[sha256HexKey] = existing;
      return existing;
    }
    final Uint8List copy = Uint8List.fromList(sourceBytes);
    final Uint8List? existing = _entries.remove(sha256HexKey);
    if (existing != null) {
      _totalBytes -= existing.length;
      AppRuntimeFacade.zeroizeByteBuffer(existing);
    }
    while (_entries.isNotEmpty &&
        (_entries.length >= maxEntries ||
            (_totalBytes + copy.length) > maxTotalBytes)) {
      final String oldestKey = _entries.keys.first;
      final Uint8List? evicted = _entries.remove(oldestKey);
      if (evicted != null) {
        _totalBytes -= evicted.length;
        AppRuntimeFacade.zeroizeByteBuffer(evicted);
      }
    }
    _entries[sha256HexKey] = copy;
    _totalBytes += copy.length;
    return copy;
  }

  /// Unconditionally zeroizes all cached buffers and clears the cache.
  void clearAndZeroize() {
    for (final Uint8List buf in _entries.values) {
      AppRuntimeFacade.zeroizeByteBuffer(buf);
    }
    _entries.clear();
    _totalBytes = 0;
  }
}

/// Volatile RAM-only bounded LRU cache for authenticated Class `B-1` Blossom images (`C2`).
///
/// Strictly enforces `<= 48` entries AND `<= 24 MiB` total bytes with true LRU promotion
/// on read/write, owned `Uint8List.fromList` copies, and unconditional zeroization on
/// eviction, overwrite, session lock/wipe, community leave/switch, and device reset.
class BoundedBlossomImageCache {
  static const int maxEntries = 48;
  static const int maxTotalBytes = 24 * 1024 * 1024;

  final Map<String, Uint8List> _entries = <String, Uint8List>{};
  int _totalBytes = 0;

  int get count => _entries.length;
  int get totalBytes => _totalBytes;

  /// Synchronous LRU lookup promoting hits to MRU and returning an isolated defensive
  /// copy so callers/`Image.memory` NEVER alias internal buffers zeroized on eviction (`CR-A-04`).
  Uint8List? get(String sha256HexKey) {
    final Uint8List? existing = _entries.remove(sha256HexKey);
    if (existing == null) {
      return null;
    }
    _entries[sha256HexKey] = existing;
    return Uint8List.fromList(existing);
  }

  static bool _bytesEqual(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    for (int i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  Uint8List? putOwnedCopy(String sha256HexKey, Uint8List sourceBytes) {
    if (sourceBytes.isEmpty || sourceBytes.length > maxTotalBytes) {
      return null;
    }
    final Uint8List? current = _entries[sha256HexKey];
    if (current != null && _bytesEqual(current, sourceBytes)) {
      final Uint8List existing = _entries.remove(sha256HexKey)!;
      _entries[sha256HexKey] = existing;
      return Uint8List.fromList(existing);
    }
    final Uint8List copy = Uint8List.fromList(sourceBytes);
    final Uint8List? existing = _entries.remove(sha256HexKey);
    if (existing != null) {
      _totalBytes -= existing.length;
      AppRuntimeFacade.zeroizeByteBuffer(existing);
    }
    while (_entries.isNotEmpty &&
        (_entries.length >= maxEntries ||
            (_totalBytes + copy.length) > maxTotalBytes)) {
      final String oldestKey = _entries.keys.first;
      final Uint8List? evicted = _entries.remove(oldestKey);
      if (evicted != null) {
        _totalBytes -= evicted.length;
        AppRuntimeFacade.zeroizeByteBuffer(evicted);
      }
    }
    _entries[sha256HexKey] = copy;
    _totalBytes += copy.length;
    return Uint8List.fromList(copy);
  }

  void clearAndZeroize() {
    for (final Uint8List buf in _entries.values) {
      AppRuntimeFacade.zeroizeByteBuffer(buf);
    }
    _entries.clear();
    _totalBytes = 0;
  }
}

class _MerchantPayoutPinRecord {
  const _MerchantPayoutPinRecord({
    required this.merchantPubkeyHex64,
    required this.targetSha256,
    required this.firstSeenUnix,
    required this.lastSeenUnix,
    this.lastChangedUnix,
  });

  final String merchantPubkeyHex64;
  final String targetSha256;
  final int firstSeenUnix;
  final int lastSeenUnix;
  final int? lastChangedUnix;
}

class _RecentZapAttempt {
  const _RecentZapAttempt({
    required this.idempotencyKey,
    required this.slot,
    required this.recipientPubkey,
    required this.targetEventId,
    required this.targetAddress,
    required this.amountSats,
    required this.timestampUnix,
  });

  final String idempotencyKey;
  final String slot;
  final String recipientPubkey;
  final String? targetEventId;
  final String? targetAddress;
  final int amountSats;
  final int timestampUnix;
}

/// Deterministic offline fake runtime used in Walking Skeleton, Master-Shell v2 & headless tests.
class FakeAppRuntimeFacade implements AppRuntimeFacade {
  FakeAppRuntimeFacade({
    this.walletBackupState = WalletBackupState.lockedUnbacked,
    this.balanceSats = 124500,
    this.shopBalanceSats = 50000,
    this.requirePersonalSpendPin = false,
    this.satsPerFiatMajorX100 = 1000, // 10.00 sats per 1 KES => 1,000 sats ≈ 100 KES
    this.rateFetchedAtUnix = 1700000000,
    this.nowUnix = 1700000300,
    this.isMerchantOrStaff = true,
    this.isWebSurface = false,
    this.communityName = 'Kijiji Community',
    this.communityShortName = 'Local Hub',
    this.cityWeatherCode = 'rainy',
    this.cityTemperatureCelsius = 23,
    this.shopName = 'Mama Grace',
    this.nextEventTitle = '10:00 · Saturday Market · Town Square',
    this.latestNewsTitle = 'Weekly Sats Savings',
    bool hasInitialCommunityHandles = true,
    List<WalletActivityItem>? initialActivities,
    List<WalletContactItem>? initialContacts,
    List<UserProfileModel>? additionalPeerProfiles,
    String? configuredSpendPin,
    SyncStatusDto? initialSyncStatus,
    this.previewOverride,
    this.joinLiveOverride,
    this.syncOverride,
    bool isLiveCommunityMode = false,
    String platformLnurlDomain = 'getkijiji.com',
    bool? hasShopVault,
    List<WalletActivityItem>? initialShopActivities,
    List<RateHistoryPoint>? initialRateHistory,
    String? preferredCurrencyOverride,
    int quickZapDefaultSats = defaultQuickZapSats,
    String bitcoinNetwork = 'mainnet',
    String walletBackendMode = 'offline_pilot_preview',
    bool liveLnurlEnabled = false,
    bool? liveSparkEnabledOverride,
    bool? liveSparkConnectedOverride,
    String? initialSparkSyncError,
    String? sparkLnurlDomain,
    this.preparePaymentQuoteOverride,
    this.syncWalletBalanceOverride,
    this.syncPlatformNip05Override,
    this.releasePlatformNip05Override,
    List<String>? initialMarketCategories,
    CommunityMapConfig? mapConfigOverride,
    List<MarketMerchantItem>? initialLiveCommunityMapMerchants,
    List<MarketMerchantItem>? initialLiveRegionalMapMerchants,
    Future<bool> Function()? refreshMapOverride,
    List<ConfidentialReportSummary>? initialConfidentialReports,
    SettingsPreferencesModel? initialSettingsPreferences,
    List<String>? activeMemberRoles,
    List<ClassroomCourseModel>? initialCourses,
    List<ClassroomCertificateModel>? initialCertificates,
    bool touristCanPostGeneral = false,
    MerchantVerificationClaimModel? initialMerchantClaim,
    List<MerchantVerificationClaimModel>? initialPendingMerchantClaims,
    List<PendingAdminSignRequestModel>? initialPendingAdminSignRequests,
    List<PendingAdminSignRequestModel>? initialPendingGovernanceSignRequests,
    List<TownsquarePostItem>? initialInternationalTrendingPosts,
    Set<int>? alreadyClaimedOsmNodeIds,
    Set<String>? initialPublicFollowedPubkeys,
    Set<String>? initialAcknowledgedIncomingPaymentIds,
    int initialAcknowledgedIncomingWatermarkUnix = 0,
  })  : _isLiveCommunityMode = isLiveCommunityMode,
        _platformLnurlDomain = platformLnurlDomain,
        _hasShopVault = hasShopVault ?? isMerchantOrStaff,
        _bitcoinNetwork = bitcoinNetwork,
        _walletBackendMode = walletBackendMode,
        _liveLnurlEnabled = liveLnurlEnabled,
        liveSparkEnabledOverride = liveSparkEnabledOverride,
        liveSparkConnectedOverride = liveSparkConnectedOverride,
        sparkSyncError = initialSparkSyncError,
        sparkLnurlDomain = sparkLnurlDomain,
        _preferredCurrencyOverride = preferredCurrencyOverride,
        _quickZapDefaultSats = quickZapDefaultSats,
        _mapConfigOverride = mapConfigOverride,
        _liveCommunityMapMerchants = List<MarketMerchantItem>.of(
          initialLiveCommunityMapMerchants ?? const <MarketMerchantItem>[],
        ),
        _liveRegionalMapMerchants = List<MarketMerchantItem>.of(
          initialLiveRegionalMapMerchants ?? const <MarketMerchantItem>[],
        ),
        _refreshMapOverride = refreshMapOverride,
        _receivedConfidentialReports = List<ConfidentialReportSummary>.of(
          initialConfidentialReports ?? const <ConfidentialReportSummary>[],
        ),
        _settingsPreferences =
            initialSettingsPreferences ?? SettingsPreferencesModel.defaults,
        _touristCanPostGeneral = touristCanPostGeneral,
        _myMerchantClaim = initialMerchantClaim,
        _pendingMerchantClaimsForSteward = List<MerchantVerificationClaimModel>.of(
          initialPendingMerchantClaims ??
              const <MerchantVerificationClaimModel>[],
        ),
        _pendingAdminSignRequests = List<PendingAdminSignRequestModel>.of(
          initialPendingAdminSignRequests ??
              const <PendingAdminSignRequestModel>[],
        ),
        _pendingGovernanceSignRequests = List<PendingAdminSignRequestModel>.of(
          initialPendingGovernanceSignRequests ??
              const <PendingAdminSignRequestModel>[],
        ),
        _initialInternationalTrendingPosts =
            initialInternationalTrendingPosts != null
                ? List<TownsquarePostItem>.of(initialInternationalTrendingPosts)
                : null,
        _publicFollowedPubkeys = Set<String>.of(
          (initialPublicFollowedPubkeys ?? const <String>{})
              .map((String pk) => pk.trim().toLowerCase())
              .where((String pk) => pk.isNotEmpty),
        ),
        _acknowledgedIncomingPaymentIds = Set<String>.of(
          (initialAcknowledgedIncomingPaymentIds ?? const <String>{})
              .map((String id) => id.trim())
              .where((String id) => id.isNotEmpty),
        ),
        _acknowledgedIncomingWatermarkUnix =
            initialAcknowledgedIncomingWatermarkUnix > 0
                ? initialAcknowledgedIncomingWatermarkUnix
                : 0,
        _claimedOsmNodeIds = Set<int>.of(
          alreadyClaimedOsmNodeIds ?? const <int>{},
        ),
        _activeMemberRoles = List<String>.of(
          activeMemberRoles ??
              (isMerchantOrStaff
                  ? const <String>['neighbor', 'verified_merchant']
                  : const <String>['neighbor']),
        ),
        _webGuard = WebCompanionSecurityGuard(isWebSurface: isWebSurface),
        _configuredSpendPin = configuredSpendPin,
        _accountProvisioned = configuredSpendPin != null,
        _syncStatus = initialSyncStatus ??
            SyncStatusDto(
              connectivity: SyncConnectivityState.online,
              activeRelayUrl:
                  isLiveCommunityMode ? '' : 'wss://relay.kijiji.example',
              activeBlossomUrl:
                  isLiveCommunityMode ? '' : 'https://media.kijiji.example',
              lastSyncUnix: isLiveCommunityMode ? null : nowUnix,
              pendingOutboxCount: 0,
              revokedOrClosed: false,
              isLiveNetworkEnabled: isLiveCommunityMode,
            ),
        _activities = List<WalletActivityItem>.of(
          initialActivities ?? const <WalletActivityItem>[],
        ),
        _shopActivities = List<WalletActivityItem>.of(
          initialShopActivities ?? const <WalletActivityItem>[],
        ),
        _rateHistory = List<RateHistoryPoint>.of(
          initialRateHistory ??
              (isLiveCommunityMode
                  ? const <RateHistoryPoint>[]
                  : <RateHistoryPoint>[
                      RateHistoryPoint(
                        timestampUnix: rateFetchedAtUnix - 3600,
                        satsPerFiatMajorX100: satsPerFiatMajorX100 + 24,
                      ),
                      RateHistoryPoint(
                        timestampUnix: rateFetchedAtUnix,
                        satsPerFiatMajorX100: satsPerFiatMajorX100,
                      ),
                    ]),
        ),
        _communityFeed = List<TownsquarePostItem>.of(
          isLiveCommunityMode
              ? const <TownsquarePostItem>[]
              : _defaultCommunityFeed,
        ),
        _internationalFeed = List<TownsquarePostItem>.of(
          isLiveCommunityMode
              ? const <TownsquarePostItem>[]
              : _defaultInternationalFeed,
        ),
        _products = List<MarketProductItem>.of(
          isLiveCommunityMode
              ? const <MarketProductItem>[]
              : _defaultMarketProducts,
        ),
        _classroomCourses = List<ClassroomCourseModel>.of(
          initialCourses ??
              (isLiveCommunityMode
                  ? const <ClassroomCourseModel>[]
                  : _defaultClassroomCourses),
        ),
        _classroomCertificates = List<ClassroomCertificateModel>.of(
          initialCertificates ?? const <ClassroomCertificateModel>[],
        ),
        _walletContacts = List<WalletContactItem>.of(
          initialContacts ??
              (isLiveCommunityMode
                  ? const <WalletContactItem>[]
                  : _defaultWalletContacts),
        ),
        _extraPeerProfiles = List<UserProfileModel>.of(
          additionalPeerProfiles ?? const <UserProfileModel>[],
        ),
        _publicRelays = List<String>.of(_defaultPublicRelays),
        _priorPersonalCommunityHandle =
            (!isLiveCommunityMode && hasInitialCommunityHandles)
                ? 'grace'
                : null,
        _priorShopCommunityHandle =
            (!isLiveCommunityMode && hasInitialCommunityHandles)
                ? 'mamagrace'
                : null {
    if (_isLiveCommunityMode) {
      final String liveRelay = _syncStatus.activeRelayUrl.trim();
      final bool hasLiveRelay =
          liveRelay.isNotEmpty && !AppRuntimeFacade.isPlaceholderRelayUrl(liveRelay);
      if (hasLiveRelay) {
        final String host = Uri.tryParse(liveRelay)?.host.toLowerCase() ?? '';
        final String commId =
            host.isNotEmpty ? host.replaceAll('.', '_') : 'live_community';
        _activeCommunityId = commId;
        _communities = <CommunitySummaryModel>[
          CommunitySummaryModel(
            id: commId,
            name: communityName,
            shortName: communityShortName,
            relayUrl: liveRelay,
            lnurlDomain: host,
            addressRailMode: 'COMMUNITY_SPARK_MANAGED',
            isMockupFallbackDomain: false,
            approxMemberCount: 0,
            verifiedMerchantCount: 0,
            weatherCode: cityWeatherCode,
            cityTemperatureCelsius: cityTemperatureCelsius,
            localCurrency: 'KES',
            welcomeSummary:
                'Private Bitcoin circular economy community for local neighbors and merchants.',
            isJoined: true,
            marketCategories: resolveMarketCategories(initialMarketCategories),
          ),
        ];
      } else {
        _activeCommunityId = '';
        _communities = <CommunitySummaryModel>[];
      }
      _posDisplayState = PosDisplayInvoiceState(
        shopName: 'My Shop',
        displayToken: AppRuntimeFacade.generateReadOnlyPosDisplayToken(),
        fiatCurrency: 'KES',
      );
      _personalProfile = const UserProfileModel(
        pubkey: defaultPersonalPubkey,
        isShopProfile: false,
        displayName: 'Community Member',
        lud16State: Lud16States.unclaimed,
        addressRailMode: 'COMMUNITY_SPARK_MANAGED',
        about: '',
        pictureAssetPath: 'assets/stickers/profile_setup.png',
        bannerColorHex: 0xFF33251F,
        roleBadge: 'Community Member',
      );
      _shopProfile = const UserProfileModel(
        pubkey: defaultShopPubkey,
        isShopProfile: true,
        displayName: 'My Shop',
        lud16State: Lud16States.unclaimed,
        addressRailMode: 'COMMUNITY_SPARK_MANAGED',
        about: '',
        pictureAssetPath: 'assets/illustrations/market_stall.png',
        bannerColorHex: 0xFFF9C53D,
        roleBadge: 'Shop Profile',
        authoritativeRole: 'verified_merchant',
        isVerifiedMerchant: true,
      );
      return;
    }
    _communities = <CommunitySummaryModel>[
      CommunitySummaryModel(
        id: 'kijiji-local',
        name: communityName,
        shortName: communityShortName,
        relayUrl: 'wss://relay.kijiji.example',
        lnurlDomain: platformLnurlDomain,
        addressRailMode: 'MOCKUP_FALLBACK_DOMAIN',
        isMockupFallbackDomain: true,
        approxMemberCount: 420,
        verifiedMerchantCount: 34,
        weatherCode: cityWeatherCode,
        cityTemperatureCelsius: cityTemperatureCelsius,
        localCurrency: 'KES',
        welcomeSummary:
            'Daily sats for mothers, fresh produce, tailoring & solar savings.',
        isJoined: true,
        marketCategories: resolveMarketCategories(initialMarketCategories),
      ),
      const CommunitySummaryModel(
        id: 'kilifi_circular',
        name: 'Kilifi Circular Economy',
        shortName: 'Kilifi, Coast',
        relayUrl: 'wss://kilifi.circular.example',
        lnurlDomain: 'kilifi.circular.example',
        addressRailMode: 'COMMUNITY_SPARK_MANAGED',
        isMockupFallbackDomain: false,
        approxMemberCount: 195,
        verifiedMerchantCount: 18,
        weatherCode: 'sunny',
        cityTemperatureCelsius: 29,
        localCurrency: 'KES',
        welcomeSummary:
            'Coastal farmers, tuk-tuk drivers & youth savings circles trading in sats.',
        isJoined: false,
      ),
    ];
    _posDisplayState = PosDisplayInvoiceState(
      shopName: shopName,
      displayToken: AppRuntimeFacade.generateReadOnlyPosDisplayToken(),
      fiatCurrency: 'KES',
    );
    final String initialLud16State = !hasInitialCommunityHandles
        ? Lud16States.unclaimed
        : (walletBackupState == WalletBackupState.active
            ? Lud16States.activeSparkBound
            : Lud16States.reservedPendingBackup);
    _personalProfile = UserProfileModel(
      pubkey: defaultPersonalPubkey,
      isShopProfile: false,
      displayName: 'Grace Wanjiku',
      handle: hasInitialCommunityHandles ? 'grace' : null,
      lud16: hasInitialCommunityHandles ? 'grace@$platformLnurlDomain' : null,
      lud16State: initialLud16State,
      addressRailMode: 'MOCKUP_FALLBACK_DOMAIN',
      nip05: hasInitialCommunityHandles &&
              walletBackupState == WalletBackupState.active
          ? 'grace@$platformLnurlDomain'
          : null,
      about:
          'Mother, savings circle organizer, and weekly market regular in our local community.',
      pictureAssetPath: 'assets/stickers/profile_setup.png',
      bannerColorHex: 0xFF33251F,
      website: 'https://hub.kijiji.example/grace',
      neighborhoodLabel: 'Town Square · Local Hub',
      roleBadge: 'Community Member',
      linkedShopPubkey: defaultShopPubkey,
    );
    _shopProfile = UserProfileModel(
      pubkey: defaultShopPubkey,
      isShopProfile: true,
      displayName: 'Mama Grace Fresh Produce',
      handle: hasInitialCommunityHandles ? 'mamagrace' : null,
      lud16: hasInitialCommunityHandles ? 'mamagrace@$platformLnurlDomain' : null,
      lud16State: initialLud16State,
      addressRailMode: 'MOCKUP_FALLBACK_DOMAIN',
      nip05: hasInitialCommunityHandles &&
              walletBackupState == WalletBackupState.active
          ? 'mamagrace@$platformLnurlDomain'
          : null,
      about:
          'Fresh sukuma wiki, mangoes, avocados, and daily produce bundles accepting instant Bitcoin sats at Stall #4.',
      pictureAssetPath: 'assets/illustrations/market_stall.png',
      bannerColorHex: 0xFFF9C53D,
      bannerAssetPath: 'assets/illustrations/market_stall.png',
      website: 'https://hub.kijiji.example/mama-grace',
      neighborhoodLabel: 'Community Center · Stall #4',
      roleBadge: 'Verified Merchant',
      authoritativeRole: 'verified_merchant',
      isVerifiedMerchant: true,
      linkedOwnerPubkey: defaultPersonalPubkey,
    );
    _seedDemoTownsquareAndHybridChats();
  }

  static const String defaultPersonalPubkey =
      'b1c2d3e4f5061728394a5b6c7d8e9f01b1c2d3e4f5061728394a5b6c7d8e9f01';
  static const String defaultShopPubkey =
      'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
  static const String aminaPubkey =
      'c2d3e4f5061728394a5b6c7d8e9f01a2c2d3e4f5061728394a5b6c7d8e9f01a2';
  static const String coachJohnPubkey =
      'd3e4f5061728394a5b6c7d8e9f01a2b3d3e4f5061728394a5b6c7d8e9f01a2b3';
  static const String danielPubkey =
      'e4f5061728394a5b6c7d8e9f01a2b3c4e4f5061728394a5b6c7d8e9f01a2b3c4';
  static const String tailorsPubkey =
      'f5061728394a5b6c7d8e9f01a2b3c4d5f5061728394a5b6c7d8e9f01a2b3c4d5';
  static const String faithPubkey =
      '061728394a5b6c7d8e9f01a2b3c4d5e6061728394a5b6c7d8e9f01a2b3c4d5e6';
  static const int staffPairingTtlSecs = 300;
  static const int merchantPayoutTargetChangedWarnSeconds = 72 * 3600;
  static const int payoutConfirmationTtlSeconds = 120;
  static const int maxPendingPayoutConfirmations = 64;
  static const int paymentDuplicateWindowSeconds = 120;
  static const int maxZapCommentChars = 140;
  static final RegExp _hex64Pattern = RegExp(r'^[0-9a-f]{64}$');
  static final RegExp _asciiGraphicIdemPattern = RegExp(r'^[\x21-\x7E]{1,128}$');
  static const Set<int> _zappableAddressableKinds = <int>{
    30023,
    30402,
    31922,
    31923,
  };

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
  int shopBalanceSats;
  bool requirePersonalSpendPin;
  int satsPerFiatMajorX100;
  int rateFetchedAtUnix;
  int nowUnix;
  bool isMerchantOrStaff;
  String communityName;
  String communityShortName;
  String cityWeatherCode;
  int cityTemperatureCelsius;
  String shopName;
  String nextEventTitle;
  String latestNewsTitle;

  @override
  final bool isWebSurface;

  final bool _isLiveCommunityMode;
  final String _platformLnurlDomain;
  bool _hasShopVault;
  final String _bitcoinNetwork;
  final String _walletBackendMode;
  final bool _liveLnurlEnabled;
  bool? liveSparkEnabledOverride;
  bool? liveSparkConnectedOverride;
  String? sparkSyncError;
  String? sparkLnurlDomain;
  Future<PaymentQuoteResult> Function({
    required ProfileSlot slot,
    required String target,
    int? amountSats,
  })? preparePaymentQuoteOverride;
  Future<HomeSnapshot> Function({required ProfileSlot slot})?
      syncWalletBalanceOverride;
  Future<PlatformNip05SyncResult> Function({
    required ProfileSlot slot,
    required String handle,
    required bool exposePublicNip05,
  })? syncPlatformNip05Override;
  Future<PlatformNip05SyncResult> Function({required ProfileSlot slot})?
      releasePlatformNip05Override;
  bool _hasCustomSparkApiKeyOverride = false;
  bool _userExplicitlyManagedSparkApiKey = false;
  bool _personalPlatformNip05Exposed = false;
  bool _shopPlatformNip05Exposed = false;
  int configureSparkApiKeyCallCount = 0;
  int syncWalletBalanceCallCount = 0;
  int syncPlatformNip05CallCount = 0;
  int releasePlatformNip05CallCount = 0;
  int? lastSendMaxFeeSats;
  bool lastSendConfirmedDustExitWarning = false;
  int? lastZapMaxFeeSats;
  int defaultFakeL1FeeSats = 2500;
  CommunityMapConfig? _mapConfigOverride;
  final List<MarketMerchantItem> _liveCommunityMapMerchants;
  final List<MarketMerchantItem> _liveRegionalMapMerchants;
  final Future<bool> Function()? _refreshMapOverride;
  final List<ConfidentialReportSummary> _receivedConfidentialReports;
  ProfileSlot _activeWalletSlot = ProfileSlot.personal;
  String? _preferredCurrencyOverride;
  int _quickZapDefaultSats;
  String? _fallbackNotice;
  final WebCompanionSecurityGuard _webGuard;
  final List<WalletActivityItem> _activities;
  final List<WalletActivityItem> _shopActivities;
  final List<RateHistoryPoint> _rateHistory;
  final List<TownsquarePostItem> _communityFeed;
  final List<TownsquarePostItem> _internationalFeed;
  final List<MarketProductItem> _products;
  final List<String> _activeMemberRoles;
  bool _touristCanPostGeneral;
  MerchantVerificationClaimModel? _myMerchantClaim;
  final List<MerchantVerificationClaimModel> _pendingMerchantClaimsForSteward;
  final List<int> _merchantClaimSubmissionTimestamps = <int>[];
  final Set<int> _claimedOsmNodeIds;
  final List<PendingAdminSignRequestModel> _pendingAdminSignRequests;
  final List<PendingAdminSignRequestModel> _pendingGovernanceSignRequests;
  final List<TownsquarePostItem>? _initialInternationalTrendingPosts;
  final List<({String targetEventId, String category})>
      submittedTownsquareReportSignals =
      <({String targetEventId, String category})>[];
  bool failTownsquareReportSignalForTest = false;
  final Set<String> _readNotificationIds = <String>{};
  final Set<String> _publicFollowedPubkeys;
  final Set<String> _acknowledgedIncomingPaymentIds;
  int _acknowledgedIncomingWatermarkUnix;
  int acknowledgeIncomingPaymentsCallCount = 0;
  int? _trendingCacheFetchedAtUnix;
  List<TownsquarePostItem>? _trendingCacheItems;
  int _merchantClaimCounter = 1;
  final Map<String, List<TownsquareReplyItem>> _townsquareReplies =
      <String, List<TownsquareReplyItem>>{};
  final Set<String> _savedTownsquarePostIds = <String>{};
  final Set<String> _rsvpEventPostIds = <String>{};
  final Set<String> _repostedPostIds = <String>{};
  final Set<String> _likedPostIds = <String>{};
  final Set<String> _mutedPubkeys = <String>{};
  final Set<String> _hiddenPostIds = <String>{};
  String _publicBlossomServerUrl =
      AppRuntimeFacade.defaultPublicBlossomServerUrl;
  bool _showInternationalImages = true;
  final List<ChatGroupModel> _chatGroups = <ChatGroupModel>[];
  final Map<String, List<GroupChatMessageModel>> _groupChatMessages =
      <String, List<GroupChatMessageModel>>{};
  final Set<String> _readChatMessageIds = <String>{};
  final List<int> _memberGroupCreationTimestamps = <int>[];
  int _replyCounter = 1;
  int _groupCounter = 1;
  int _groupMsgCounter = 1;
  final List<ClassroomCourseModel> _classroomCourses;
  final List<ClassroomCertificateModel> _classroomCertificates;
  final Map<String, List<ClassroomCertificateModel>> _peerCertificates =
      <String, List<ClassroomCertificateModel>>{};
  final List<
      ({
        String courseId,
        String lessonId,
        int scorePct,
        List<String> recipients,
        int timestampUnix,
      })> _queuedProgressReceipts = <({
    String courseId,
    String lessonId,
    int scorePct,
    List<String> recipients,
    int timestampUnix,
  })>[];
  final List<
      ({
        String courseId,
        String lessonId,
        String messagePlainText,
        String? attachmentSha256,
        List<String> recipients,
        int timestampUnix,
      })> _submittedHomework = <({
    String courseId,
    String lessonId,
    String messagePlainText,
    String? attachmentSha256,
    List<String> recipients,
    int timestampUnix,
  })>[];
  final List<MerchantStaffMember> _staffMembers = <MerchantStaffMember>[];
  final Map<
      String,
      ({String shopPubkey, String role, int issuedAtUnix, bool claimed})>
      _pendingPairings = <String,
          ({String shopPubkey, String role, int issuedAtUnix, bool claimed})>{};
  late UserProfileModel _personalProfile;
  late UserProfileModel _shopProfile;
  late List<CommunitySummaryModel> _communities;
  late PosDisplayInvoiceState _posDisplayState;
  String _activeCommunityId = 'kijiji-local';
  final Set<String> _followedPubkeys = <String>{aminaPubkey};
  final List<String> _publicRelays;
  final List<PrivateDmMessage> _privateDms = <PrivateDmMessage>[];
  final List<WalletContactItem> _walletContacts;
  final List<UserProfileModel> _extraPeerProfiles;
  final BoundedListingPhotoCache _listingPhotoCache =
      BoundedListingPhotoCache();
  final BoundedBlossomImageCache _blossomImageCache =
      BoundedBlossomImageCache();
  // Durable customer-side merchant payout target pins (SHA-256 only, zero plaintext PII).
  // Preserved across lockAndWipeWebSession() (`SEC-P4S6-SPEC-04`).
  final Map<String, _MerchantPayoutPinRecord> _merchantPayoutPins =
      <String, _MerchantPayoutPinRecord>{};
  // Volatile 120s single-use target-bound payout change challenges; cleared on lockAndWipeWebSession().
  final Map<String, int> _pendingPayoutConfirmations = <String, int>{};
  // Volatile 120s pre-debit NIP-57 zap duplicate guard; cleared on lockAndWipeWebSession().
  final List<_RecentZapAttempt> _recentZapAttempts = <_RecentZapAttempt>[];
  final Map<String, UserProfileModel> _peerProfileOverrides =
      <String, UserProfileModel>{};
  String? _priorPersonalCommunityHandle;
  String? _priorShopCommunityHandle;
  bool _personalSpendPinUnlocked = false;
  int? _personalSpendPinUnlockedAtUnix;
  bool _shopSpendPinUnlocked = false;
  int? _shopSpendPinUnlockedAtUnix;
  int _txCounter = 1;
  int _postCounter = 1;
  int _productCounter = 10;
  int _pairingCounter = 1;
  int _traceCounter = 1;
  int _dmCounter = 1;
  int _contactCounter = 10;
  int _reportCounter = 1;

  bool get _isPersonalPinSessionActive =>
      !requirePersonalSpendPin ||
      (_personalSpendPinUnlocked &&
          _personalSpendPinUnlockedAtUnix != null &&
          nowUnix >= _personalSpendPinUnlockedAtUnix! &&
          (nowUnix - _personalSpendPinUnlockedAtUnix!) <= 300);

  bool get _isShopPinSessionActive =>
      _shopSpendPinUnlocked &&
      _shopSpendPinUnlockedAtUnix != null &&
      nowUnix >= _shopSpendPinUnlockedAtUnix! &&
      (nowUnix - _shopSpendPinUnlockedAtUnix!) <= 300;

  /// Number of pending volatile target-bound 72h confirmation challenges.
  int get pendingPayoutConfirmationsCountForTest =>
      _pendingPayoutConfirmations.length;

  /// Number of tracked 120s recent zap attempts.
  int get recentZapAttemptsCountForTest => _recentZapAttempts.length;

  /// Returns the pinned SHA-256 target digest for [merchantPubkey] (zero plaintext).
  String? pinnedMerchantTargetSha256ForTest(String merchantPubkey) =>
      _merchantPayoutPins[merchantPubkey]?.targetSha256;

  /// Simulates a relay/profile update changing a peer merchant's `lud16` in offline tests.
  void updatePeerProfileLud16ForTest(
    String pubkey,
    String newLud16, {
    int? payoutTargetUpdatedAtUnix,
    bool? payoutTargetChangedRecently,
  }) {
    final UserProfileModel? existing = loadPublicProfile(pubkey);
    if (existing == null) return;
    final UserProfileModel updated = existing.copyWith(
      lud16: newLud16,
      payoutTargetChangedRecently:
          payoutTargetChangedRecently ?? existing.payoutTargetChangedRecently,
      payoutTargetUpdatedAtUnix: payoutTargetUpdatedAtUnix,
      clearPayoutTargetUpdatedAtUnix: payoutTargetUpdatedAtUnix == null,
    );
    if (pubkey == _personalProfile.pubkey) {
      _personalProfile = updated;
    } else if (pubkey == _shopProfile.pubkey) {
      _shopProfile = updated;
    } else {
      _peerProfileOverrides[pubkey] = updated;
    }
  }

  /// Injects a deterministic Townsquare post for offline tests (e.g. restricted-channel zaps).
  void injectTownsquarePostForTest(TownsquarePostItem post) {
    if (post.isInternational) {
      _internationalFeed.insert(0, post);
    } else {
      _communityFeed.insert(0, post);
    }
  }

  static bool _constantTimeEquals(String a, String b) {
    if (a.length != b.length) return false;
    int diff = 0;
    for (int i = 0; i < a.length; i++) {
      diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
    }
    return diff == 0;
  }

  bool _isWithin72hOrFuture(int ts) =>
      nowUnix < ts || (nowUnix - ts) <= merchantPayoutTargetChangedWarnSeconds;

  void _prunePendingPayoutConfirmations() {
    _pendingPayoutConfirmations.removeWhere(
      (String _, int issuedAt) =>
          nowUnix < issuedAt ||
          (nowUnix - issuedAt) > payoutConfirmationTtlSeconds,
    );
  }

  String _pendingConfirmKey(String? merchantPubkey, String targetSha256) =>
      '${merchantPubkey ?? ''}::$targetSha256';

  bool _tryConsumePendingPayoutConfirmation(
    String? merchantPubkey,
    String targetSha256,
    String? confirmedTargetSha256,
  ) {
    _prunePendingPayoutConfirmations();
    if (confirmedTargetSha256 == null) return false;
    final String provided = confirmedTargetSha256.trim();
    if (!_hex64Pattern.hasMatch(provided)) return false;
    if (!_constantTimeEquals(provided, targetSha256)) return false;
    final String key = _pendingConfirmKey(merchantPubkey, targetSha256);
    final int? issuedAt = _pendingPayoutConfirmations[key];
    if (issuedAt == null ||
        nowUnix < issuedAt ||
        (nowUnix - issuedAt) > payoutConfirmationTtlSeconds) {
      _pendingPayoutConfirmations.remove(key);
      return false;
    }
    _pendingPayoutConfirmations.remove(key);
    return true;
  }

  void _issuePendingPayoutConfirmation(
    String? merchantPubkey,
    String targetSha256,
  ) {
    _prunePendingPayoutConfirmations();
    final String key = _pendingConfirmKey(merchantPubkey, targetSha256);
    _pendingPayoutConfirmations.remove(key);
    while (_pendingPayoutConfirmations.length >= maxPendingPayoutConfirmations) {
      _pendingPayoutConfirmations.remove(_pendingPayoutConfirmations.keys.first);
    }
    _pendingPayoutConfirmations[key] = nowUnix;
  }

  static int? _maxOptInt(int? a, int? b) {
    if (a == null) return b;
    if (b == null) return a;
    return a >= b ? a : b;
  }

  /// Evaluates the 9-row customer-side persistent `last_seen_target` 72h anti-swap
  /// state machine (`ARCH-P4S6-001` §2.4, `SEC-P4S6-SPEC-04`).
  ///
  /// Returns `(error, wasSwapConfirmed)`. When `error == null`, payment may proceed and
  /// [_commitMerchantPayoutPinAfterSuccess] MUST be called ONLY after debit succeeds!
  ({WalletOperationResult? error, bool wasSwapConfirmed})
      _verifyMerchantPayoutPinBeforeSpend({
    required String? merchantPubkey,
    required ClassifiedPayoutTarget classified,
    required int? relayPayoutTargetUpdatedAtUnix,
    required String? confirmedTargetSha256,
    required String traceId,
  }) {
    if (merchantPubkey != null && !_hex64Pattern.hasMatch(merchantPubkey)) {
      return (
        error: WalletOperationResult(
          success: false,
          errorCode: 'PROFILE_METADATA_INVALID',
          message: 'Recipient identity key is invalid.',
          traceId: traceId,
        ),
        wasSwapConfirmed: false,
      );
    }

    final String digest = classified.targetSha256;
    WalletOperationResult blockWithChallenge() {
      _issuePendingPayoutConfirmation(merchantPubkey, digest);
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_PAYOUT_TARGET_RECENTLY_CHANGED',
        pendingConfirmTargetSha256: digest,
        message:
            'This recipient\'s payment address changed within the last 72 hours. Verify directly with them before paying.',
        traceId: traceId,
      );
    }

    // Ephemeral mainnet BOLT11 OR no merchantPubkey: check relay 72h window, NEVER touch merchant_payout_pins!
    if (classified.isEphemeralBolt11 || merchantPubkey == null) {
      if (relayPayoutTargetUpdatedAtUnix != null &&
          _isWithin72hOrFuture(relayPayoutTargetUpdatedAtUnix)) {
        final bool confirmed = _tryConsumePendingPayoutConfirmation(
          merchantPubkey,
          digest,
          confirmedTargetSha256,
        );
        if (!confirmed) {
          return (error: blockWithChallenge(), wasSwapConfirmed: false);
        }
      }
      return (error: null, wasSwapConfirmed: false);
    }

    final _MerchantPayoutPinRecord? existing = _merchantPayoutPins[merchantPubkey];
    // Rows 1–3: First sighting
    if (existing == null) {
      if (relayPayoutTargetUpdatedAtUnix != null &&
          _isWithin72hOrFuture(relayPayoutTargetUpdatedAtUnix)) {
        final bool confirmed = _tryConsumePendingPayoutConfirmation(
          merchantPubkey,
          digest,
          confirmedTargetSha256,
        );
        if (!confirmed) {
          return (error: blockWithChallenge(), wasSwapConfirmed: false);
        }
      }
      return (error: null, wasSwapConfirmed: false);
    }

    // Rows 4–6: Existing record with SAME target_sha256
    if (_constantTimeEquals(existing.targetSha256, digest)) {
      final int? effectiveChanged = _maxOptInt(
        existing.lastChangedUnix,
        relayPayoutTargetUpdatedAtUnix,
      );
      if (effectiveChanged != null && _isWithin72hOrFuture(effectiveChanged)) {
        final bool confirmed = _tryConsumePendingPayoutConfirmation(
          merchantPubkey,
          digest,
          confirmedTargetSha256,
        );
        if (!confirmed) {
          return (error: blockWithChallenge(), wasSwapConfirmed: false);
        }
      }
      return (error: null, wasSwapConfirmed: false);
    }

    // Rows 7–8: Existing record with DIFFERENT target_sha256 (SWAP DETECTED!)
    final bool confirmed = _tryConsumePendingPayoutConfirmation(
      merchantPubkey,
      digest,
      confirmedTargetSha256,
    );
    if (!confirmed) {
      return (error: blockWithChallenge(), wasSwapConfirmed: false);
    }
    return (error: null, wasSwapConfirmed: true);
  }

  /// Commits customer-side merchant payout pin ONLY after payment/zap debit succeeds.
  /// Ephemeral BOLT11 invoices NEVER overwrite merchant pins (`SEC-P4S6-SPEC-04`).
  void _commitMerchantPayoutPinAfterSuccess({
    required String? merchantPubkey,
    required ClassifiedPayoutTarget classified,
    required bool wasSwapConfirmed,
    required int? relayPayoutTargetUpdatedAtUnix,
  }) {
    if (merchantPubkey == null || classified.isEphemeralBolt11) {
      return;
    }
    final _MerchantPayoutPinRecord? existing = _merchantPayoutPins[merchantPubkey];
    if (existing == null) {
      _merchantPayoutPins[merchantPubkey] = _MerchantPayoutPinRecord(
        merchantPubkeyHex64: merchantPubkey,
        targetSha256: classified.targetSha256,
        firstSeenUnix: nowUnix,
        lastSeenUnix: nowUnix,
        lastChangedUnix: relayPayoutTargetUpdatedAtUnix,
      );
      return;
    }
    if (wasSwapConfirmed ||
        !_constantTimeEquals(existing.targetSha256, classified.targetSha256)) {
      _merchantPayoutPins[merchantPubkey] = _MerchantPayoutPinRecord(
        merchantPubkeyHex64: merchantPubkey,
        targetSha256: classified.targetSha256,
        firstSeenUnix: existing.firstSeenUnix,
        lastSeenUnix: nowUnix,
        lastChangedUnix: nowUnix,
      );
      return;
    }
    _merchantPayoutPins[merchantPubkey] = _MerchantPayoutPinRecord(
      merchantPubkeyHex64: merchantPubkey,
      targetSha256: existing.targetSha256,
      firstSeenUnix: existing.firstSeenUnix,
      lastSeenUnix: nowUnix,
      lastChangedUnix:
          _maxOptInt(existing.lastChangedUnix, relayPayoutTargetUpdatedAtUnix),
    );
  }

  /// Test helper allowing deterministic injection of incoming peer DMs (e.g. DM payment requests).
  void injectIncomingDmForTest({
    required String peerPubkey,
    required String body,
    String? peerName,
    String timestampLabel = 'Just now',
  }) {
    final UserProfileModel? known = loadPublicProfile(peerPubkey);
    _privateDms.add(
      PrivateDmMessage(
        id: 'dm_in_${_dmCounter++}',
        peerPubkey: peerPubkey,
        peerName: peerName ?? known?.displayName ?? 'Neighbor',
        body: body,
        timestampLabel: timestampLabel,
        isOutgoing: false,
        protocolLabel: 'Private · End-to-End Encrypted',
        createdAtUnix: nowUnix,
        peerPictureUrl: known?.pictureUrl,
      ),
    );
  }

  /// Test helper allowing deterministic injection of an incoming group message.
  void injectIncomingGroupMessageForTest({
    required String groupId,
    required String senderPubkey,
    required String senderName,
    required String body,
  }) {
    final int idx = _chatGroups.indexWhere((ChatGroupModel g) => g.id == groupId);
    if (idx < 0) return;
    final ChatGroupModel grp = _chatGroups[idx];
    final GroupChatMessageModel msg = GroupChatMessageModel(
      id: 'gmsg_in_${_groupMsgCounter++}',
      groupId: groupId,
      senderPubkey: senderPubkey,
      senderName: senderName,
      senderInitials: _initialsForDisplayName(senderName),
      body: body,
      timestampLabel: formatDmClockTime(nowUnix),
      createdAtUnix: nowUnix,
      isOutgoing: false,
      protocolLabel: grp.kind == ChatGroupKind.privateE2ee
          ? 'Private Group · E2EE'
          : (grp.kind == ChatGroupKind.roleChannel
              ? 'Role Group'
              : 'Community Group'),
    );
    _groupChatMessages
        .putIfAbsent(groupId, () => <GroupChatMessageModel>[])
        .add(msg);
    _chatGroups[idx] = grp.copyWith(
      lastMessagePreview: body,
      lastMessageUnix: nowUnix,
    );
  }

  /// Test helper toggling Board policy `touristCanPostGeneral`.
  void setTouristCanPostGeneralForTest(bool allowed) {
    _touristCanPostGeneral = allowed;
  }

  void _seedDemoTownsquareAndHybridChats() {
    _townsquareReplies['ts_discount_1'] = <TownsquareReplyItem>[
      const TownsquareReplyItem(
        id: 'ts_reply_demo_1',
        rootPostId: 'ts_discount_1',
        authorPubkey: aminaPubkey,
        authorName: 'Amina Otieno',
        authorInitials: 'AO',
        body: 'Picked up mangoes and sukuma wiki this morning — super fresh!',
        timestampLabel: '8m ago',
        createdAtUnix: 1699999820,
      ),
    ];
    _townsquareReplies['ts_note_1'] = <TownsquareReplyItem>[
      const TownsquareReplyItem(
        id: 'ts_reply_demo_2',
        rootPostId: 'ts_note_1',
        authorPubkey: faithPubkey,
        authorName: 'Educator Faith',
        authorInitials: 'EF',
        body: 'So proud of the savings circle mothers completing their paper backups!',
        timestampLabel: '22m ago',
        createdAtUnix: 1699998980,
      ),
    ];
    _townsquareReplies['ts_intl_1'] = <TownsquareReplyItem>[
      const TownsquareReplyItem(
        id: 'ts_reply_demo_3',
        rootPostId: 'ts_intl_1',
        authorPubkey: aminaPubkey,
        authorName: 'Amina O.',
        authorInitials: 'AO',
        body: 'Thank you for sharing the open curriculum guides across hubs!',
        timestampLabel: '10m ago',
        createdAtUnix: 1699999700,
      ),
    ];

    _chatGroups.addAll(<ChatGroupModel>[
      const ChatGroupModel(
        id: 'role_merchants',
        name: 'Merchants',
        kind: ChatGroupKind.roleChannel,
        visibility: ChatGroupVisibility.roleGated,
        description: 'Official coordination channel for verified local shops and cashiers.',
        channelSlug: 'merchants',
        memberPubkeys: <String>[
          defaultPersonalPubkey,
          defaultShopPubkey,
          danielPubkey,
          tailorsPubkey,
        ],
        memberCount: 14,
        isJoined: true,
        canWrite: true,
        lastMessagePreview: 'Saturday market stall setup opens at 08:30.',
        lastMessageUnix: 1699998600,
      ),
      const ChatGroupModel(
        id: 'role_program_mothers',
        name: 'Mothers Program',
        kind: ChatGroupKind.roleChannel,
        visibility: ChatGroupVisibility.roleGated,
        description: 'Official peer savings and family wellness coordination group.',
        channelSlug: 'program-mothers',
        memberPubkeys: <String>[aminaPubkey, faithPubkey],
        memberCount: 28,
        isJoined: true,
        canWrite: true,
        lastMessagePreview: 'Next savings circle rehearsal is Thursday afternoon.',
        lastMessageUnix: 1699996200,
      ),
      const ChatGroupModel(
        id: 'role_board_private',
        name: 'Board',
        kind: ChatGroupKind.roleChannel,
        visibility: ChatGroupVisibility.roleGated,
        description: 'Official community stewards and board administration channel.',
        channelSlug: 'board-private',
        memberPubkeys: <String>[coachJohnPubkey],
        memberCount: 5,
        isJoined: true,
        canWrite: true,
        lastMessagePreview: 'Relay backup verified cleanly for this week.',
        lastMessageUnix: 1699992000,
      ),
      const ChatGroupModel(
        id: 'e2ee_school_parents',
        name: 'School Run Parents',
        kind: ChatGroupKind.privateE2ee,
        visibility: ChatGroupVisibility.inviteOnly,
        description: 'Private encrypted parent carpool and school updates.',
        memberPubkeys: <String>[
          defaultPersonalPubkey,
          aminaPubkey,
          faithPubkey,
        ],
        memberCount: 3,
        creatorPubkey: aminaPubkey,
        isJoined: true,
        canWrite: true,
        lastMessagePreview: 'Walking group leaves Market Square at 07:45.',
        lastMessageUnix: 1699997400,
      ),
      const ChatGroupModel(
        id: 'group-community-football',
        name: 'Weekend Football',
        kind: ChatGroupKind.communityNip29,
        visibility: ChatGroupVisibility.openCommunity,
        description: 'Weekend neighborhood football matches and youth training.',
        channelSlug: 'group-community-football',
        memberPubkeys: <String>[coachJohnPubkey, danielPubkey],
        memberCount: 19,
        creatorPubkey: coachJohnPubkey,
        isJoined: false,
        canWrite: true,
        lastMessagePreview: 'Sunday 4 PM friendly match at the community pitch!',
        lastMessageUnix: 1699995000,
      ),
    ]);

    _groupChatMessages['role_merchants'] = <GroupChatMessageModel>[
      const GroupChatMessageModel(
        id: 'gmsg_seed_merch_1',
        groupId: 'role_merchants',
        senderPubkey: danielPubkey,
        senderName: 'Local Grain Mill',
        senderInitials: 'LG',
        body: 'Saturday market stall setup opens at 08:30.',
        timestampLabel: '09:10',
        createdAtUnix: 1699998600,
        isOutgoing: false,
        protocolLabel: 'Role Group',
      ),
    ];
    _groupChatMessages['e2ee_school_parents'] = <GroupChatMessageModel>[
      const GroupChatMessageModel(
        id: 'gmsg_seed_parents_1',
        groupId: 'e2ee_school_parents',
        senderPubkey: aminaPubkey,
        senderName: 'Amina Otieno',
        senderInitials: 'AO',
        body: 'Walking group leaves Market Square at 07:45.',
        timestampLabel: '08:50',
        createdAtUnix: 1699997400,
        isOutgoing: false,
        protocolLabel: 'Private Group · E2EE',
      ),
    ];
    _groupChatMessages['group-community-football'] = <GroupChatMessageModel>[
      const GroupChatMessageModel(
        id: 'gmsg_seed_football_1',
        groupId: 'group-community-football',
        senderPubkey: coachJohnPubkey,
        senderName: 'Coach John',
        senderInitials: 'CJ',
        body: 'Sunday 4 PM friendly match at the community pitch!',
        timestampLabel: '08:10',
        createdAtUnix: 1699995000,
        isOutgoing: false,
        protocolLabel: 'Community Group',
      ),
    ];
    // Mark seeded demo group messages read by default so initial unread badge == 0 until new incoming messages arrive.
    _readChatMessageIds.addAll(const <String>[
      'gmsg_seed_merch_1',
      'gmsg_seed_parents_1',
      'gmsg_seed_football_1',
    ]);
  }

  static String _initialsForDisplayName(String displayName) {
    final List<String> parts = displayName
        .trim()
        .split(RegExp(r'\s+'))
        .where((String p) => p.isNotEmpty)
        .toList();
    if (parts.isEmpty) return 'CM';
    if (parts.length == 1) {
      final String word = parts.first;
      return word.length >= 2
          ? word.substring(0, 2).toUpperCase()
          : word.toUpperCase();
    }
    return '${parts.first[0]}${parts[1][0]}'.toUpperCase();
  }

  String _nextTrace(String prefix) => 'fake-$prefix-${_traceCounter++}';

  static final RegExp _handlePattern = RegExp(r'^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$');
  static final RegExp _bidiOrControlPattern = RegExp(
    r'[\u202A-\u202E\u2066-\u2069\u200B-\u200F\u061C\u2060\uFEFF\u00AD\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]',
  );
  static const Set<String> _reservedHandles = <String>{
    'admin',
    'root',
    'support',
    'postmaster',
    'steward',
    'system',
    'nostr',
    'wallet',
  };
  static const Set<String> _validReportCategories = <String>{
    'spam',
    'scam_or_phishing',
    'harassment',
    'csam_or_illegal',
    'impersonation',
  };

  static bool _containsHtmlOrBidiViolation(String input) {
    final String lower = input.toLowerCase();
    return input.contains('<') ||
        input.contains('>') ||
        lower.contains('javascript:') ||
        lower.contains('data:text/html') ||
        _bidiOrControlPattern.hasMatch(input);
  }

  static const List<String> _defaultPublicRelays = <String>[
    'wss://relay.damus.io',
    'wss://nos.lol',
  ];

  static const List<UserProfileModel> _seedPeerProfiles = <UserProfileModel>[
    UserProfileModel(
      pubkey: aminaPubkey,
      isShopProfile: false,
      displayName: 'Amina O.',
      handle: 'amina',
      lud16: 'amina@getkijiji.com',
      lud16State: Lud16States.activeSparkBound,
      addressRailMode: 'MOCKUP_FALLBACK_DOMAIN',
      nip05: 'amina@getkijiji.com',
      about:
          'Organizing Saturday backup rehearsals and household sats savings circles for local mothers.',
      pictureAssetPath: 'assets/stickers/welcome_village.png',
      bannerColorHex: 0xFF33251F,
      neighborhoodLabel: 'North Market District',
      roleBadge: 'Savings Circle Lead',
    ),
    UserProfileModel(
      pubkey: coachJohnPubkey,
      isShopProfile: false,
      displayName: 'Coach John',
      handle: 'coachjohn',
      lud16: 'coachjohn@getkijiji.com',
      lud16State: Lud16States.activeSparkBound,
      addressRailMode: 'MOCKUP_FALLBACK_DOMAIN',
      nip05: 'coachjohn@getkijiji.com',
      about:
          'Youth football coach, Bitcoin educator, and community steward helping stalls accept Bitcoin.',
      pictureAssetPath: 'assets/stickers/classroom_empty.png',
      bannerColorHex: 0xFF33251F,
      neighborhoodLabel: 'Community Youth Field',
      roleBadge: 'Community Steward',
      authoritativeRole: 'community_steward',
      isCommunitySteward: true,
    ),
    UserProfileModel(
      pubkey: danielPubkey,
      isShopProfile: true,
      displayName: 'Daniel M. · Local Grain Mill',
      handle: 'grainmill',
      lud16: 'grainmill@getkijiji.com',
      lud16State: Lud16States.activeSparkBound,
      addressRailMode: 'MOCKUP_FALLBACK_DOMAIN',
      nip05: 'grainmill@getkijiji.com',
      about:
          'Stone-ground organic maize flour (unga), beans, and millet with instant Bitcoin checkout.',
      pictureAssetPath: 'assets/illustrations/market_stall.png',
      bannerColorHex: 0xFFF9C53D,
      bannerAssetPath: 'assets/illustrations/market_stall.png',
      neighborhoodLabel: 'Market Square Road',
      roleBadge: 'Verified Merchant',
      authoritativeRole: 'verified_merchant',
      isVerifiedMerchant: true,
    ),
    UserProfileModel(
      pubkey: tailorsPubkey,
      isShopProfile: true,
      displayName: 'Community Tailors Collective',
      handle: 'tailors',
      lud16: 'tailors@getkijiji.com',
      lud16State: Lud16States.activeSparkBound,
      addressRailMode: 'MOCKUP_FALLBACK_DOMAIN',
      nip05: 'tailors@getkijiji.com',
      about:
          'Handwoven baby carrier wraps, school uniforms, and local repairs paid in sats.',
      pictureAssetPath: 'assets/illustrations/classroom_savings.jpg',
      bannerColorHex: 0xFFF9C53D,
      bannerAssetPath: 'assets/illustrations/classroom_savings.jpg',
      neighborhoodLabel: 'Craft Annex',
      roleBadge: 'Verified Merchant',
      authoritativeRole: 'verified_merchant',
      isVerifiedMerchant: true,
    ),
    UserProfileModel(
      pubkey: faithPubkey,
      isShopProfile: false,
      displayName: 'Educator Faith',
      handle: 'faith',
      lud16: 'faith@getkijiji.com',
      lud16State: Lud16States.activeSparkBound,
      addressRailMode: 'MOCKUP_FALLBACK_DOMAIN',
      nip05: 'faith@getkijiji.com',
      about:
          'Authoring offline Swahili & English Bitcoin self-custody audio guides for local families.',
      pictureAssetPath: 'assets/illustrations/classroom_savings.jpg',
      bannerColorHex: 0xFF33251F,
      neighborhoodLabel: 'Community Library Hub',
      roleBadge: 'Classroom Educator',
    ),
  ];

  static const List<WalletContactItem> _defaultWalletContacts =
      <WalletContactItem>[
    WalletContactItem(
      id: 'contact_1',
      pubkey: defaultShopPubkey,
      displayName: 'Mama Grace Fresh Produce',
      roleBadge: 'Verified Merchant',
      lud16: 'mamagrace@getkijiji.com',
      neighborhoodLabel: 'Community Center · Stall #4',
    ),
    WalletContactItem(
      id: 'contact_2',
      pubkey: aminaPubkey,
      displayName: 'Amina O.',
      roleBadge: 'Savings Circle Lead',
      lud16: 'amina@getkijiji.com',
      neighborhoodLabel: 'North Market District',
    ),
    WalletContactItem(
      id: 'contact_3',
      pubkey: coachJohnPubkey,
      displayName: 'Coach John',
      roleBadge: 'Community Steward',
      lud16: 'coachjohn@getkijiji.com',
      neighborhoodLabel: 'Community Youth Field',
    ),
    WalletContactItem(
      id: 'contact_4',
      pubkey: danielPubkey,
      displayName: 'Daniel M. · Local Grain Mill',
      roleBadge: 'Verified Merchant',
      lud16: 'grainmill@getkijiji.com',
      neighborhoodLabel: 'Market Square Road',
    ),
  ];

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
      id: 'ts_announce_1',
      kind: TownsquarePostKind.announcement,
      authorName: 'Community Stewards',
      authorInitials: 'CS',
      authorPubkey: coachJohnPubkey,
      timestampLabel: '1h ago',
      body:
          'Official notice: Saturday Market opens at 09:00 at Town Square. Bring your paper backup checklist for free onboarding support. #community',
      repliesCount: 2,
      repostsCount: 9,
      zapsSats: 640,
      isPinned: true,
      isAnnouncement: true,
      createdAtUnix: 1699996700,
      channelScope: 'announcements',
    ),
    TownsquarePostItem(
      id: 'ts_discount_1',
      kind: TownsquarePostKind.discount,
      authorName: 'Mama Grace',
      authorInitials: 'MG',
      authorPubkey: defaultShopPubkey,
      authorSlot: ProfileSlot.shop,
      timestampLabel: '12m ago',
      body:
          'Fresh sukuma wiki, mangoes, and unga bundles ready at Community Center stall #4. Pay with Bitcoin sats before 5 PM. #produce',
      repliesCount: 4,
      repostsCount: 7,
      zapsSats: 420,
      discountBadge: '15% OFF · SATS',
      discountCtaLabel: 'View Deal',
      linkedListingId: 'lst_seed_produce_1',
      discountExpiresAtUnix: 1700086700,
      createdAtUnix: 1699999580,
      channelScope: 'discounts',
    ),
    TownsquarePostItem(
      id: 'ts_note_1',
      kind: TownsquarePostKind.note,
      authorName: 'Amina Otieno',
      authorInitials: 'AO',
      authorPubkey: aminaPubkey,
      timestampLabel: '45m ago',
      body:
          'Rain cleared over Market Square just in time for the afternoon #savings circle. Three new mothers verified their 12-word backups today.',
      repliesCount: 9,
      repostsCount: 5,
      zapsSats: 1250,
      hasPhoto: true,
      photoAssetPath: 'assets/illustrations/market_stall.png',
      createdAtUnix: 1699997600,
    ),
    TownsquarePostItem(
      id: 'ts_event_1',
      kind: TownsquarePostKind.event,
      authorName: 'Community Stewards',
      authorInitials: 'CS',
      authorPubkey: coachJohnPubkey,
      timestampLabel: '2h ago',
      body:
          'Weekly circular market with live POS onboarding, fresh produce stalls, and offline classroom audio sync.',
      repliesCount: 6,
      repostsCount: 11,
      zapsSats: 840,
      eventDayBadge: 'SAT 14',
      eventTitle: 'Saturday Market · Town Square',
      eventMeta: '10:00 · Saturday Market · Town Square',
      eventStartUnix: 1700128800,
      eventLocationLabel: 'Town Square · Community Center',
      rsvpGoingCount: 8,
      createdAtUnix: 1699993100,
    ),
    TownsquarePostItem(
      id: 'ts_article_1',
      kind: TownsquarePostKind.article,
      authorName: 'Educator Faith',
      authorInitials: 'EF',
      authorPubkey: faithPubkey,
      timestampLabel: '5h ago',
      body:
          'Practical tips for setting aside small daily sats from household shopping without needing a bank branch.',
      repliesCount: 12,
      repostsCount: 18,
      zapsSats: 2100,
      articleMeta: 'ARTICLE · 4 MIN READ',
      articleHeadline: 'Weekly Sats Savings for Local Families',
      photoAssetPath: 'assets/illustrations/classroom_savings.jpg',
      createdAtUnix: 1699982300,
    ),
  ];

  static const List<TownsquarePostItem> _defaultInternationalFeed =
      <TownsquarePostItem>[
    TownsquarePostItem(
      id: 'ts_intl_1',
      kind: TownsquarePostKind.note,
      authorName: 'Circular Economies Network',
      authorInitials: 'CE',
      authorPubkey: coachJohnPubkey,
      timestampLabel: '18m ago',
      body:
          'Greeting #bitcoin circular economy builders from Nairobi, Kampala, Dakar, and Karachi sharing open-source classroom guides worldwide: https://circular-economies.org/guides/handbook.jpg',
      repliesCount: 14,
      repostsCount: 22,
      zapsSats: 5400,
      isInternational: true,
      externalMediaUrls: <String>[
        'https://circular-economies.org/guides/handbook.jpg',
      ],
      createdAtUnix: 1699999220,
    ),
    TownsquarePostItem(
      id: 'ts_intl_2',
      kind: TownsquarePostKind.article,
      authorName: 'Amina O.',
      authorInitials: 'AO',
      authorPubkey: aminaPubkey,
      timestampLabel: '3h ago',
      body:
          'Swahili, French, and Urdu audio lessons for self-custody backup rehearsals are now mirrored across community hubs.',
      repliesCount: 18,
      repostsCount: 45,
      zapsSats: 9200,
      articleMeta: 'ARTICLE · 6 MIN READ',
      articleHeadline: 'Offline-First Audio Curriculum Across 4 Languages',
      photoAssetPath: 'assets/illustrations/classroom_savings.jpg',
      isInternational: true,
      createdAtUnix: 1699989500,
    ),
    TownsquarePostItem(
      id: 'ts_intl_3',
      kind: TownsquarePostKind.note,
      authorName: 'Open Bitcoin Educators',
      authorInitials: 'OB',
      authorPubkey: faithPubkey,
      timestampLabel: '3d ago',
      body:
          'Last week circular market coordinators compared solar POS battery life across rural stalls in East Africa.',
      repliesCount: 5,
      repostsCount: 9,
      zapsSats: 1800,
      isInternational: true,
      createdAtUnix: 1699740000,
    ),
  ];

  static const List<MarketProductItem> _defaultMarketProducts =
      <MarketProductItem>[
    MarketProductItem(
      id: 'prod_1',
      listingId: 'lst_seed_produce_1',
      name: 'Fresh Produce Basket (Sukuma & Mangoes)',
      description:
          'Morning harvest from local greenhouse, ripe and ready for pickup at Stall #4.',
      merchantName: 'Mama Grace',
      merchantPubkey: defaultShopPubkey,
      priceSats: 2500,
      priceAmountStr: '250',
      currency: 'KES',
      category: 'Food & Groceries',
      discountTag: '15% OFF · SATS',
      tags: <String>['fresh', 'produce', 'mangoes'],
      stockMode: MarketStockMode.inStock,
      fulfillmentMode: MarketFulfillmentMode.pickupOrDelivery,
      paymentPreference: MarketPaymentPreference.instantBitcoin,
      status: MarketListingStatus.available,
      pickupArea: 'Community Center · Stall #4',
      authorSlot: ProfileSlot.shop,
      isVerifiedMerchant: true,
      isVerifiedMerchantDiscount: true,
    ),
    MarketProductItem(
      id: 'prod_2',
      listingId: 'lst_seed_unga_2',
      name: 'Organic Maize Flour (2 kg Unga)',
      description:
          'Freshly stone-ground organic maize flour milled daily on Market Square Road.',
      merchantName: 'Local Grain Mill',
      merchantPubkey: danielPubkey,
      priceSats: 1800,
      priceAmountStr: '180',
      currency: 'KES',
      category: 'Food & Groceries',
      tags: <String>['unga', 'organic', 'grain'],
      stockMode: MarketStockMode.inStock,
      fulfillmentMode: MarketFulfillmentMode.pickup,
      paymentPreference: MarketPaymentPreference.instantBitcoin,
      status: MarketListingStatus.available,
      pickupArea: 'Market Square Road',
      authorSlot: ProfileSlot.shop,
      isVerifiedMerchant: true,
    ),
    MarketProductItem(
      id: 'prod_3',
      listingId: 'lst_seed_wrap_3',
      name: 'Handwoven Baby Carrier Wrap',
      description:
          'Soft breathable cotton carrier stitched locally by Community Tailors Collective.',
      merchantName: 'Community Tailors Collective',
      merchantPubkey: tailorsPubkey,
      priceSats: 12000,
      priceAmountStr: '1200',
      currency: 'KES',
      category: 'Crafts',
      discountTag: '10% OFF · SATS',
      tags: <String>['handmade', 'baby', 'cotton'],
      stockMode: MarketStockMode.singleItem,
      fulfillmentMode: MarketFulfillmentMode.pickupOrDelivery,
      paymentPreference: MarketPaymentPreference.both,
      status: MarketListingStatus.available,
      pickupArea: 'Craft Annex',
      authorSlot: ProfileSlot.shop,
      isVerifiedMerchant: true,
      isVerifiedMerchantDiscount: true,
    ),
  ];

  static const List<String> _allMemberRolesExcludingTourist = <String>[
    'probation_member',
    'neighbor',
    'program_member',
    'verified_merchant',
    'shop_manager',
    'cashier_pos',
    'educator',
    'moderator',
    'board_admin',
    'owner',
  ];

  static const List<String> _allRolesIncludingTourist = <String>[
    'tourist',
    'probation_member',
    'neighbor',
    'program_member',
    'verified_merchant',
    'shop_manager',
    'cashier_pos',
    'educator',
    'moderator',
    'board_admin',
    'owner',
  ];

  static const List<ClassroomCourseModel> _defaultClassroomCourses =
      <ClassroomCourseModel>[
    ClassroomCourseModel(
      id: 'course_bitcoin_basics',
      title: 'Bitcoin & Lightning Basics',
      description:
          'Self-custody fundamentals, 12-word paper backup habits, instant merchant QR payments, and household sats savings.',
      coverAssetPath: 'assets/illustrations/classroom_savings.jpg',
      allowedRoles: _allMemberRolesExcludingTourist,
      provenanceMode: CourseProvenanceMode.local,
      originCommunity: 'Local Hub',
      educatorPubkeys: <String>[faithPubkey, coachJohnPubkey],
      savedOffline: true,
      rewardSats: 500,
      rewardMaxSpots: 20,
      rewardSpotsClaimed: 6,
      rewardStatus: ClassroomRewardStatus.none,
      lessons: <ClassroomLessonModel>[
        ClassroomLessonModel(
          id: 'lesson_1',
          courseId: 'course_bitcoin_basics',
          title: 'Lesson 1 · Why Sats Stay Yours',
          summary: 'Self-custody fundamentals for families & household savers.',
          durationLabel: '6 min audio',
          formatLabel: 'Offline Audio + Video + PDF',
          isCompleted: true,
          isDripLocked: false,
          hasAssignment: true,
          audioUrl:
              'https://media.kijiji.example/blossom/1111111111111111111111111111111111111111111111111111111111111111',
          audioDurationLabel: '6 min audio',
          pdfUrl:
              'https://media.kijiji.example/blossom/2222222222222222222222222222222222222222222222222222222222222222',
          pdfTitle: 'Self-Custody Pocket Guide.pdf',
          pdfSizeLabel: '420 KB',
          markdownBody: '''
## Why Self-Custody Matters

Every Bitcoin divides into **100,000,000 satoshis (sats)**. With self-custody, your phone hardware chip holds your keys directly—no bank branch, no third-party freeze, and *instant everyday payments* across Town Square.

https://youtu.be/s4g1XFU8Gto

- Your 12 written recovery words restore your entire balance on a replacement phone.
- Merchants and neighbors settle directly in sats without middlemen.

> Key Takeaway: When you verify your 12 recovery words on paper, only you control your family savings even if your phone is lost or replaced.
''',
          quiz: ClassroomQuizModel(
            quizId: 'quiz_lesson_1',
            passThresholdPct: 50,
            questions: <ClassroomQuizQuestionModel>[
              ClassroomQuizQuestionModel(
                id: 'q1',
                prompt:
                    'Who controls the signing keys in a self-custody Bitcoin wallet?',
                choices: <ClassroomQuizChoiceModel>[
                  ClassroomQuizChoiceModel(
                    id: 'a',
                    text:
                        'Only you, via your device hardware chip & 12 written words',
                  ),
                  ClassroomQuizChoiceModel(
                    id: 'b',
                    text: 'A remote bank manager who approves each purchase',
                  ),
                  ClassroomQuizChoiceModel(
                    id: 'c',
                    text: 'Anyone connected to the same Wi-Fi hotspot',
                  ),
                ],
                correctChoiceId: 'a',
                explanation:
                    'Self-custody means your hardware-backed keys and paper backup stay exclusively in your hands.',
              ),
              ClassroomQuizQuestionModel(
                id: 'q2',
                prompt: 'How many satoshis (sats) make up one Bitcoin?',
                choices: <ClassroomQuizChoiceModel>[
                  ClassroomQuizChoiceModel(id: 'a', text: '1,000 sats'),
                  ClassroomQuizChoiceModel(id: 'b', text: '100,000,000 sats'),
                ],
                correctChoiceId: 'b',
                explanation:
                    'One Bitcoin divides cleanly into 100 million satoshis for everyday local trade.',
              ),
            ],
          ),
        ),
        ClassroomLessonModel(
          id: 'lesson_2',
          courseId: 'course_bitcoin_basics',
          title: 'Lesson 2 · Guarding Your 12 Words',
          summary: 'Paper backup rehearsal and zero-screenshot safety habits.',
          durationLabel: '8 min audio',
          formatLabel: 'Offline Audio + Quiz',
          isCompleted: true,
          isDripLocked: false,
          hasAssignment: true,
          audioUrl:
              'https://media.kijiji.example/blossom/3333333333333333333333333333333333333333333333333333333333333333',
          audioDurationLabel: '8 min audio',
          pdfUrl:
              'https://media.kijiji.example/blossom/4444444444444444444444444444444444444444444444444444444444444444',
          pdfTitle: '12-Word Paper Backup Checklist.pdf',
          pdfSizeLabel: '310 KB',
          markdownBody: '''
## Zero-Screenshot Paper Backup

Your 12 BIP-39 words can recreate your entire wallet on a new device. Never take a screenshot, never paste them into a chat or website, and never store them in browser storage.

- Write all 12 words in ink on durable paper.
- Store them away from moisture and fire.
- Complete the 3-word rehearsal check before receiving your first sats.

> Key Takeaway: Paper stays offline and immune to cloud photo leaks or compromised browsers.
''',
          quiz: ClassroomQuizModel(
            quizId: 'quiz_lesson_2',
            passThresholdPct: 100,
            questions: <ClassroomQuizQuestionModel>[
              ClassroomQuizQuestionModel(
                id: 'q1',
                prompt: 'Which backup habit keeps your 12 recovery words safest?',
                choices: <ClassroomQuizChoiceModel>[
                  ClassroomQuizChoiceModel(
                    id: 'a',
                    text: 'Taking a quick screenshot for cloud photo sync',
                  ),
                  ClassroomQuizChoiceModel(
                    id: 'b',
                    text: 'Writing them in ink on paper and keeping them offline',
                  ),
                  ClassroomQuizChoiceModel(
                    id: 'c',
                    text: 'Sending them to yourself in a direct message',
                  ),
                ],
                correctChoiceId: 'b',
                explanation:
                    'Offline paper ink storage avoids cloud photo leaks and compromised web browsers.',
              ),
              ClassroomQuizQuestionModel(
                id: 'q2',
                prompt:
                    'Should you ever type your 12 recovery words into a web browser?',
                choices: <ClassroomQuizChoiceModel>[
                  ClassroomQuizChoiceModel(
                    id: 'a',
                    text: 'No — keep wallet recovery strictly on your native phone',
                  ),
                  ClassroomQuizChoiceModel(
                    id: 'b',
                    text: 'Yes — whenever any website asks',
                  ),
                ],
                correctChoiceId: 'a',
                explanation:
                    'Web sessions stay strictly read-only so browser malware can never access your seed.',
              ),
            ],
          ),
        ),
        ClassroomLessonModel(
          id: 'lesson_3',
          courseId: 'course_bitcoin_basics',
          title: 'Lesson 3 · Paying Merchants with Bitcoin',
          summary: 'Instant QR scans, checking sats amounts, and receipts.',
          durationLabel: '7 min audio',
          formatLabel: 'Offline Audio + PDF',
          isCompleted: true,
          isDripLocked: false,
          audioDurationLabel: '7 min audio',
          pdfTitle: 'Merchant QR Receipt Guide.pdf',
          pdfSizeLabel: '280 KB',
          markdownBody: '''
## Checking Sats Before You Tap Pay

When buying produce at the Community Market, scan the merchant POS QR code, verify the **exact sats amount** (not just the fiat estimate), and confirm with your Spend PIN.

> Key Takeaway: If connectivity drops mid-payment, the receipt enters Pending Verification—never pay a second time until reconciled.
''',
          quiz: ClassroomQuizModel(
            quizId: 'quiz_lesson_3',
            passThresholdPct: 100,
            questions: <ClassroomQuizQuestionModel>[
              ClassroomQuizQuestionModel(
                id: 'q1',
                prompt:
                    'What should you do if a payment shows Pending Verification?',
                choices: <ClassroomQuizChoiceModel>[
                  ClassroomQuizChoiceModel(
                    id: 'a',
                    text: 'Immediately send the exact payment a second time',
                  ),
                  ClassroomQuizChoiceModel(
                    id: 'b',
                    text: 'Wait and reconcile first so you never double-pay',
                  ),
                  ClassroomQuizChoiceModel(
                    id: 'c',
                    text: 'Uninstall the app and create a brand-new wallet',
                  ),
                ],
                correctChoiceId: 'b',
                explanation:
                    'Reconciling pending payments first prevents accidental duplicate spends.',
              ),
            ],
          ),
        ),
        ClassroomLessonModel(
          id: 'lesson_4',
          courseId: 'course_bitcoin_basics',
          title: 'Lesson 4 · Household Sats Savings Plan',
          summary: 'Building an emergency household reserve week by week.',
          durationLabel: '10 min audio',
          formatLabel: 'In Progress',
          isCompleted: false,
          isDripLocked: false,
          hasAssignment: true,
          audioUrl:
              'https://media.kijiji.example/blossom/5555555555555555555555555555555555555555555555555555555555555555',
          audioDurationLabel: '10 min audio',
          pdfUrl:
              'https://media.kijiji.example/blossom/6666666666666666666666666666666666666666666666666666666666666666',
          pdfTitle: 'Household Savings Worksheet.pdf',
          pdfSizeLabel: '360 KB',
          markdownBody: '''
## Building a Steady Reserve

Small weekly savings add up steadily across a circular economy. Setting aside even **2,000 sats** each market day builds a resilient family cushion for school fees, medical visits, or stall restocking.

https://youtu.be/s4g1XFU8Gto

- Check prices in sats first when your connection is offline.
- Review your savings goal with your household every Saturday.

> Key Takeaway: Always compare prices in sats first—especially when offline and fiat rates are older than 60 minutes.
''',
          quiz: ClassroomQuizModel(
            quizId: 'quiz_lesson_4',
            passThresholdPct: 100,
            questions: <ClassroomQuizQuestionModel>[
              ClassroomQuizQuestionModel(
                id: 'q1',
                prompt:
                    'When the cached fiat rate is older than 24 hours, how does the app protect you?',
                choices: <ClassroomQuizChoiceModel>[
                  ClassroomQuizChoiceModel(
                    id: 'a',
                    text: 'It guesses a random exchange rate from memory',
                  ),
                  ClassroomQuizChoiceModel(
                    id: 'b',
                    text:
                        'It switches to Sats-Only safety mode and hides stale fiat estimates',
                  ),
                  ClassroomQuizChoiceModel(
                    id: 'c',
                    text: 'It locks your phone until you travel to a city bank',
                  ),
                ],
                correctChoiceId: 'b',
                explanation:
                    'Sats-Only suppression after 24 hours protects families from mispricing goods using outdated fiat rates.',
              ),
            ],
          ),
        ),
        ClassroomLessonModel(
          id: 'lesson_5',
          courseId: 'course_bitcoin_basics',
          title: 'Lesson 5 · Merchant Till & Staff Delegation',
          summary: 'Setting cashier-only permissions without exposing seeds.',
          durationLabel: '9 min audio',
          formatLabel: 'Week 2 Drip',
          isCompleted: false,
          isDripLocked: true,
          dripUnlockDaysRemaining: 5,
          markdownBody: '''
## Receive-Only Cashier Permissions

Receive-Only Cashier delegation lets shop staff create POS invoices without ever holding spend keys or editing your payout address. Owners can revoke any staff device in one tap.
''',
          quiz: ClassroomQuizModel(
            quizId: 'quiz_lesson_5',
            passThresholdPct: 100,
            questions: <ClassroomQuizQuestionModel>[
              ClassroomQuizQuestionModel(
                id: 'q1',
                prompt:
                    'Can a Receive-Only Cashier spend funds from the shop wallet?',
                choices: <ClassroomQuizChoiceModel>[
                  ClassroomQuizChoiceModel(
                    id: 'a',
                    text:
                        'No — cashiers can only generate POS receive invoices',
                  ),
                  ClassroomQuizChoiceModel(
                    id: 'b',
                    text: 'Yes — any paired cashier shares the owner seed phrase',
                  ),
                ],
                correctChoiceId: 'a',
                explanation:
                    'Receive-Only Cashier permissions keep shop spending keys strictly with the owner, with instant revocation.',
              ),
            ],
          ),
        ),
      ],
    ),
    ClassroomCourseModel(
      id: 'course_community_tour',
      title: 'Community Tour: Explore Local Spots',
      description:
          'A welcoming visitor guide to local landmarks, popular Bitcoin-accepting food stalls, and neighborhood feast days.',
      coverAssetPath: 'assets/stickers/welcome_village.png',
      allowedRoles: _allRolesIncludingTourist,
      provenanceMode: CourseProvenanceMode.local,
      originCommunity: 'Local Hub',
      educatorPubkeys: <String>[coachJohnPubkey],
      savedOffline: false,
      rewardSats: 500,
      rewardMaxSpots: 25,
      rewardSpotsClaimed: 4,
      rewardStatus: ClassroomRewardStatus.none,
      lessons: <ClassroomLessonModel>[
        ClassroomLessonModel(
          id: 'tour_lesson_1',
          courseId: 'course_community_tour',
          title: 'Welcome & Local Landmarks',
          summary:
              'Coarse neighborhood highlights, walking routes, and greeting customs.',
          durationLabel: '4 min audio',
          formatLabel: 'Video + Audio + Quiz',
          isCompleted: false,
          isDripLocked: false,
          hasAssignment: true,
          audioUrl:
              'https://media.kijiji.example/blossom/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          audioDurationLabel: '4 min audio',
          pdfUrl:
              'https://media.kijiji.example/blossom/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
          pdfTitle: 'Visitor Walking Highlights.pdf',
          pdfSizeLabel: '290 KB',
          markdownBody: '''
## Welcome to Local Hub

Explore our neighborhood circular economy at your own pace. Every landmark below uses **coarse neighborhood names**—your phone's GPS is never tracked.

https://youtu.be/Gc2en3nHxA4

- **Town Square**: Morning fresh fruit, herbs, and handwoven baskets.
- **Craft Annex**: Local tailors, woodworkers, and solar repair workshops.

> Key Takeaway: Visitors can browse verified shops on the Market map and pay directly in Bitcoin sats with zero sign-up barriers.
''',
          quiz: ClassroomQuizModel(
            quizId: 'quiz_tour_1',
            passThresholdPct: 100,
            questions: <ClassroomQuizQuestionModel>[
              ClassroomQuizQuestionModel(
                id: 'q1',
                prompt:
                    'Does the Community Tour map ever request your phone GPS?',
                choices: <ClassroomQuizChoiceModel>[
                  ClassroomQuizChoiceModel(
                    id: 'a',
                    text: 'No — it uses coarse neighborhood landmarks only',
                  ),
                  ClassroomQuizChoiceModel(
                    id: 'b',
                    text: 'Yes — live background GPS is mandatory',
                  ),
                ],
                correctChoiceId: 'a',
                explanation:
                    'Zero-GPS design protects both residents and visitors at all times.',
              ),
              ClassroomQuizQuestionModel(
                id: 'q2',
                prompt: 'Where do morning fresh produce stalls gather?',
                choices: <ClassroomQuizChoiceModel>[
                  ClassroomQuizChoiceModel(id: 'a', text: 'Town Square'),
                  ClassroomQuizChoiceModel(id: 'b', text: 'Airport runway'),
                ],
                correctChoiceId: 'a',
                explanation:
                    'Town Square hosts daily fresh produce and neighborhood crafts.',
              ),
            ],
          ),
        ),
        ClassroomLessonModel(
          id: 'tour_lesson_2',
          courseId: 'course_community_tour',
          title: 'Popular Bitcoin Merchants & Local Food',
          summary:
              'Tasting roasted maize, spiced tea, and fresh tropical fruit paid in sats.',
          durationLabel: '5 min audio',
          formatLabel: 'Offline Audio',
          isCompleted: false,
          isDripLocked: false,
          audioDurationLabel: '5 min audio',
          markdownBody: '''
## Local Food & Verified Stalls

Look for the warm **Verified Shop** badge in Market to discover stalls serving grilled dishes, stone-ground flour, and chilled juices.

- Ask the merchant to display their POS invoice QR code.
- Confirm the exact satoshi amount before tapping Pay.

> Key Takeaway: Spending sats at local food stalls keeps value circulating directly inside the neighborhood.
''',
          quiz: ClassroomQuizModel(
            quizId: 'quiz_tour_2',
            passThresholdPct: 100,
            questions: <ClassroomQuizQuestionModel>[
              ClassroomQuizQuestionModel(
                id: 'q1',
                prompt:
                    'How can visitors recognize an approved neighborhood merchant in the app?',
                choices: <ClassroomQuizChoiceModel>[
                  ClassroomQuizChoiceModel(
                    id: 'a',
                    text: 'Look for the Verified Shop badge in Market',
                  ),
                  ClassroomQuizChoiceModel(
                    id: 'b',
                    text: 'Send sats to random links in public chat',
                  ),
                ],
                correctChoiceId: 'a',
                explanation:
                    'Community stewards verify local shops so visitors can pay with confidence.',
              ),
            ],
          ),
        ),
        ClassroomLessonModel(
          id: 'tour_lesson_3',
          courseId: 'course_community_tour',
          title: 'Community Feast Days & Events',
          summary:
              'Seasonal music gatherings, harvest markets, and weekend youth sports.',
          durationLabel: '3 min read',
          formatLabel: 'Offline Guide',
          isCompleted: false,
          isDripLocked: false,
          markdownBody: '''
## Gatherings & Cultural Celebrations

Each month the neighborhood hosts open music evenings, youth football matches, and harvest feasts where everyone—neighbors and visitors alike—is welcome.

> Key Takeaway: Check the 7-day calendar strip on Home for upcoming open community gatherings.
''',
        ),
      ],
    ),
    ClassroomCourseModel(
      id: 'course_merchant_pos',
      title: 'Merchant POS & Countertop Mastery',
      description:
          'Fast countertop Bitcoin checkout, read-only customer display pairing, and receive-only cashier delegation.',
      coverAssetPath: 'assets/illustrations/market_stall.png',
      allowedRoles: <String>[
        'verified_merchant',
        'shop_manager',
        'cashier_pos',
        'educator',
        'board_admin',
        'owner',
      ],
      provenanceMode: CourseProvenanceMode.forkAdapt,
      originCommunity: 'Kijiji Open Curriculum',
      editedByCommunity: 'Local Hub',
      educatorPubkeys: <String>[faithPubkey],
      savedOffline: false,
      rewardSats: 500,
      rewardMaxSpots: 10,
      rewardSpotsClaimed: 10,
      rewardStatus: ClassroomRewardStatus.spotsFilled,
      lessons: <ClassroomLessonModel>[
        ClassroomLessonModel(
          id: 'pos_lesson_1',
          courseId: 'course_merchant_pos',
          title: 'Countertop QR Checkout & Receipts',
          summary:
              'Pricing in local fiat or sats and printing thermal paper receipts.',
          durationLabel: '6 min video',
          formatLabel: 'Offline Video + PDF',
          isCompleted: false,
          isDripLocked: false,
          hasAssignment: true,
          blossomVideoUrl:
              'https://media.kijiji.example/blossom/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
          pdfUrl:
              'https://media.kijiji.example/blossom/dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
          pdfTitle: 'POS Thermal Printer Setup.pdf',
          pdfSizeLabel: '510 KB',
          markdownBody: '''
## Fast Countertop Checkout

Open the shop till from Home, type the customer's total, and show the high-contrast QR screen. Pair an optional Classic Bluetooth thermal printer for instant paper receipts.

> Key Takeaway: Keep your Shop Wallet separate from Personal savings for clean daily bookkeeping.
''',
        ),
        ClassroomLessonModel(
          id: 'pos_lesson_2',
          courseId: 'course_merchant_pos',
          title: 'Receive-Only Cashier Permissions',
          summary:
              'Pairing staff devices safely with one-tap instant revocation.',
          durationLabel: '5 min read',
          formatLabel: 'Offline Guide',
          isCompleted: false,
          isDripLocked: false,
          markdownBody: '''
## Safe Staff Delegation

Issue a 5-minute pairing code from Settings -> My Shop so staff can receive payments without ever accessing spend keys or changing your payout address.

> Key Takeaway: Revoking a cashier device immediately pauses delegated offers and requires zero seed rotation.
''',
        ),
      ],
    ),
    ClassroomCourseModel(
      id: 'course_program_savings',
      title: 'Program Mothers Savings Circle',
      description:
          'Dedicated cohort curriculum for household reserve planning, peer accountability, and seasonal family goals.',
      coverAssetPath: 'assets/stickers/classroom_empty.png',
      allowedRoles: <String>[
        'program_member',
        'educator',
        'board_admin',
        'owner',
      ],
      provenanceMode: CourseProvenanceMode.local,
      originCommunity: 'Local Hub',
      educatorPubkeys: <String>[faithPubkey],
      savedOffline: false,
      rewardSats: 500,
      rewardMaxSpots: 15,
      rewardSpotsClaimed: 3,
      rewardStatus: ClassroomRewardStatus.none,
      lessons: <ClassroomLessonModel>[
        ClassroomLessonModel(
          id: 'prog_lesson_1',
          courseId: 'course_program_savings',
          title: 'Cohort Savings Circle Foundations',
          summary:
              'Setting transparent family goals with private educator support.',
          durationLabel: '7 min audio',
          formatLabel: 'Cohort Audio',
          isCompleted: false,
          isDripLocked: false,
          hasAssignment: true,
          audioDurationLabel: '7 min audio',
          markdownBody: '''
## Cohort Foundations

This private cohort track guides participating mothers through regular satoshi savings check-ins while keeping personal balances strictly private on each member's device.

> Key Takeaway: Your cohort educator sees only your lesson progress—never your wallet balance.
''',
        ),
        ClassroomLessonModel(
          id: 'prog_lesson_2',
          courseId: 'course_program_savings',
          title: 'Planning Seasonal Family Reserves',
          summary: 'Preparing ahead for school terms and harvest cycles.',
          durationLabel: '6 min read',
          formatLabel: 'Cohort Guide',
          isCompleted: false,
          isDripLocked: false,
          markdownBody: '''
## Planning Ahead

Break larger yearly expenses into calm weekly milestones and keep your written 12-word recovery backup checked each quarter.
''',
        ),
      ],
    ),
  ];

  @override
  WebAuthMode get webAuthMode => _webGuard.authMode;

  @override
  bool get isLiveNetworkEnabled => _syncStatus.isLiveNetworkEnabled;

  @override
  bool get isLiveCommunityMode => _isLiveCommunityMode;

  @override
  String get activeShopPubkey => defaultShopPubkey;

  @override
  String get platformLnurlDomain => _platformLnurlDomain;

  @override
  String? get optionalCommunityAliasDomain {
    final CommunitySummaryModel activeComm = loadActiveCommunity();
    final String domain = activeComm.lnurlDomain.trim().toLowerCase();
    if (domain.isEmpty ||
        domain == _platformLnurlDomain.trim().toLowerCase() ||
        activeComm.isMockupFallbackDomain ||
        !AppRuntimeFacade.isValidPublicFqdn(domain)) {
      return null;
    }
    return domain;
  }

  @override
  ProfileSlot get activeWalletSlot =>
      _hasShopVault ? _activeWalletSlot : ProfileSlot.personal;

  @override
  bool get hasShopVault => _hasShopVault;

  @override
  WalletBackupState get shopBackupState => walletBackupState;

  @override
  UserProfileModel? get shopProfile => _hasShopVault ? _shopProfile : null;

  @override
  List<WalletActivityItem> get shopActivities =>
      loadWalletActivitiesForSlot(ProfileSlot.shop);

  @override
  List<RateHistoryPoint> get rateHistory =>
      List<RateHistoryPoint>.unmodifiable(_rateHistory);

  @override
  String? get preferredCurrencyOverride => _preferredCurrencyOverride;

  @override
  bool get fiatDisplaySuppressedByUser =>
      _preferredCurrencyOverride?.toUpperCase() == 'SATS_ONLY';

  @override
  int get quickZapDefaultSats => _quickZapDefaultSats;

  @override
  String? get fallbackNotice => _fallbackNotice;

  @override
  void clearFallbackNotice() {
    _fallbackNotice = null;
  }

  String _effectiveFiatCurrency(CommunitySummaryModel activeComm) {
    final String? override = _preferredCurrencyOverride?.trim().toUpperCase();
    if (override != null &&
        override.isNotEmpty &&
        override != 'SATS_ONLY' &&
        allowedFiatPreferences.contains(override)) {
      return override;
    }
    return activeComm.localCurrency.trim().isEmpty
        ? 'KES'
        : activeComm.localCurrency.trim().toUpperCase();
  }

  @override
  int? get rateDeltaBps {
    if (fiatDisplaySuppressedByUser) return null;
    final RateFreshnessBand band = classifyRateFreshness(
      fetchedAtUnix: rateFetchedAtUnix,
      nowUnix: nowUnix,
    );
    if (band == RateFreshnessBand.suppressedSatsOnly24h) return null;
    if (_rateHistory.length < 2) return null;
    final int first = _rateHistory.first.satsPerFiatMajorX100;
    final int last = _rateHistory.last.satsPerFiatMajorX100;
    if (first <= 0 || last <= 0) return null;
    return ((first - last) * 10000) ~/ last;
  }

  bool get _effectiveLiveSparkEnabled =>
      liveSparkEnabledOverride ??
      (_walletBackendMode == 'live_spark_mainnet' ||
          _walletBackendMode == 'live_spark_regtest');

  bool get _effectiveLiveSparkConnected =>
      liveSparkConnectedOverride ?? _effectiveLiveSparkEnabled;

  @override
  bool get hasCustomSparkApiKeyOverride => _hasCustomSparkApiKeyOverride;

  @override
  bool get userExplicitlyManagedSparkApiKey =>
      _userExplicitlyManagedSparkApiKey;

  @override
  bool isPlatformNip05PubliclyExposed({required bool isShop}) =>
      isShop ? _shopPlatformNip05Exposed : _personalPlatformNip05Exposed;

  @override
  HomeSnapshot loadHomeSnapshot() {
    final CommunitySummaryModel activeComm = loadActiveCommunity();
    final String effectiveCurrency = _effectiveFiatCurrency(activeComm);
    final int? deltaBps = rateDeltaBps;
    final List<ClassroomTrackItem> visibleTracks = loadClassroomTracks();
    final bool sparkEnabled = _effectiveLiveSparkEnabled;
    final bool sparkConnected = _effectiveLiveSparkConnected;
    if (_isLiveCommunityMode) {
      return HomeSnapshot(
        communityName: activeComm.name,
        communityShortName: activeComm.shortName,
        cityWeatherCode: activeComm.weatherCode,
        cityTemperatureCelsius: activeComm.cityTemperatureCelsius,
        memberDisplayName: _personalProfile.displayName,
        memberNpubShort: _personalProfile.shortNpub,
        walletBackupState: walletBackupState,
        balanceSats: balanceSats,
        fiatCurrency: effectiveCurrency,
        satsPerFiatMajorX100: satsPerFiatMajorX100,
        rateFetchedAtUnix: rateFetchedAtUnix,
        nowUnix: nowUnix,
        isMerchantOrStaff: isMerchantOrStaff,
        shopName: _shopProfile.displayName,
        shopPubkey: activeShopPubkey,
        nextEventTitle: 'No upcoming events this week',
        latestNewsTitle: 'No community lessons published yet',
        completedLessons: visibleTracks
            .where((ClassroomTrackItem t) => t.isCompleted)
            .length,
        totalLessons: visibleTracks.length,
        activeWalletSlot: activeWalletSlot,
        hasShopVault: _hasShopVault,
        shopBalanceSats: shopBalanceSats,
        platformLnurlDomain: _platformLnurlDomain,
        bitcoinNetwork: _bitcoinNetwork,
        liveSparkEnabled: sparkEnabled,
        liveSparkConnected: sparkConnected,
        walletBackendMode: _walletBackendMode,
        liveLnurlEnabled: _liveLnurlEnabled,
        sparkSyncError: sparkSyncError,
        sparkLnurlDomain: sparkLnurlDomain,
        fiatDisplaySuppressedByUser: fiatDisplaySuppressedByUser,
        balanceDisplayInFiat: _balanceDisplayInFiat,
        preferredCurrencyOverride: _preferredCurrencyOverride,
        quickZapDefaultSats: _quickZapDefaultSats,
        rateHistory: rateHistory,
        rateDeltaBps: deltaBps,
        marketCategories: activeComm.effectiveMarketCategories,
      );
    }
    return HomeSnapshot(
      communityName: communityName,
      communityShortName: communityShortName,
      cityWeatherCode: cityWeatherCode,
      cityTemperatureCelsius: cityTemperatureCelsius,
      memberDisplayName: _personalProfile.displayName,
      memberNpubShort: _personalProfile.shortNpub,
      walletBackupState: walletBackupState,
      balanceSats: balanceSats,
      fiatCurrency: effectiveCurrency,
      satsPerFiatMajorX100: satsPerFiatMajorX100,
      rateFetchedAtUnix: rateFetchedAtUnix,
      nowUnix: nowUnix,
      isMerchantOrStaff: isMerchantOrStaff,
      shopName: shopName,
      shopPubkey: activeShopPubkey,
      nextEventTitle: nextEventTitle,
      latestNewsTitle: latestNewsTitle,
      completedLessons:
          visibleTracks.where((ClassroomTrackItem t) => t.isCompleted).length,
      totalLessons: visibleTracks.length,
      activeWalletSlot: activeWalletSlot,
      hasShopVault: _hasShopVault,
      shopBalanceSats: shopBalanceSats,
      platformLnurlDomain: _platformLnurlDomain,
      bitcoinNetwork: _bitcoinNetwork,
      liveSparkEnabled: sparkEnabled,
      liveSparkConnected: sparkConnected,
      walletBackendMode: _walletBackendMode,
      liveLnurlEnabled: _liveLnurlEnabled,
      sparkSyncError: sparkSyncError,
      sparkLnurlDomain: sparkLnurlDomain,
      fiatDisplaySuppressedByUser: fiatDisplaySuppressedByUser,
      balanceDisplayInFiat: _balanceDisplayInFiat,
      preferredCurrencyOverride: _preferredCurrencyOverride,
      quickZapDefaultSats: _quickZapDefaultSats,
      rateHistory: rateHistory,
      rateDeltaBps: deltaBps,
      marketCategories: activeComm.effectiveMarketCategories,
    );
  }

  @override
  List<DirectoryCard7Fields> loadPublicDirectory() => _isLiveCommunityMode
      ? const <DirectoryCard7Fields>[]
      : const <DirectoryCard7Fields>[
        DirectoryCard7Fields(
          name: 'Kijiji Community',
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
      loadWalletActivitiesForSlot(activeWalletSlot);

  @override
  List<WalletActivityItem> loadWalletActivitiesForSlot(ProfileSlot slot) =>
      slot == ProfileSlot.shop
          ? List<WalletActivityItem>.unmodifiable(_shopActivities)
          : List<WalletActivityItem>.unmodifiable(_activities);

  /// Encodes a deterministic mainnet BOLT11 invoice with a REAL BIP-173 Bech32 polymod checksum
  /// (`SEC-FT2-01` — unconditional real checksum, 0 test bypasses).
  static String _encodeFakeMainnetBolt11({
    required int amountSats,
    required int seq,
    required int domainTag,
  }) {
    final String hrp = 'lnbc${amountSats * 10}n';
    final int n = seq.abs();
    // First 5-bit word = 1 ('p' in Bech32 charset), matching BOLT11 `lnbc...1p...`
    final List<int> data5Bit = <int>[
      1,
      domainTag & 31,
      (amountSats >> 20) & 31,
      (amountSats >> 15) & 31,
      (amountSats >> 10) & 31,
      (amountSats >> 5) & 31,
      amountSats & 31,
      (n >> 15) & 31,
      (n >> 10) & 31,
      (n >> 5) & 31,
      n & 31,
      0,
      2,
      3,
      4,
      5,
    ];
    return encodeBech32(hrp, data5Bit);
  }

  @override
  WalletOperationResult createReceiveInvoice(
    int amountSats, {
    String memo = '',
    ProfileSlot slot = ProfileSlot.personal,
  }) {
    final String traceId = _nextTrace('wallet');
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return WalletOperationResult(
        success: false,
        errorCode: blockCode,
        message: 'Back up your 12 recovery words before receiving Bitcoin.',
        traceId: traceId,
      );
    }
    if (slot == ProfileSlot.shop && !_hasShopVault) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Shop wallet is not provisioned on this device.',
        traceId: traceId,
      );
    }
    if (amountSats <= 0 || amountSats > maxBolt11AmountSats) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter an amount between 1 and 100,000,000 sats.',
        traceId: traceId,
      );
    }
    final int seq = _txCounter++;
    final String invoice = _encodeFakeMainnetBolt11(
      amountSats: amountSats,
      seq: seq,
      domainTag: slot == ProfileSlot.shop ? 8 : 7,
    );
    final WalletActivityItem item = WalletActivityItem(
      id: 'rx_$seq',
      title: memo.trim().isEmpty ? 'Received Bitcoin' : memo.trim(),
      counterparty: 'Neighbor Payment',
      amountSats: amountSats,
      timestampLabel: 'Just now',
      isIncoming: true,
      timestampUnix: nowUnix,
      walletSlot: slot,
      paymentMethodLabel: 'Lightning',
      memo: memo.trim().isEmpty ? null : memo.trim(),
    );
    if (slot == ProfileSlot.shop) {
      shopBalanceSats += amountSats;
      _shopActivities.insert(0, item);
    } else {
      balanceSats += amountSats;
      _activities.insert(0, item);
    }
    return WalletOperationResult(
      success: true,
      invoiceOrReceipt: invoice,
      message: 'Received ${formatGroupedInt(amountSats)} sats',
      traceId: traceId,
    );
  }

  @override
  Future<PaymentQuoteResult> preparePaymentQuote({
    ProfileSlot slot = ProfileSlot.personal,
    required String target,
    int? amountSats,
  }) async {
    if (preparePaymentQuoteOverride != null) {
      return preparePaymentQuoteOverride!(
        slot: slot,
        target: target,
        amountSats: amountSats,
      );
    }
    final String traceId = _nextTrace('quote');
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return PaymentQuoteResult(
        success: false,
        errorCode: blockCode,
        message: 'Wallet backup required.',
        traceId: traceId,
      );
    }
    if (_effectiveLiveSparkEnabled &&
        (!_effectiveLiveSparkConnected ||
            (sparkSyncError != null && sparkSyncError!.trim().isNotEmpty))) {
      return PaymentQuoteResult(
        success: false,
        errorCode: 'WALLET_SSP_UNREACHABLE',
        message: 'Wallet network unreachable.',
        traceId: traceId,
      );
    }
    final String cleanTarget = target.trim();
    final SmartSendClassificationResult classified =
        classifyPaymentTarget(cleanTarget);
    if (!classified.isValid || classified.targetKind == null) {
      return PaymentQuoteResult(
        success: false,
        errorCode: classified.errorCode ?? 'WALLET_INVOICE_MALFORMED',
        message: classified.errorMessage ?? 'Invalid payment target.',
        traceId: traceId,
      );
    }
    final int amt = amountSats ?? classified.embeddedAmountSats ?? 0;
    if (amt <= 0 || amt > maxBolt11AmountSats) {
      return PaymentQuoteResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter an amount above 0.',
        traceId: traceId,
      );
    }
    final int available =
        slot == ProfileSlot.shop ? shopBalanceSats : balanceSats;
    final int defaultMaxFee = max(25, (amt * 2 + 99) ~/ 100);
    if (classified.targetKind == SmartSendTargetKind.bitcoinL1) {
      if (amt < 546) {
        return PaymentQuoteResult(
          success: false,
          errorCode: 'WALLET_ONCHAIN_DUST_BELOW_MIN',
          message: 'On-chain Bitcoin sends must be at least 546 sats.',
          traceId: traceId,
        );
      }
      final int estFee = defaultFakeL1FeeSats;
      final int feeRatioBps = (estFee * 10000 + amt - 1) ~/ amt;
      final bool dustWarn =
          feeRatioBps > 2000 || available < estFee + 546;
      return PaymentQuoteResult(
        success: true,
        message: 'Quote ready.',
        traceId: traceId,
        quote: PaymentQuoteModel(
          rail: 'onchain_l1',
          amountSats: amt,
          estimatedFeeSats: estFee,
          feeRatioBps: feeRatioBps,
          dustExitWarning: dustWarn,
          maxFeeSatsDefault: defaultMaxFee,
          l1AddressChunks: formatL1AddressChunks(cleanTarget).split(' '),
          availableBalanceSats: available,
          feeIsUpperBoundEstimate: true,
        ),
      );
    }
    if (classified.targetKind == SmartSendTargetKind.sparkAddress) {
      return PaymentQuoteResult(
        success: true,
        message: 'Quote ready.',
        traceId: traceId,
        quote: PaymentQuoteModel(
          rail: 'spark',
          amountSats: amt,
          estimatedFeeSats: 0,
          feeRatioBps: 0,
          dustExitWarning: false,
          maxFeeSatsDefault: defaultMaxFee,
          l1AddressChunks: const <String>[],
          availableBalanceSats: available,
          feeIsUpperBoundEstimate: false,
        ),
      );
    }
    final int estLnFee = max(1, (amt * 5 + 999) ~/ 1000);
    final int lnRatioBps = (estLnFee * 10000 + amt - 1) ~/ amt;
    return PaymentQuoteResult(
      success: true,
      message: 'Quote ready.',
      traceId: traceId,
      quote: PaymentQuoteModel(
        rail: 'lightning',
        amountSats: amt,
        estimatedFeeSats: estLnFee,
        feeRatioBps: lnRatioBps,
        dustExitWarning: false,
        maxFeeSatsDefault: defaultMaxFee,
        l1AddressChunks: const <String>[],
        availableBalanceSats: available,
        feeIsUpperBoundEstimate: true,
      ),
    );
  }

  @override
  Future<HomeSnapshot> syncWalletBalance({
    ProfileSlot slot = ProfileSlot.personal,
  }) async {
    syncWalletBalanceCallCount++;
    if (syncWalletBalanceOverride != null) {
      return syncWalletBalanceOverride!(slot: slot);
    }
    return loadHomeSnapshot();
  }

  @override
  Set<String> loadAcknowledgedIncomingPaymentIds() =>
      Set<String>.unmodifiable(_acknowledgedIncomingPaymentIds);

  @override
  int loadAcknowledgedIncomingWatermarkUnix() =>
      _acknowledgedIncomingWatermarkUnix;

  @override
  void acknowledgeIncomingPayments({
    required List<String> paymentIds,
    required int watermarkUnix,
  }) {
    acknowledgeIncomingPaymentsCallCount++;
    for (final String raw in paymentIds) {
      final String clean = raw.trim();
      if (clean.isNotEmpty) {
        _acknowledgedIncomingPaymentIds.add(clean);
      }
    }
    if (watermarkUnix > _acknowledgedIncomingWatermarkUnix) {
      _acknowledgedIncomingWatermarkUnix = watermarkUnix;
    }
  }

  @override
  Future<PlatformNip05SyncResult> syncPlatformNip05({
    required ProfileSlot slot,
    required String handle,
    required bool exposePublicNip05,
  }) async {
    syncPlatformNip05CallCount++;
    if (syncPlatformNip05Override != null) {
      return syncPlatformNip05Override!(
        slot: slot,
        handle: handle,
        exposePublicNip05: exposePublicNip05,
      );
    }
    final String traceId = _nextTrace('nip05');
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return PlatformNip05SyncResult(
        success: false,
        slot: slot,
        domain: _platformLnurlDomain,
        errorCode: blockCode,
        message: 'Complete wallet backup first.',
        traceId: traceId,
      );
    }
    if (slot == ProfileSlot.shop && !_isShopPinSessionActive) {
      return PlatformNip05SyncResult(
        success: false,
        slot: slot,
        domain: _platformLnurlDomain,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Shop PIN required.',
        traceId: traceId,
      );
    }
    final String clean = handle.trim().toLowerCase();
    if (!AppRuntimeFacade.isValidLud16LocalPart(clean)) {
      return PlatformNip05SyncResult(
        success: false,
        slot: slot,
        domain: _platformLnurlDomain,
        errorCode: 'HANDLE_FORMAT_INVALID',
        message: 'Invalid handle.',
        traceId: traceId,
      );
    }
    final String fullNip05 = '$clean@$_platformLnurlDomain';
    if (slot == ProfileSlot.shop) {
      _shopPlatformNip05Exposed = exposePublicNip05;
      _shopProfile = _shopProfile.copyWith(
        nip05: exposePublicNip05 ? fullNip05 : null,
      );
    } else {
      _personalPlatformNip05Exposed = exposePublicNip05;
      _personalProfile = _personalProfile.copyWith(
        nip05: exposePublicNip05 ? fullNip05 : null,
      );
    }
    return PlatformNip05SyncResult(
      success: true,
      slot: slot,
      handleNormalized: clean,
      nip05: exposePublicNip05 ? fullNip05 : null,
      domain: _platformLnurlDomain,
      exposePublicNip05: exposePublicNip05,
      syncedLive: _liveLnurlEnabled,
      message: exposePublicNip05
          ? 'Public verification badge enabled ($fullNip05).'
          : 'Public verification badge hidden.',
      traceId: traceId,
    );
  }

  @override
  Future<PlatformNip05SyncResult> releasePlatformNip05({
    required ProfileSlot slot,
  }) async {
    releasePlatformNip05CallCount++;
    if (releasePlatformNip05Override != null) {
      return releasePlatformNip05Override!(slot: slot);
    }
    final String traceId = _nextTrace('nip05');
    if (slot == ProfileSlot.shop && !_isShopPinSessionActive) {
      return PlatformNip05SyncResult(
        success: false,
        slot: slot,
        domain: _platformLnurlDomain,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Shop PIN required.',
        traceId: traceId,
      );
    }
    if (slot == ProfileSlot.shop) {
      _shopPlatformNip05Exposed = false;
    } else {
      _personalPlatformNip05Exposed = false;
    }
    return PlatformNip05SyncResult(
      success: true,
      slot: slot,
      domain: _platformLnurlDomain,
      exposePublicNip05: false,
      released: true,
      syncedLive: _liveLnurlEnabled,
      message: 'Public verification badge turned off.',
      traceId: traceId,
    );
  }

  @override
  WalletOperationResult configureSparkApiKey(
    String apiKey, {
    bool isUserOverride = true,
  }) {
    configureSparkApiKeyCallCount++;
    final String traceId = _nextTrace('spark-key');
    if (isWebSurface) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Mobile app required.',
        traceId: traceId,
      );
    }
    if (isUserOverride) {
      _userExplicitlyManagedSparkApiKey = true;
    }
    final bool hasKey = apiKey.trim().isNotEmpty;
    _hasCustomSparkApiKeyOverride = hasKey;
    return WalletOperationResult(
      success: true,
      message: hasKey
          ? 'Custom key saved in RAM.'
          : 'Custom key cleared from RAM.',
      traceId: traceId,
    );
  }

  @override
  WalletOperationResult executeSendPayment(
    String target,
    int amountSats, {
    String memo = '',
    String? merchantPubkey,
    int? relayPayoutTargetUpdatedAtUnix,
    String? confirmedTargetSha256,
    String? idempotencyKey,
    ProfileSlot slot = ProfileSlot.personal,
    bool confirmedShopWallet = false,
    int? maxFeeSats,
    bool confirmedDustExitWarning = false,
  }) {
    lastSendMaxFeeSats = maxFeeSats;
    lastSendConfirmedDustExitWarning = confirmedDustExitWarning;
    final String traceId = _nextTrace('wallet');
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return WalletOperationResult(
        success: false,
        errorCode: blockCode,
        message: 'Back up your 12 recovery words before sending Bitcoin.',
        traceId: traceId,
      );
    }
    if (_effectiveLiveSparkEnabled &&
        (!_effectiveLiveSparkConnected ||
            (sparkSyncError != null && sparkSyncError!.trim().isNotEmpty))) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_SSP_UNREACHABLE',
        message: 'Wallet network unreachable.',
        traceId: traceId,
      );
    }
    if (slot == ProfileSlot.shop) {
      if (!_hasShopVault) {
        return WalletOperationResult(
          success: false,
          errorCode: 'KEYSTORE_UNAVAILABLE',
          message: 'Shop wallet is not provisioned on this device.',
          traceId: traceId,
        );
      }
      if (!confirmedShopWallet) {
        return WalletOperationResult(
          success: false,
          errorCode: 'PIN_LOCKED_COOLDOWN',
          message: 'Confirm paying from your Shop Wallet before sending.',
          traceId: traceId,
        );
      }
      if (!_isShopPinSessionActive) {
        return WalletOperationResult(
          success: false,
          errorCode: 'PIN_LOCKED_COOLDOWN',
          message: 'Unlock your Shop Spend PIN before sending from your Shop Wallet.',
          traceId: traceId,
        );
      }
    } else if (!_isPersonalPinSessionActive) {
      return WalletOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Unlock your Spend PIN before sending Bitcoin.',
        traceId: traceId,
      );
    }
    final String cleanTarget = target.trim();
    if (cleanTarget.isEmpty) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter a neighbor or merchant recipient.',
        traceId: traceId,
      );
    }
    if (amountSats <= 0 || amountSats > maxBolt11AmountSats) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter an amount above 0.',
        traceId: traceId,
      );
    }

    // Fail-closed L1 dust check (< 546 sats) & plaintext HTTP LNURL check (`ARCH-M2S3-001` §5.1)
    final SmartSendClassificationResult smartClass =
        classifyPaymentTarget(cleanTarget);
    if (smartClass.errorCode == 'WALLET_PLAINTEXT_HTTP_LNURL_BLOCKED') {
      return WalletOperationResult(
        success: false,
        errorCode: smartClass.errorCode,
        message: 'Plaintext http:// LNURL endpoints are blocked for your security.',
        traceId: traceId,
      );
    }
    if (smartClass.isValid &&
        smartClass.targetKind == SmartSendTargetKind.bitcoinL1 &&
        amountSats < 546) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_ONCHAIN_DUST_BELOW_MIN',
        message: 'On-chain Bitcoin sends must be at least 546 sats.',
        traceId: traceId,
      );
    }
    if (smartClass.isValid &&
        smartClass.targetKind == SmartSendTargetKind.bitcoinL1) {
      if (maxFeeSats == null) {
        return WalletOperationResult(
          success: false,
          errorCode: 'WALLET_FEE_EXCEEDS_CAP',
          message: 'Approve a fee quote before sending on-chain.',
          traceId: traceId,
        );
      }
      final int estFee = defaultFakeL1FeeSats;
      final int available =
          slot == ProfileSlot.shop ? shopBalanceSats : balanceSats;
      if (amountSats + estFee > available) {
        return WalletOperationResult(
          success: false,
          errorCode: 'WALLET_INSUFFICIENT_BALANCE',
          message: 'Not enough Bitcoin balance for this payment.',
          traceId: traceId,
        );
      }
      if (estFee > maxFeeSats) {
        return WalletOperationResult(
          success: false,
          errorCode: 'WALLET_FEE_EXCEEDS_CAP',
          message: 'Network fee exceeded approved cap.',
          traceId: traceId,
        );
      }
      final int feeRatioBps = (estFee * 10000 + amountSats - 1) ~/ amountSats;
      final bool dustWarn =
          feeRatioBps > 2000 || available < estFee + 546;
      if (dustWarn && !confirmedDustExitWarning) {
        return WalletOperationResult(
          success: false,
          errorCode: 'WALLET_DUST_EXIT_WARNING',
          message: 'Confirm high on-chain fee warning first.',
          traceId: traceId,
        );
      }
    }

    final ClassifiedPayoutTarget classified;
    try {
      classified = AppRuntimeFacade.classifyAndHashPayoutTargetV1(cleanTarget);
    } on FormatException catch (e) {
      return WalletOperationResult(
        success: false,
        errorCode: e.message,
        message: 'That payment address cannot be used safely.',
        traceId: traceId,
      );
    }

    final String? cleanMerchantPk =
        (merchantPubkey != null && merchantPubkey.trim().isNotEmpty)
            ? merchantPubkey.trim()
            : null;
    final ({WalletOperationResult? error, bool wasSwapConfirmed}) pinCheck =
        _verifyMerchantPayoutPinBeforeSpend(
      merchantPubkey: cleanMerchantPk,
      classified: classified,
      relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
      confirmedTargetSha256: confirmedTargetSha256,
      traceId: traceId,
    );
    if (pinCheck.error != null) {
      return pinCheck.error!;
    }

    final int available =
        slot == ProfileSlot.shop ? shopBalanceSats : balanceSats;
    if (amountSats > available) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INSUFFICIENT_BALANCE',
        message: 'Not enough Bitcoin balance for this payment.',
        traceId: traceId,
      );
    }
    final int seq = _txCounter++;
    if (slot == ProfileSlot.shop) {
      shopBalanceSats -= amountSats;
    } else {
      balanceSats -= amountSats;
    }
    _commitMerchantPayoutPinAfterSuccess(
      merchantPubkey: cleanMerchantPk,
      classified: classified,
      wasSwapConfirmed: pinCheck.wasSwapConfirmed,
      relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
    );
    final WalletActivityItem txItem = WalletActivityItem(
      id: idempotencyKey?.trim().isNotEmpty == true
          ? idempotencyKey!.trim()
          : 'tx_$seq',
      title: memo.trim().isEmpty ? 'Paid $cleanTarget' : memo.trim(),
      counterparty: cleanTarget,
      amountSats: amountSats,
      timestampLabel: 'Just now',
      isIncoming: false,
      status: 'SETTLED',
      timestampUnix: nowUnix,
      walletSlot: slot,
      paymentMethodLabel: smartClass.targetKind?.displayLabel ?? 'Lightning',
      counterpartyAddress: cleanTarget.isNotEmpty ? cleanTarget : null,
      counterpartyPubkey: cleanMerchantPk,
      memo: memo.trim().isEmpty ? null : memo.trim(),
    );
    if (slot == ProfileSlot.shop) {
      _shopActivities.insert(0, txItem);
    } else {
      _activities.insert(0, txItem);
    }
    final CrossCommunitySwitchHint? switchHint =
        AppRuntimeFacade.detectCrossCommunitySwitchHint(
      activeCommunityId: _activeCommunityId,
      target: cleanTarget,
      allowDemoInviteCode: supportsDemoBackupUnlock,
      knownCommunities: _communities,
      platformDomain: _platformLnurlDomain,
    );
    return WalletOperationResult(
      success: true,
      invoiceOrReceipt: 'btc_receipt_${seq.toString().padLeft(4, '0')}',
      message: 'Sent ${formatGroupedInt(amountSats)} sats to $cleanTarget',
      traceId: traceId,
      crossCommunitySwitchHint: switchHint,
    );
  }

  @override
  WalletOperationResult sendNip57Zap({
    required String recipientPubkey,
    required String recipientLud16,
    required int amountSats,
    required String scope,
    String? originScope,
    String? targetEventId,
    String? targetAddress,
    String? channelScope,
    String comment = '',
    bool isShopSlot = false,
    int? relayPayoutTargetUpdatedAtUnix,
    String? confirmedTargetSha256,
    String? idempotencyKey,
    int? maxFeeSats,
  }) {
    lastZapMaxFeeSats = maxFeeSats;
    final String traceId = _nextTrace('zap');
    // Step 1: Web read-only, Decision A2 backup & slot-isolated Spend PIN
    if (isWebSurface) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message:
            'Your phone holds your Bitcoin wallet keys. Open the mobile app to send a zap.',
        traceId: traceId,
      );
    }
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return WalletOperationResult(
        success: false,
        errorCode: blockCode,
        message: 'Back up your 12 recovery words before sending Bitcoin.',
        traceId: traceId,
      );
    }
    if (_effectiveLiveSparkEnabled &&
        (!_effectiveLiveSparkConnected ||
            (sparkSyncError != null && sparkSyncError!.trim().isNotEmpty))) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_SSP_UNREACHABLE',
        message: 'Wallet network unreachable.',
        traceId: traceId,
      );
    }
    if (isShopSlot) {
      if (!_isShopPinSessionActive) {
        return WalletOperationResult(
          success: false,
          errorCode: 'PIN_LOCKED_COOLDOWN',
          message: 'Unlock your Shop PIN to send from your shop wallet.',
          traceId: traceId,
        );
      }
    } else if (!_isPersonalPinSessionActive) {
      return WalletOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Unlock your Spend PIN before sending Bitcoin.',
        traceId: traceId,
      );
    }

    // Step 2: Input bounds & unified canonical target validation
    final String effectiveIdemKey = (idempotencyKey == null ||
            idempotencyKey.trim().isEmpty)
        ? 'fake-zap-${_txCounter + 1}'
        : idempotencyKey.trim();
    if (!_asciiGraphicIdemPattern.hasMatch(effectiveIdemKey)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Invalid payment reference.',
        traceId: traceId,
      );
    }
    if (amountSats < 1 || amountSats > maxBolt11AmountSats) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter an amount between 1 and 100,000,000 sats.',
        traceId: traceId,
      );
    }
    final String cleanRecipientPk = recipientPubkey.trim();
    if (!_hex64Pattern.hasMatch(cleanRecipientPk)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'PROFILE_METADATA_INVALID',
        message: 'Recipient identity key is invalid.',
        traceId: traceId,
      );
    }

    final ClassifiedPayoutTarget classified;
    try {
      classified = AppRuntimeFacade.classifyAndHashPayoutTargetV1(
        recipientLud16,
        strictLnurlOnly: true,
      );
    } on FormatException catch (e) {
      return WalletOperationResult(
        success: false,
        errorCode: e.message,
        message: 'Recipient Lightning Address is invalid or not permitted.',
        traceId: traceId,
      );
    }

    final String? cleanEventId =
        (targetEventId != null && targetEventId.trim().isNotEmpty)
            ? targetEventId.trim()
            : null;
    if (cleanEventId != null &&
        !_hex64Pattern.hasMatch(cleanEventId) &&
        !_communityFeed.any((TownsquarePostItem p) => p.id == cleanEventId) &&
        !_internationalFeed.any((TownsquarePostItem p) => p.id == cleanEventId)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_ZAP_RECEIPT_INVALID',
        message: 'Target post reference is invalid.',
        traceId: traceId,
      );
    }

    final String? cleanAddress =
        (targetAddress != null && targetAddress.trim().isNotEmpty)
            ? targetAddress.trim()
            : null;
    if (cleanAddress != null) {
      final List<String> parts = cleanAddress.split(':');
      final int? addrKind = parts.length >= 3 ? int.tryParse(parts[0]) : null;
      final String addrPk = parts.length >= 3 ? parts[1] : '';
      final String addrSlug =
          parts.length >= 3 ? parts.sublist(2).join(':') : '';
      if (addrKind == null ||
          !_zappableAddressableKinds.contains(addrKind) ||
          !_hex64Pattern.hasMatch(addrPk) ||
          addrSlug.isEmpty) {
        return WalletOperationResult(
          success: false,
          errorCode: 'WALLET_ZAP_RECEIPT_INVALID',
          message: 'Target addressable coordinate is invalid.',
          traceId: traceId,
        );
      }
    }

    // Step 3: Scope & Dual-Scope Privacy Firewall (`originScope` -> `scope`)
    final String? normalizedScope =
        AppRuntimeFacade.normalizeRelayScopeWire(scope);
    if (normalizedScope == null) {
      return WalletOperationResult(
        success: false,
        errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
        message: 'Unknown relay scope.',
        traceId: traceId,
      );
    }
    final String effectiveOrigin = originScope != null
        ? (AppRuntimeFacade.normalizeRelayScopeWire(originScope) ??
            'local_community')
        : normalizedScope;
    if (effectiveOrigin == 'local_community' &&
        normalizedScope == 'public_international') {
      return WalletOperationResult(
        success: false,
        errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
        message:
            'Community Privacy Protection blocked sending a local community zap to public international relays.',
        traceId: traceId,
      );
    }

    // Step 4: Customer-side Target-Bound 72h Anti-Swap Gate BEFORE debit!
    final ({WalletOperationResult? error, bool wasSwapConfirmed}) pinCheck =
        _verifyMerchantPayoutPinBeforeSpend(
      merchantPubkey: cleanRecipientPk,
      classified: classified,
      relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
      confirmedTargetSha256: confirmedTargetSha256,
      traceId: traceId,
    );
    if (pinCheck.error != null) {
      return pinCheck.error!;
    }

    // Step 5: Mode B/C restricted-channel comment stripping + hygiene
    final CommunitySummaryModel activeComm = loadActiveCommunity();
    final String railUpper = activeComm.addressRailMode.trim().toUpperCase();
    final bool isSelfHostedModeA =
        railUpper == 'SELF_HOSTED_COMMUNITY_LNURL' || railUpper == 'MODE_A';
    final bool isExternalLnurl = !isSelfHostedModeA ||
        (classified.recipientDomain ?? '') !=
            activeComm.lnurlDomain.trim().toLowerCase();
    final bool isRestrictedChannel =
        AppRuntimeFacade.isRestrictedChannelScope(channelScope);

    String effectiveComment = comment.trim();
    if (normalizedScope == 'local_community' &&
        isRestrictedChannel &&
        isExternalLnurl) {
      // Security invariant (`SEC-P4S6-SPEC-03`): strip restricted channel comment before Mode B/C/external LNURL!
      effectiveComment = '';
    }
    if (effectiveComment.runes.length > maxZapCommentChars ||
        _containsHtmlOrBidiViolation(effectiveComment)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_ZAP_RECEIPT_INVALID',
        message: 'Payment note must be 140 plain-text characters or fewer.',
        traceId: traceId,
      );
    }
    if (_containsZeroGpsViolation(effectiveComment)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'ZERO_GPS_VIOLATION',
        message:
            'For your privacy, exact GPS coordinates and map links are not allowed.',
        traceId: traceId,
      );
    }

    // Step 6: Pre-debit 120s duplicate-payment guard (`SEC-P4S6-SPEC-08`)
    final String slotWire = isShopSlot ? 'shop' : 'personal';
    _recentZapAttempts.removeWhere(
      (_RecentZapAttempt a) =>
          nowUnix < a.timestampUnix ||
          (nowUnix - a.timestampUnix) >= paymentDuplicateWindowSeconds,
    );
    final bool isDuplicate = _recentZapAttempts.any(
      (_RecentZapAttempt a) =>
          a.idempotencyKey == effectiveIdemKey ||
          (a.slot == slotWire &&
              a.recipientPubkey == cleanRecipientPk &&
              a.targetEventId == cleanEventId &&
              a.targetAddress == cleanAddress &&
              a.amountSats == amountSats),
    );
    if (isDuplicate) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_DUPLICATE_PAYMENT_GUARD',
        message:
            'This exact zap was just sent. Wait a moment to avoid paying twice.',
        traceId: traceId,
      );
    }

    // Step 7: Slot-isolated wallet balance debit (`SEC-P4S6-SPEC-02`)
    final int availableSats = isShopSlot ? shopBalanceSats : balanceSats;
    if (amountSats > availableSats) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INSUFFICIENT_BALANCE',
        message: 'Not enough Bitcoin balance for this payment.',
        traceId: traceId,
      );
    }

    final int seq = _txCounter++;
    if (isShopSlot) {
      shopBalanceSats -= amountSats;
    } else {
      balanceSats -= amountSats;
    }

    _recentZapAttempts.add(
      _RecentZapAttempt(
        idempotencyKey: effectiveIdemKey,
        slot: slotWire,
        recipientPubkey: cleanRecipientPk,
        targetEventId: cleanEventId,
        targetAddress: cleanAddress,
        amountSats: amountSats,
        timestampUnix: nowUnix,
      ),
    );

    _commitMerchantPayoutPinAfterSuccess(
      merchantPubkey: cleanRecipientPk,
      classified: classified,
      wasSwapConfirmed: pinCheck.wasSwapConfirmed,
      relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
    );

    if (!isShopSlot) {
      _activities.insert(
        0,
        WalletActivityItem(
          id: effectiveIdemKey,
          title: 'Zap · ${cleanRecipientPk.substring(0, 8)}',
          counterparty: 'Zap · ${cleanRecipientPk.substring(0, 8)}',
          amountSats: amountSats,
          timestampLabel: 'Just now',
          isIncoming: false,
          timestampUnix: nowUnix,
          counterpartyAddress:
              (cleanAddress != null && cleanAddress.isNotEmpty)
                  ? cleanAddress
                  : null,
          counterpartyPubkey: cleanRecipientPk,
          memo: effectiveComment.isNotEmpty ? effectiveComment : null,
        ),
      );
    }

    if (cleanEventId != null) {
      _incrementLocalFeedPostZaps(cleanEventId, amountSats);
    }

    final List<List<String>> tags = <List<String>>[
      if (normalizedScope == 'local_community') <String>['-'],
      if (normalizedScope == 'local_community')
        <String>['relays', activeComm.relayUrl]
      else
        <String>['relays', ..._publicRelays],
      <String>['amount', '${amountSats * 1000}'],
      <String>['p', cleanRecipientPk],
      if (cleanEventId != null) <String>['e', cleanEventId],
      if (cleanAddress != null) <String>['a', cleanAddress],
    ];
    final String signerPubkey =
        isShopSlot ? _shopProfile.pubkey : _personalProfile.pubkey;
    final String zapRequestJson = jsonEncode(<String, dynamic>{
      'kind': 9734,
      'pubkey': signerPubkey,
      'created_at': nowUnix,
      'tags': tags,
      'content': effectiveComment,
    });
    final CrossCommunitySwitchHint? switchHint =
        AppRuntimeFacade.detectCrossCommunitySwitchHint(
      activeCommunityId: _activeCommunityId,
      target: recipientLud16,
      allowDemoInviteCode: supportsDemoBackupUnlock,
      knownCommunities: _communities,
      platformDomain: _platformLnurlDomain,
    );

    return WalletOperationResult(
      success: true,
      invoiceOrReceipt: 'zap_receipt_${seq.toString().padLeft(4, '0')}',
      zapRequestEventJson: zapRequestJson,
      message: 'Sent ${formatGroupedInt(amountSats)} sats',
      traceId: traceId,
      crossCommunitySwitchHint: switchHint,
    );
  }

  void _incrementLocalFeedPostZaps(String postId, int sats) {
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
  bool get supportsDemoBackupUnlock => true;

  void _activateReservedHandlesIfUnlocked() {
    if (walletBackupState != WalletBackupState.active) return;
    if (_personalProfile.lud16State == Lud16States.reservedPendingBackup) {
      _personalProfile = _personalProfile.copyWith(
        lud16State: Lud16States.activeSparkBound,
        nip05: _personalProfile.lud16,
      );
    }
    if (_shopProfile.lud16State == Lud16States.reservedPendingBackup) {
      _shopProfile = _shopProfile.copyWith(
        lud16State: Lud16States.activeSparkBound,
        nip05: _shopProfile.lud16,
      );
    }
  }

  @override
  void completeDemoBackupUnlock() {
    walletBackupState = WalletBackupState.active;
    _activateReservedHandlesIfUnlocked();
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
    _activateReservedHandlesIfUnlocked();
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
    if (_configuredSpendPin != null && pin.trim() != _configuredSpendPin) {
      return WalletOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Incorrect Spend PIN. Please try again.',
        traceId: traceId,
      );
    }
    _personalSpendPinUnlocked = true;
    _personalSpendPinUnlockedAtUnix = nowUnix;
    return WalletOperationResult(
      success: true,
      message: 'Spend PIN unlocked for 300s.',
      traceId: traceId,
    );
  }

  @override
  WalletOperationResult unlockSpendPinBytes(
    Uint8List pinBytes, {
    ProfileSlot slot = ProfileSlot.personal,
  }) {
    try {
      final String decoded = utf8.decode(pinBytes, allowMalformed: false);
      return slot == ProfileSlot.shop
          ? unlockShopSpendPin(decoded)
          : unlockSpendPin(decoded);
    } on Object {
      return WalletOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Enter a valid Spend PIN (4 to 12 digits).',
        traceId: _nextTrace('pin-bytes'),
      );
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(pinBytes);
    }
  }

  @override
  WalletOperationResult unlockShopSpendPin(String pin) {
    final String traceId = _nextTrace('shop-pin');
    if (isWebSurface) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Shop Spend PIN custody is unavailable on Web Companion.',
        traceId: traceId,
      );
    }
    if (pin.trim().length < 4) {
      return WalletOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Enter a valid Shop Spend PIN (at least 4 digits).',
        traceId: traceId,
      );
    }
    _shopSpendPinUnlocked = true;
    _shopSpendPinUnlockedAtUnix = nowUnix;
    return WalletOperationResult(
      success: true,
      message: 'Shop Spend PIN unlocked for 300s.',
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
          'ncryptsec1qgg9947rlpvke7h5y0demo0kijiji0backup0card0nip49',
      message: 'Encrypted recovery card ready to save offline.',
      traceId: traceId,
    );
  }

  TownsquarePostItem _hydrateTownsquarePost(TownsquarePostItem p) {
    final List<Uint8List> hydratedPhotos = <Uint8List>[];
    if (p.photoBytesList.isNotEmpty) {
      hydratedPhotos.addAll(p.photoBytesList);
    } else {
      for (final String ref in p.imageRefs) {
        final String? digest = AppRuntimeFacade.extractBlossomSha256(ref);
        final Uint8List? cached =
            digest != null ? _listingPhotoCache.get(digest) : null;
        if (cached != null) {
          hydratedPhotos.add(cached);
        }
      }
    }
    final bool ownPost = p.authorPubkey != null &&
        (p.authorPubkey == _personalProfile.pubkey ||
            (isMerchantOrStaff && p.authorPubkey == _shopProfile.pubkey));
    final List<String> extUrls = p.isInternational
        ? (p.externalMediaUrls.isNotEmpty
            ? p.externalMediaUrls
            : ExternalMediaLinkSanitizer.extractSanitizedUrls(p.body))
        : const <String>[];
    return p.copyWith(
      photoBytesList: List<Uint8List>.unmodifiable(hydratedPhotos),
      hasPhoto: p.hasPhoto ||
          p.photoAssetPath != null ||
          p.imageRefs.isNotEmpty ||
          hydratedPhotos.isNotEmpty,
      isSaved: _savedTownsquarePostIds.contains(p.id),
      isGoing: _rsvpEventPostIds.contains(p.id),
      isRepostedByMe: _repostedPostIds.contains(p.id),
      isLikedByMe: _likedPostIds.contains(p.id),
      isOwnPost: ownPost,
      externalMediaUrls: extUrls,
    );
  }

  @override
  List<TownsquarePostItem> loadTownsquareFeed({
    required TownsquareScope scope,
  }) {
    switch (scope) {
      case TownsquareScope.community:
        return List<TownsquarePostItem>.unmodifiable(
          _communityFeed
              .where(
                (TownsquarePostItem p) =>
                    !_hiddenPostIds.contains(p.id) &&
                    (p.authorPubkey == null ||
                        !_mutedPubkeys
                            .contains(p.authorPubkey!.trim().toLowerCase())),
              )
              .map(_hydrateTownsquarePost),
        );
      case TownsquareScope.international:
        return List<TownsquarePostItem>.unmodifiable(
          _internationalFeed
              .where(
                (TownsquarePostItem p) =>
                    !_hiddenPostIds.contains(p.id) &&
                    (p.authorPubkey == null ||
                        !_mutedPubkeys
                            .contains(p.authorPubkey!.trim().toLowerCase())),
              )
              .map(_hydrateTownsquarePost),
        );
      case TownsquareScope.dms:
        return const <TownsquarePostItem>[];
    }
  }

  @override
  WalletOperationResult zapTownsquarePost(
    String postId,
    int sats, {
    String? confirmedTargetSha256,
    int? relayPayoutTargetUpdatedAtUnix,
  }) {
    final String traceId = _nextTrace('post-zap');
    if (sats <= 0) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter an amount above 0.',
        traceId: traceId,
      );
    }
    TownsquarePostItem? targetPost;
    for (final TownsquarePostItem p in _communityFeed) {
      if (p.id == postId) {
        targetPost = p;
        break;
      }
    }
    targetPost ??= _internationalFeed.cast<TownsquarePostItem?>().firstWhere(
          (TownsquarePostItem? p) => p != null && p.id == postId,
          orElse: () => null,
        );
    if (targetPost == null || targetPost.authorPubkey == null) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_ZAP_RECEIPT_INVALID',
        message: 'Post could not be found.',
        traceId: traceId,
      );
    }
    final UserProfileModel? authorProfile =
        loadPublicProfile(targetPost.authorPubkey!);
    final String recipientLud16 = authorProfile?.lud16 ?? '';
    final String postScope = targetPost.isInternational
        ? 'PUBLIC_INTERNATIONAL'
        : 'LOCAL_COMMUNITY';
    return sendNip57Zap(
      recipientPubkey: targetPost.authorPubkey!,
      recipientLud16: recipientLud16,
      amountSats: sats,
      scope: postScope,
      originScope: postScope,
      targetEventId: targetPost.id,
      channelScope: targetPost.channelScope,
      relayPayoutTargetUpdatedAtUnix:
          relayPayoutTargetUpdatedAtUnix ??
              authorProfile?.payoutTargetUpdatedAtUnix,
      confirmedTargetSha256: confirmedTargetSha256,
    );
  }

  static final RegExp _rawHtmlOrScriptPattern = RegExp(
    r'<\s*/?\s*(script|iframe|img|svg|object|embed|style|link|meta|form|input|body|html|a|div|span|p|br|table|video|audio)\b|javascript:|vbscript:|on[a-z]+\s*=',
    caseSensitive: false,
  );

  static final RegExp _forbiddenControlOrBidiPattern = RegExp(
    r'[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200E\u200F\u061C\u202A-\u202E\u2066-\u2069]',
  );

  static bool _hasRawHtmlOrScript(String raw) =>
      _rawHtmlOrScriptPattern.hasMatch(raw);

  static bool _hasForbiddenControlOrBidi(String raw) =>
      _forbiddenControlOrBidiPattern.hasMatch(raw);

  @override
  TownsquarePublishResult publishTownsquarePost({
    required TownsquareScope scope,
    TownsquareScope? originScope,
    String channelH = 'general',
    required String content,
    int? discountPercent,
    TownsquarePostKind? postKind,
    ProfileSlot? authorSlot,
    List<Uint8List>? photoBytesList,
    List<String>? imageRefs,
    String? linkedListingId,
    int? discountExpiresAtUnix,
    String? eventTitle,
    int? eventStartUnix,
    String? eventLocationLabel,
    bool pinAnnouncement = false,
    String? replyToPostId,
    String? replyToAuthorPubkey,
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
    final TownsquareScope effectiveOrigin = originScope ?? scope;
    if (effectiveOrigin == TownsquareScope.community &&
        scope == TownsquareScope.international) {
      return TownsquarePublishResult(
        success: false,
        errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
        message:
            'Community Privacy Protection kept your local post inside your community.',
        traceId: traceId,
      );
    }

    final TownsquarePostKind resolvedKind = postKind ??
        (discountPercent != null
            ? TownsquarePostKind.discount
            : TownsquarePostKind.note);

    final bool isReplyRequest =
        replyToPostId != null && replyToPostId.trim().isNotEmpty;

    // Tourist fail-closed ACL (`ADR-0006` §10.1 & §10.4, `SEC-T4-02`):
    // Tourists NEVER reply regardless of `touristCanPostGeneral`.
    if (isActiveMemberTourist) {
      final bool allowGeneralTouristNote = !isReplyRequest &&
          scope == TownsquareScope.community &&
          resolvedKind == TownsquarePostKind.note &&
          _touristCanPostGeneral;
      if (!allowGeneralTouristNote) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'RELAY_CHANNEL_ACL_DENIED',
          message: isReplyRequest
              ? 'Guest visitors can read Townsquare threads but cannot reply.'
              : 'Guest visitors can read Townsquare but cannot publish here.',
          traceId: traceId,
        );
      }
    }

    // International strictly Personal plain note — zero local Blossom/Shop/Event/Deal leakage (`NEG-01`)
    if (scope == TownsquareScope.international) {
      if (authorSlot == ProfileSlot.shop) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
          message:
              'International posts can only be published from your Personal profile.',
          traceId: traceId,
        );
      }
      if (discountPercent != null ||
          resolvedKind == TownsquarePostKind.discount) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
          message:
              'Merchant discounts are restricted to Local Community scope.',
          traceId: traceId,
        );
      }
      if (resolvedKind == TownsquarePostKind.event ||
          resolvedKind == TownsquarePostKind.announcement) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
          message:
              'Local community events and announcements stay strictly inside your community.',
          traceId: traceId,
        );
      }
      if (imageRefs != null) {
        for (final String rawRef in imageRefs) {
          final String cleanRef = rawRef.trim();
          if (cleanRef.isEmpty) continue;
          if (cleanRef.startsWith('blossom://') ||
              _isPrivateCommunityMediaRef(cleanRef)) {
            return TownsquarePublishResult(
              success: false,
              errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
              message:
                  'Private community Blossom media stays strictly inside your community.',
              traceId: traceId,
            );
          }
          final SanitizedExternalUrl? pubUrl =
              ExternalMediaLinkSanitizer.sanitizeUrl(cleanRef);
          if (pubUrl == null) {
            return TownsquarePublishResult(
              success: false,
              errorCode: 'BLOSSOM_ORIGIN_INSECURE',
              message:
                  'International media URLs must use HTTPS on a public domain.',
              traceId: traceId,
            );
          }
        }
      }
    }

    // Role-gated Merchant Deal validation
    if (resolvedKind == TownsquarePostKind.discount ||
        discountPercent != null) {
      if (!canPublishMerchantDeals) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'RELAY_CHANNEL_ACL_DENIED',
          message: 'Only verified merchants or shop managers can publish deals.',
          traceId: traceId,
        );
      }
      final int pct = discountPercent ?? 15;
      if (pct < 1 || pct > 90) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
          message: 'Discount percentage must be within 1..=90.',
          traceId: traceId,
        );
      }
      if (discountExpiresAtUnix != null &&
          (discountExpiresAtUnix <= nowUnix ||
              discountExpiresAtUnix > nowUnix + 30 * 86400)) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
          message: 'Deal expiry must be within the next 30 days.',
          traceId: traceId,
        );
      }
    }

    // Role-gated Official Announcement validation
    if (resolvedKind == TownsquarePostKind.announcement) {
      if (!canPublishAnnouncements) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'RELAY_CHANNEL_ACL_DENIED',
          message:
              'Only community stewards or educators can publish announcements.',
          traceId: traceId,
        );
      }
      if (pinAnnouncement && !isActiveMemberSteward) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'RELAY_CHANNEL_ACL_DENIED',
          message: 'Only community stewards can pin announcements.',
          traceId: traceId,
        );
      }
    }

    // Input hygiene & Zero-GPS validation across content, event title, and coarse neighborhood label (`SEC-T4-07`)
    final String cleanEventTitle = (eventTitle ?? '').trim();
    final String cleanEventLocation = (eventLocationLabel ?? '').trim();
    if (_hasForbiddenControlOrBidi(cleanContent) ||
        _hasForbiddenControlOrBidi(cleanEventTitle) ||
        _hasForbiddenControlOrBidi(cleanEventLocation)) {
      return TownsquarePublishResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Remove unsupported control or hidden formatting characters.',
        traceId: traceId,
      );
    }
    if (_hasRawHtmlOrScript(cleanContent) ||
        _hasRawHtmlOrScript(cleanEventTitle) ||
        _hasRawHtmlOrScript(cleanEventLocation)) {
      return TownsquarePublishResult(
        success: false,
        errorCode: 'CLASSROOM_RAW_HTML_REJECTED',
        message: 'Plain text only — raw HTML or script tags are not allowed.',
        traceId: traceId,
      );
    }
    if (_containsZeroGpsViolation(cleanContent) ||
        _containsZeroGpsViolation(cleanEventTitle) ||
        _containsZeroGpsViolation(cleanEventLocation)) {
      return TownsquarePublishResult(
        success: false,
        errorCode: 'ZERO_GPS_VIOLATION',
        message:
            'For your privacy, exact GPS coordinates and map links are not allowed.',
        traceId: traceId,
      );
    }

    // Reply thread path (`NIP-10`) with same-scope firewall check
    final String? cleanReplyTo = replyToPostId?.trim();
    if (cleanReplyTo != null && cleanReplyTo.isNotEmpty) {
      final bool existsInCommunity =
          _communityFeed.any((TownsquarePostItem p) => p.id == cleanReplyTo);
      final bool existsInInternational = _internationalFeed
          .any((TownsquarePostItem p) => p.id == cleanReplyTo);
      if (existsInCommunity && scope != TownsquareScope.community) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
          message:
              'Community Privacy Protection blocked replying to a local post from International.',
          traceId: traceId,
        );
      }
      if (existsInInternational && scope != TownsquareScope.international) {
        return TownsquarePublishResult(
          success: false,
          errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
          message:
              'Replies must stay inside the same feed scope as the original post.',
          traceId: traceId,
        );
      }
      final bool useShopForReply = scope == TownsquareScope.community &&
          authorSlot == ProfileSlot.shop &&
          canPublishMerchantDeals;
      final String replyAuthorName =
          useShopForReply ? shopName : _personalProfile.displayName;
      final String replyAuthorPk =
          useShopForReply ? activeShopPubkey : _personalProfile.pubkey;
      final TownsquareReplyItem reply = TownsquareReplyItem(
        id: 'ts_reply_${_replyCounter++}',
        rootPostId: cleanReplyTo,
        authorPubkey: replyAuthorPk,
        authorName: replyAuthorName,
        authorInitials: _initialsForDisplayName(replyAuthorName),
        authorPictureUrl: useShopForReply
            ? _shopProfile.pictureUrl
            : _personalProfile.pictureUrl,
        body: cleanContent,
        timestampLabel: 'Just now',
        createdAtUnix: nowUnix,
        isOwnReply: true,
      );
      _townsquareReplies
          .putIfAbsent(cleanReplyTo, () => <TownsquareReplyItem>[])
          .add(reply);
      _incrementPostReplyCount(cleanReplyTo);
      return TownsquarePublishResult(
        success: true,
        message: 'Reply published.',
        traceId: traceId,
      );
    }

    // Optional 1-4 EXIF-stripped photos
    final List<String> resolvedRefs = <String>[
      if (imageRefs != null)
        ...imageRefs
            .map((String r) => r.trim())
            .where((String r) => r.isNotEmpty)
            .take(4),
    ];
    if (scope == TownsquareScope.international &&
        isLiveNetworkEnabled &&
        photoBytesList != null &&
        photoBytesList.isNotEmpty &&
        resolvedRefs.isEmpty) {
      return TownsquarePublishResult(
        success: false,
        errorCode: 'MEDIA_UPLOAD_FAILED',
        message:
            'Upload photos to your public Blossom server before publishing to International.',
        traceId: traceId,
      );
    }
    final List<Uint8List> resolvedPhotos = <Uint8List>[];
    if (photoBytesList != null && photoBytesList.isNotEmpty) {
      for (final Uint8List raw in photoBytesList.take(4)) {
        try {
          final PickedProfileImage sanitized = sanitizePickedImageBytes(raw);
          final String digest = sha256Hex(sanitized.bytes);
          final Uint8List? stored =
              _listingPhotoCache.putOwnedCopy(digest, sanitized.bytes);
          if (stored != null) {
            resolvedPhotos.add(stored);
            if (scope == TownsquareScope.international) {
              if (!isLiveNetworkEnabled && resolvedRefs.length < 4) {
                final String ext = sanitized.mimeType == 'image/jpeg'
                    ? 'jpg'
                    : (sanitized.mimeType == 'image/webp' ? 'webp' : 'png');
                final String ref = '$_publicBlossomServerUrl/$digest.$ext';
                if (!resolvedRefs.contains(ref)) {
                  resolvedRefs.add(ref);
                }
              }
            } else {
              final String ref = 'blossom://$digest';
              if (!resolvedRefs.contains(ref) && resolvedRefs.length < 4) {
                resolvedRefs.add(ref);
              }
            }
          }
        } on ImageValidationException catch (e) {
          return TownsquarePublishResult(
            success: false,
            errorCode: e.errorCode,
            message: e.message,
            traceId: traceId,
          );
        } on FormatException catch (e) {
          return TownsquarePublishResult(
            success: false,
            errorCode: 'IMAGE_FORMAT_UNSUPPORTED',
            message: e.message,
            traceId: traceId,
          );
        }
      }
    }

    final int seq = _postCounter++;
    final bool isDiscount = resolvedKind == TownsquarePostKind.discount;
    final bool isEvent = resolvedKind == TownsquarePostKind.event;
    final bool isAnnouncement = resolvedKind == TownsquarePostKind.announcement;
    final bool useShopSlot = scope == TownsquareScope.community &&
        (authorSlot == ProfileSlot.shop || (authorSlot == null && isDiscount)) &&
        canPublishMerchantDeals;
    final ProfileSlot finalSlot =
        useShopSlot ? ProfileSlot.shop : ProfileSlot.personal;
    final int? effectiveDiscountPct = isDiscount ? discountPercent : null;
    final String effectiveAuthorName =
        useShopSlot ? shopName : _personalProfile.displayName;
    final String effectiveAuthorInitials = useShopSlot
        ? _shopProfile.initials
        : _personalProfile.initials;
    final String effectiveAuthorPubkey =
        useShopSlot ? activeShopPubkey : _personalProfile.pubkey;
    final int? effectiveEventStart = isEvent
        ? (eventStartUnix ?? (nowUnix + 86400))
        : null;
    final String? effectiveEventDayBadge =
        isEvent ? _formatEventDayBadge(effectiveEventStart!) : null;
    final String? effectiveEventMeta = isEvent
        ? <String>[
            if (effectiveEventStart != null)
              formatDmClockTime(effectiveEventStart),
            if (cleanEventTitle.isNotEmpty) cleanEventTitle else 'Community Event',
            if (cleanEventLocation.isNotEmpty) cleanEventLocation,
          ].join(' · ')
        : null;
    final bool shouldPin =
        isAnnouncement && pinAnnouncement && isActiveMemberSteward;
    if (shouldPin) {
      _enforceMaxPinnedCommunityPosts(maxExisting: 1);
    }

    final Set<String> blockedHosts = privateCommunityHosts;
    final List<String> externalUrls = scope == TownsquareScope.international
        ? List<String>.unmodifiable(<String>{
            ...ExternalMediaLinkSanitizer.extractSanitizedUrls(
              cleanContent,
              blockedHosts: blockedHosts,
            ),
            ...resolvedRefs
                .map(
                  (String r) => ExternalMediaLinkSanitizer.sanitizeUrl(
                    r,
                    blockedHosts: blockedHosts,
                  ),
                )
                .whereType<SanitizedExternalUrl>()
                .map((SanitizedExternalUrl u) => u.url),
          })
        : const <String>[];
    final List<String> externalImgUrls = scope == TownsquareScope.international
        ? List<String>.unmodifiable(
            resolvedRefs
                .map(
                  (String r) => ExternalMediaLinkSanitizer.sanitizeUrl(
                    r,
                    blockedHosts: blockedHosts,
                    forceImageKind: true,
                  ),
                )
                .whereType<SanitizedExternalUrl>()
                .map((SanitizedExternalUrl u) => u.url),
          )
        : const <String>[];

    final TownsquarePostItem post = TownsquarePostItem(
      id: 'ts_user_$seq',
      kind: resolvedKind,
      authorName: effectiveAuthorName,
      authorInitials: effectiveAuthorInitials,
      authorPubkey: effectiveAuthorPubkey,
      authorSlot: finalSlot,
      timestampLabel: 'Just now',
      body: cleanContent,
      repliesCount: 0,
      repostsCount: 0,
      zapsSats: 0,
      hasPhoto: resolvedPhotos.isNotEmpty || resolvedRefs.isNotEmpty,
      imageRefs: List<String>.unmodifiable(resolvedRefs),
      photoBytesList: List<Uint8List>.unmodifiable(resolvedPhotos),
      isPinned: shouldPin,
      isAnnouncement: isAnnouncement,
      linkedListingId:
          isDiscount && linkedListingId != null && linkedListingId.trim().isNotEmpty
              ? linkedListingId.trim()
              : null,
      discountExpiresAtUnix: isDiscount ? discountExpiresAtUnix : null,
      discountBadge: isDiscount
          ? (effectiveDiscountPct != null
              ? '$effectiveDiscountPct% OFF · SATS'
              : 'SHOP DEAL')
          : null,
      discountCtaLabel: isDiscount
          ? (linkedListingId != null && linkedListingId.trim().isNotEmpty
              ? 'View Deal'
              : 'View Shop')
          : null,
      eventDayBadge: effectiveEventDayBadge,
      eventTitle:
          isEvent ? (cleanEventTitle.isNotEmpty ? cleanEventTitle : 'Community Event') : null,
      eventMeta: effectiveEventMeta,
      eventStartUnix: effectiveEventStart,
      eventLocationLabel:
          isEvent && cleanEventLocation.isNotEmpty ? cleanEventLocation : null,
      rsvpGoingCount: 0,
      isOwnPost: true,
      isInternational: scope == TownsquareScope.international,
      externalMediaUrls: externalUrls,
      externalImageUrls: externalImgUrls,
      createdAtUnix: nowUnix,
      channelScope: isAnnouncement
          ? 'announcements'
          : (isDiscount ? 'discounts' : channelH),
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
  Future<TownsquarePublishResult> publishTownsquarePostWithPhotos({
    required TownsquareScope scope,
    TownsquareScope? originScope,
    String channelH = 'general',
    required String content,
    int? discountPercent,
    TownsquarePostKind? postKind,
    ProfileSlot? authorSlot,
    List<Uint8List>? photoBytesList,
    List<String>? imageRefs,
    String? linkedListingId,
    int? discountExpiresAtUnix,
    String? eventTitle,
    int? eventStartUnix,
    String? eventLocationLabel,
    bool pinAnnouncement = false,
    String? replyToPostId,
    String? replyToAuthorPubkey,
  }) async {
    final List<String> resolvedRefs = <String>[
      if (imageRefs != null)
        ...imageRefs.map((String r) => r.trim()).where((String r) => r.isNotEmpty),
    ];
    if (photoBytesList != null && photoBytesList.isNotEmpty) {
      if (scope == TownsquareScope.international) {
        if (resolvedRefs.isEmpty) {
          final TownsquarePhotoUploadBatchResult uploaded =
              await uploadInternationalPostPhotos(photoBytesList);
          if (!uploaded.success) {
            return TownsquarePublishResult(
              success: false,
              errorCode: uploaded.errorCode,
              message: uploaded.message,
              traceId: uploaded.traceId,
            );
          }
          for (final String url in uploaded.urls) {
            if (!resolvedRefs.contains(url) && resolvedRefs.length < 4) {
              resolvedRefs.add(url);
            }
          }
        }
      } else if (scope == TownsquareScope.community) {
        final TownsquarePhotoUploadBatchResult uploaded =
            await uploadCommunityPhotos(photoBytesList);
        if (!uploaded.success) {
          return TownsquarePublishResult(
            success: false,
            errorCode: uploaded.errorCode,
            message: uploaded.message,
            traceId: uploaded.traceId,
          );
        }
        for (final String ref in uploaded.urls) {
          if (!resolvedRefs.contains(ref) && resolvedRefs.length < 4) {
            resolvedRefs.add(ref);
          }
        }
      }
    }
    return publishTownsquarePost(
      scope: scope,
      originScope: originScope,
      channelH: channelH,
      content: content,
      discountPercent: discountPercent,
      postKind: postKind,
      authorSlot: authorSlot,
      photoBytesList: null,
      imageRefs: resolvedRefs.isNotEmpty ? resolvedRefs : null,
      linkedListingId: linkedListingId,
      discountExpiresAtUnix: discountExpiresAtUnix,
      eventTitle: eventTitle,
      eventStartUnix: eventStartUnix,
      eventLocationLabel: eventLocationLabel,
      pinAnnouncement: pinAnnouncement,
      replyToPostId: replyToPostId,
      replyToAuthorPubkey: replyToAuthorPubkey,
    );
  }

  static String _formatEventDayBadge(int unixSeconds) {
    final DateTime dt =
        DateTime.fromMillisecondsSinceEpoch(unixSeconds * 1000, isUtc: true);
    const List<String> weekdays = <String>[
      'MON',
      'TUE',
      'WED',
      'THU',
      'FRI',
      'SAT',
      'SUN',
    ];
    final String dayName = weekdays[(dt.weekday - 1).clamp(0, 6)];
    return '$dayName ${dt.day}';
  }

  void _incrementPostReplyCount(String postId) {
    final int commIdx =
        _communityFeed.indexWhere((TownsquarePostItem p) => p.id == postId);
    if (commIdx >= 0) {
      final TownsquarePostItem cur = _communityFeed[commIdx];
      _communityFeed[commIdx] = cur.copyWith(repliesCount: cur.repliesCount + 1);
      return;
    }
    final int intlIdx =
        _internationalFeed.indexWhere((TownsquarePostItem p) => p.id == postId);
    if (intlIdx >= 0) {
      final TownsquarePostItem cur = _internationalFeed[intlIdx];
      _internationalFeed[intlIdx] =
          cur.copyWith(repliesCount: cur.repliesCount + 1);
    }
  }

  void _enforceMaxPinnedCommunityPosts({int maxExisting = 1}) {
    final List<int> pinnedIndices = <int>[];
    for (int i = 0; i < _communityFeed.length; i++) {
      if (_communityFeed[i].isPinned) {
        pinnedIndices.add(i);
      }
    }
    while (pinnedIndices.length > maxExisting) {
      final int oldestIdx = pinnedIndices.removeLast();
      _communityFeed[oldestIdx] = _communityFeed[oldestIdx].copyWith(
        isPinned: false,
      );
    }
  }

  @override
  List<TownsquareReplyItem> loadTownsquareReplies(String postId) {
    final List<TownsquareReplyItem> raw =
        _townsquareReplies[postId.trim()] ?? const <TownsquareReplyItem>[];
    return List<TownsquareReplyItem>.unmodifiable(
      raw.where(
        (TownsquareReplyItem r) =>
            !_mutedPubkeys.contains(r.authorPubkey.trim().toLowerCase()),
      ),
    );
  }

  @override
  TownsquarePublishResult replyToTownsquarePost({
    required String rootPostId,
    required TownsquareScope scope,
    required String content,
    String? rootAuthorPubkey,
  }) {
    return publishTownsquarePost(
      scope: scope,
      originScope: scope,
      content: content,
      replyToPostId: rootPostId,
      replyToAuthorPubkey: rootAuthorPubkey,
    );
  }

  @override
  TownsquareActionResult repostTownsquarePost({
    required String postId,
    required TownsquareScope scope,
  }) {
    final String traceId = _nextTrace('ts-repost');
    if (isActiveMemberTourist) {
      return TownsquareActionResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Guest visitors cannot repost messages.',
        traceId: traceId,
      );
    }
    final int commIdx =
        _communityFeed.indexWhere((TownsquarePostItem p) => p.id == postId);
    final int intlIdx =
        _internationalFeed.indexWhere((TownsquarePostItem p) => p.id == postId);
    if (commIdx < 0 && intlIdx < 0) {
      return TownsquareActionResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Post could not be found.',
        traceId: traceId,
      );
    }
    if ((commIdx >= 0 && scope != TownsquareScope.community) ||
        (intlIdx >= 0 && scope != TownsquareScope.international)) {
      return TownsquareActionResult(
        success: false,
        errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
        message:
            'Community Privacy Protection blocked reposting across feed scopes.',
        traceId: traceId,
      );
    }
    final bool newlyReposted = _repostedPostIds.add(postId);
    if (!newlyReposted) {
      _repostedPostIds.remove(postId);
    }
    int updatedCount;
    if (commIdx >= 0) {
      final TownsquarePostItem cur = _communityFeed[commIdx];
      updatedCount =
          (cur.repostsCount + (newlyReposted ? 1 : -1)).clamp(0, 999999);
      _communityFeed[commIdx] = cur.copyWith(
        repostsCount: updatedCount,
        isRepostedByMe: newlyReposted,
      );
    } else {
      final TownsquarePostItem cur = _internationalFeed[intlIdx];
      updatedCount =
          (cur.repostsCount + (newlyReposted ? 1 : -1)).clamp(0, 999999);
      _internationalFeed[intlIdx] = cur.copyWith(
        repostsCount: updatedCount,
        isRepostedByMe: newlyReposted,
      );
    }
    return TownsquareActionResult(
      success: true,
      message: newlyReposted ? 'Reposted in this feed.' : 'Repost removed.',
      count: updatedCount,
      active: newlyReposted,
      traceId: traceId,
    );
  }

  bool _isPrivateCommunityMediaRef(String rawUrl) {
    final String lower = rawUrl.trim().toLowerCase();
    for (final CommunitySummaryModel c in _communities) {
      final String? relayHost = _canonicalWssHost(c.relayUrl);
      if (relayHost != null && lower.contains(relayHost)) {
        return true;
      }
      final String? blossomOrigin = _deriveFakeBlossomOriginForCommunity(c);
      if (blossomOrigin != null &&
          lower.contains(blossomOrigin.toLowerCase())) {
        return true;
      }
    }
    return lower.contains('relay.kijiji.example') ||
        lower.contains('kilifi.circular.example');
  }

  @override
  TownsquareActionResult toggleLikeTownsquarePost({
    required String postId,
    required TownsquareScope scope,
  }) {
    final String traceId = _nextTrace('ts-like');
    if (isActiveMemberTourist) {
      return TownsquareActionResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Guest visitors cannot like posts.',
        traceId: traceId,
      );
    }
    final int commIdx =
        _communityFeed.indexWhere((TownsquarePostItem p) => p.id == postId);
    final int intlIdx =
        _internationalFeed.indexWhere((TownsquarePostItem p) => p.id == postId);
    final int trendIdx = _initialInternationalTrendingPosts?.indexWhere(
          (TownsquarePostItem p) => p.id == postId,
        ) ??
        -1;
    if (commIdx < 0 && intlIdx < 0 && trendIdx < 0) {
      return TownsquareActionResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Post could not be found.',
        traceId: traceId,
      );
    }
    if ((commIdx >= 0 && scope != TownsquareScope.community) ||
        ((intlIdx >= 0 || trendIdx >= 0) &&
            scope != TownsquareScope.international)) {
      return TownsquareActionResult(
        success: false,
        errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
        message:
            'Community Privacy Protection blocked reacting across feed scopes.',
        traceId: traceId,
      );
    }
    final bool newlyLiked = _likedPostIds.add(postId);
    if (!newlyLiked) {
      _likedPostIds.remove(postId);
    }
    int updatedCount;
    if (commIdx >= 0) {
      final TownsquarePostItem cur = _communityFeed[commIdx];
      updatedCount =
          (cur.likesCount + (newlyLiked ? 1 : -1)).clamp(0, 999999);
      _communityFeed[commIdx] = cur.copyWith(
        likesCount: updatedCount,
        isLikedByMe: newlyLiked,
      );
    } else if (intlIdx >= 0) {
      final TownsquarePostItem cur = _internationalFeed[intlIdx];
      updatedCount =
          (cur.likesCount + (newlyLiked ? 1 : -1)).clamp(0, 999999);
      _internationalFeed[intlIdx] = cur.copyWith(
        likesCount: updatedCount,
        isLikedByMe: newlyLiked,
      );
    } else {
      final TownsquarePostItem cur =
          _initialInternationalTrendingPosts![trendIdx];
      updatedCount =
          (cur.likesCount + (newlyLiked ? 1 : -1)).clamp(0, 999999);
      _initialInternationalTrendingPosts[trendIdx] = cur.copyWith(
        likesCount: updatedCount,
        isLikedByMe: newlyLiked,
      );
    }
    return TownsquareActionResult(
      success: true,
      message: newlyLiked ? 'Liked.' : 'Like removed.',
      count: updatedCount,
      active: newlyLiked,
      traceId: traceId,
    );
  }

  @override
  String get publicBlossomServerUrl => _publicBlossomServerUrl;

  @override
  bool get showInternationalImages => _showInternationalImages;

  @override
  Set<String> get privateCommunityHosts {
    final Set<String> hosts = <String>{};
    void addHostFromUrl(String? rawUrl) {
      if (rawUrl == null || rawUrl.trim().isEmpty) return;
      final Uri? u = Uri.tryParse(rawUrl.trim());
      if (u != null && u.host.trim().isNotEmpty) {
        hosts.add(u.host.trim().toLowerCase());
      }
    }

    addHostFromUrl(_syncStatus.activeRelayUrl);
    addHostFromUrl(_syncStatus.activeBlossomUrl);
    addHostFromUrl(activeBlossomOriginUrl);
    for (final CommunitySummaryModel c in _communities) {
      addHostFromUrl(c.relayUrl);
      addHostFromUrl(c.blossomUrl);
    }
    return Set<String>.unmodifiable(hosts);
  }

  @override
  TownsquareActionResult configureInternationalMedia({
    String? publicBlossomServerUrl,
    bool? showInternationalImages,
  }) {
    final String traceId = _nextTrace('intl-media');
    if (publicBlossomServerUrl != null) {
      final String? canonical =
          ExternalMediaLinkSanitizer.sanitizePublicBlossomOriginUrl(
        publicBlossomServerUrl,
      );
      if (canonical == null) {
        return TownsquareActionResult(
          success: false,
          errorCode: 'WALLET_LNURL_SSRF_BLOCKED',
          message: 'Enter a valid HTTPS public Blossom server URL.',
          traceId: traceId,
        );
      }
      if (_isPrivateCommunityMediaRef(canonical)) {
        return TownsquareActionResult(
          success: false,
          errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
          message:
              'Private community servers cannot be used as your public International media host.',
          traceId: traceId,
        );
      }
      _publicBlossomServerUrl = canonical;
    }
    if (showInternationalImages != null) {
      _showInternationalImages = showInternationalImages;
    }
    return TownsquareActionResult(
      success: true,
      message: 'International media settings updated.',
      active: _showInternationalImages,
      traceId: traceId,
    );
  }

  @override
  TownsquareActionResult toggleEventRsvp({
    required String eventPostId,
    required bool going,
  }) {
    final String traceId = _nextTrace('ts-rsvp');
    if (isActiveMemberTourist) {
      return TownsquareActionResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Guest visitors cannot RSVP to community events.',
        traceId: traceId,
      );
    }
    final int idx =
        _communityFeed.indexWhere((TownsquarePostItem p) => p.id == eventPostId);
    if (idx < 0 || _communityFeed[idx].kind != TownsquarePostKind.event) {
      return TownsquareActionResult(
        success: false,
        errorCode: 'RELAY_EVENT_NOT_FOUND',
        message: 'Event could not be found.',
        traceId: traceId,
      );
    }
    final bool wasGoing = _rsvpEventPostIds.contains(eventPostId);
    if (going) {
      _rsvpEventPostIds.add(eventPostId);
    } else {
      _rsvpEventPostIds.remove(eventPostId);
    }
    final TownsquarePostItem cur = _communityFeed[idx];
    final int delta = (going == wasGoing) ? 0 : (going ? 1 : -1);
    final int updatedCount = (cur.rsvpGoingCount + delta).clamp(0, 999999);
    _communityFeed[idx] = cur.copyWith(
      rsvpGoingCount: updatedCount,
      isGoing: going,
    );
    return TownsquareActionResult(
      success: true,
      message: going ? 'Marked as Going.' : 'RSVP cancelled.',
      count: updatedCount,
      active: going,
      traceId: traceId,
    );
  }

  @override
  bool toggleSaveTownsquarePost({
    required String postId,
    required bool saved,
  }) {
    final String clean = postId.trim();
    if (clean.isEmpty) return false;
    if (saved) {
      _savedTownsquarePostIds.add(clean);
    } else {
      _savedTownsquarePostIds.remove(clean);
    }
    return saved;
  }

  @override
  Set<String> loadSavedTownsquarePostIds() =>
      Set<String>.unmodifiable(_savedTownsquarePostIds);

  @override
  TownsquareActionResult deleteTownsquarePost({
    required String postId,
    required TownsquareScope scope,
  }) {
    final String traceId = _nextTrace('ts-del');
    final List<TownsquarePostItem> list = scope == TownsquareScope.international
        ? _internationalFeed
        : _communityFeed;
    final int idx = list.indexWhere((TownsquarePostItem p) => p.id == postId);
    if (idx < 0) {
      return TownsquareActionResult(
        success: false,
        errorCode: 'RELAY_EVENT_NOT_FOUND',
        message: 'Post could not be found.',
        traceId: traceId,
      );
    }
    final TownsquarePostItem post = list[idx];
    final bool isOwn = post.authorPubkey != null &&
        (post.authorPubkey == _personalProfile.pubkey ||
            (isMerchantOrStaff && post.authorPubkey == _shopProfile.pubkey));
    if (!isOwn) {
      return TownsquareActionResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'You can only delete your own posts.',
        traceId: traceId,
      );
    }
    list.removeAt(idx);
    _savedTownsquarePostIds.remove(postId);
    _repostedPostIds.remove(postId);
    _rsvpEventPostIds.remove(postId);
    return TownsquareActionResult(
      success: true,
      message: scope == TownsquareScope.international
          ? 'Deletion request sent to public relays.'
          : 'Post deleted from Townsquare.',
      traceId: traceId,
    );
  }

  @override
  TownsquareActionResult moderateTownsquarePost({
    required String postId,
    required String action,
    String? reason,
  }) {
    final String traceId = _nextTrace('ts-mod');
    if (!isActiveMemberSteward) {
      return TownsquareActionResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Only community stewards can moderate Townsquare posts.',
        traceId: traceId,
      );
    }
    final String cleanAction = action.trim().toLowerCase();
    final int idx =
        _communityFeed.indexWhere((TownsquarePostItem p) => p.id == postId);
    if (idx < 0) {
      final bool isIntl = _internationalFeed
          .any((TownsquarePostItem p) => p.id == postId);
      return TownsquareActionResult(
        success: false,
        errorCode: isIntl ? 'RELAY_SCOPE_LEAK_BLOCKED' : 'RELAY_EVENT_NOT_FOUND',
        message: isIntl
            ? 'Steward moderation applies only to local community posts.'
            : 'Post could not be found.',
        traceId: traceId,
      );
    }
    if (cleanAction == 'pin') {
      if (!_communityFeed[idx].isPinned) {
        _enforceMaxPinnedCommunityPosts(maxExisting: 1);
      }
      _communityFeed[idx] = _communityFeed[idx].copyWith(isPinned: true);
      return TownsquareActionResult(
        success: true,
        message: 'Pinned to top of Townsquare.',
        active: true,
        traceId: traceId,
      );
    }
    if (cleanAction == 'unpin') {
      _communityFeed[idx] = _communityFeed[idx].copyWith(isPinned: false);
      return TownsquareActionResult(
        success: true,
        message: 'Unpinned from Townsquare.',
        active: false,
        traceId: traceId,
      );
    }
    if (cleanAction == 'hide') {
      final String cleanReason = (reason ?? '').trim();
      if (cleanReason.isEmpty) {
        return TownsquareActionResult(
          success: false,
          errorCode: 'MODERATION_REPORT_INVALID',
          message: 'Enter a short reason before hiding a post.',
          traceId: traceId,
        );
      }
      if (_hasForbiddenControlOrBidi(cleanReason)) {
        return TownsquareActionResult(
          success: false,
          errorCode: 'WALLET_INVOICE_MALFORMED',
          message: 'Moderation reason contains unsupported control characters.',
          traceId: traceId,
        );
      }
      if (_hasRawHtmlOrScript(cleanReason)) {
        return TownsquareActionResult(
          success: false,
          errorCode: 'CLASSROOM_RAW_HTML_REJECTED',
          message: 'Plain text only — raw HTML or script tags are not allowed.',
          traceId: traceId,
        );
      }
      if (_containsZeroGpsViolation(cleanReason)) {
        return TownsquareActionResult(
          success: false,
          errorCode: 'ZERO_GPS_VIOLATION',
          message: 'Exact GPS coordinates and map links are not allowed.',
          traceId: traceId,
        );
      }
      _hiddenPostIds.add(postId);
      _communityFeed[idx] = _communityFeed[idx].copyWith(isPinned: false);
      return TownsquareActionResult(
        success: true,
        message: 'Post hidden from community Townsquare.',
        active: true,
        traceId: traceId,
      );
    }
    return TownsquareActionResult(
      success: false,
      errorCode: 'MODERATION_REPORT_INVALID',
      message: 'Unsupported moderation action.',
      traceId: traceId,
    );
  }

  @override
  bool toggleMutePubkey({
    required String pubkey,
    required bool muted,
  }) {
    final String clean = pubkey.trim().toLowerCase();
    if (clean.isEmpty) return false;
    if (muted) {
      _mutedPubkeys.add(clean);
    } else {
      _mutedPubkeys.remove(clean);
    }
    return muted;
  }

  @override
  Set<String> loadMutedPubkeys() => Set<String>.unmodifiable(_mutedPubkeys);

  @override
  bool get touristCanPostGeneral => _touristCanPostGeneral;

  @override
  bool get isActiveMemberTourist {
    final List<String> roles = _activeMemberRoles
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toList();
    return roles.isNotEmpty && roles.every((String r) => r == 'tourist');
  }

  @override
  bool get isActiveMemberSteward => _activeMemberRoles.any((String r) {
        final String norm = r.trim().toLowerCase();
        return norm == 'owner' || norm == 'board_admin' || norm == 'moderator';
      });

  @override
  bool get canPublishAnnouncements => _activeMemberRoles.any((String r) {
        final String norm = r.trim().toLowerCase();
        return norm == 'owner' ||
            norm == 'board_admin' ||
            norm == 'moderator' ||
            norm == 'educator';
      });

  @override
  bool get canPublishMerchantDeals => _activeMemberRoles.any((String r) {
        final String norm = r.trim().toLowerCase();
        return norm == 'verified_merchant' ||
            norm == 'merchant_owner' ||
            norm == 'shop_manager';
      });

  bool _canAccessOfficialRoleChannel(String? slug) {
    final Set<String> roles = _activeMemberRoles
        .map((String r) => r.trim().toLowerCase())
        .toSet();
    if (isActiveMemberTourist) return false;
    switch ((slug ?? '').trim().toLowerCase()) {
      case 'merchants':
        return roles.contains('verified_merchant') ||
            roles.contains('shop_manager') ||
            roles.contains('cashier_pos') ||
            roles.contains('owner') ||
            roles.contains('board_admin') ||
            roles.contains('moderator');
      case 'program-mothers':
        return roles.contains('program_member') ||
            roles.contains('educator') ||
            roles.contains('owner') ||
            roles.contains('board_admin') ||
            roles.contains('moderator');
      case 'board-private':
        return roles.contains('owner') ||
            roles.contains('board_admin') ||
            roles.contains('moderator');
      default:
        return roles.contains('owner') || roles.contains('board_admin');
    }
  }

  static final RegExp _communityGroupSlugPattern =
      RegExp(r'^group-[a-z0-9][a-z0-9-]{1,31}$');
  static const Set<String> _reservedOfficialSlugs = <String>{
    'general',
    'announcements',
    'discounts',
    'board-private',
    'program-mothers',
    'merchants',
  };

  @override
  List<ChatGroupModel> loadChatGroups() {
    if (isActiveMemberTourist) {
      return const <ChatGroupModel>[];
    }
    final List<ChatGroupModel> visible = <ChatGroupModel>[];
    for (final ChatGroupModel grp in _chatGroups) {
      if (grp.isArchived) continue;
      if (grp.kind == ChatGroupKind.roleChannel &&
          !_canAccessOfficialRoleChannel(grp.channelSlug)) {
        continue;
      }
      final bool canModerate = grp.kind == ChatGroupKind.communityNip29 &&
          (isActiveMemberSteward || grp.creatorPubkey == _personalProfile.pubkey);
      visible.add(
        grp.copyWith(
          canModerate: canModerate,
          unreadCount: getUnreadCountForThread(grp.id),
        ),
      );
    }
    return List<ChatGroupModel>.unmodifiable(visible);
  }

  @override
  ChatGroupOperationResult createChatGroup({
    required String name,
    required ChatGroupKind kind,
    ChatGroupVisibility visibility = ChatGroupVisibility.openCommunity,
    String description = '',
    List<String> memberPubkeys = const <String>[],
    String? slug,
  }) {
    final String traceId = _nextTrace('grp-create');
    if (isActiveMemberTourist) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Guest visitors cannot create chat groups.',
        traceId: traceId,
      );
    }
    final String cleanName = name.trim();
    final String cleanDesc = description.trim();
    if (cleanName.isEmpty || cleanName.runes.length > 64) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter a group name between 1 and 64 characters.',
        traceId: traceId,
      );
    }
    if (cleanDesc.runes.length > 280) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Description must be 280 characters or fewer.',
        traceId: traceId,
      );
    }
    if (_hasForbiddenControlOrBidi(cleanName) ||
        _hasForbiddenControlOrBidi(cleanDesc)) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Remove unsupported control or hidden formatting characters.',
        traceId: traceId,
      );
    }
    if (_hasRawHtmlOrScript(cleanName) || _hasRawHtmlOrScript(cleanDesc)) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'CLASSROOM_RAW_HTML_REJECTED',
        message: 'Plain text only — raw HTML or script tags are not allowed.',
        traceId: traceId,
      );
    }
    if (_containsZeroGpsViolation(cleanName) ||
        _containsZeroGpsViolation(cleanDesc)) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'ZERO_GPS_VIOLATION',
        message:
            'For your privacy, exact GPS coordinates and map links are not allowed.',
        traceId: traceId,
      );
    }
    if (kind == ChatGroupKind.roleChannel) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Official role groups are managed by the community board.',
        traceId: traceId,
      );
    }
    if (kind == ChatGroupKind.privateE2ee) {
      final Set<String> uniqueParticipants = <String>{
        _personalProfile.pubkey.trim().toLowerCase(),
      };
      for (final String rawPk in memberPubkeys) {
        final String norm = rawPk.trim().toLowerCase();
        if (!_hex64Pattern.hasMatch(norm)) {
          return ChatGroupOperationResult(
            success: false,
            errorCode: 'WALLET_INVOICE_MALFORMED',
            message: 'Every private group participant must have a valid profile ID.',
            traceId: traceId,
          );
        }
        uniqueParticipants.add(norm);
      }
      if (uniqueParticipants.length < 3 || uniqueParticipants.length > 25) {
        return ChatGroupOperationResult(
          success: false,
          errorCode: 'RELAY_CHANNEL_ACL_DENIED',
          message:
              'Private encrypted groups require 3 to 25 total members (choose at least 2 neighbors).',
          traceId: traceId,
        );
      }
      final ChatGroupModel grp = ChatGroupModel(
        id: 'e2ee_grp_${_groupCounter++}',
        name: cleanName,
        kind: ChatGroupKind.privateE2ee,
        visibility: ChatGroupVisibility.inviteOnly,
        description: cleanDesc,
        memberPubkeys: List<String>.unmodifiable(uniqueParticipants),
        memberCount: uniqueParticipants.length,
        creatorPubkey: _personalProfile.pubkey,
        isJoined: true,
        canWrite: true,
        canModerate: false,
        lastMessagePreview: 'Private encrypted group created',
        lastMessageUnix: nowUnix,
      );
      _chatGroups.insert(0, grp);
      return ChatGroupOperationResult(
        success: true,
        group: grp,
        message: 'Private encrypted group "$cleanName" created.',
        traceId: traceId,
      );
    }

    // Community Group (`community_nip29`): rate limit 3/24h + `group-<slug>` validation
    _memberGroupCreationTimestamps.removeWhere(
      (int ts) => (nowUnix - ts) >= 86400,
    );
    if (_memberGroupCreationTimestamps.length >= 3) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'RELAY_RATE_LIMITED',
        message: 'You can create up to 3 community groups per 24 hours.',
        traceId: traceId,
      );
    }
    final String rawSlugSource = (slug != null && slug.trim().isNotEmpty)
        ? slug.trim().toLowerCase()
        : 'group-${cleanName.toLowerCase().replaceAll(RegExp(r'[^a-z0-9]+'), '-').replaceAll(RegExp(r'^-+|-+$'), '')}';
    final String candidateSlug = rawSlugSource.startsWith('group-')
        ? rawSlugSource
        : 'group-$rawSlugSource';
    final String bareSlug = candidateSlug.substring('group-'.length);
    if (!_communityGroupSlugPattern.hasMatch(candidateSlug) ||
        candidateSlug.contains('--') ||
        candidateSlug.endsWith('-') ||
        _reservedOfficialSlugs.contains(bareSlug) ||
        bareSlug.startsWith('classroom-')) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Choose a valid community group name (letters and numbers).',
        traceId: traceId,
      );
    }
    String uniqueSlug = candidateSlug;
    int suffix = 2;
    while (_chatGroups.any((ChatGroupModel g) => g.channelSlug == uniqueSlug)) {
      uniqueSlug = '${candidateSlug.substring(0, candidateSlug.length.clamp(0, 34))}-$suffix';
      suffix++;
    }
    _memberGroupCreationTimestamps.add(nowUnix);
    final ChatGroupVisibility effectiveVis =
        visibility == ChatGroupVisibility.inviteOnly
            ? ChatGroupVisibility.inviteOnly
            : ChatGroupVisibility.openCommunity;
    final ChatGroupModel grp = ChatGroupModel(
      id: uniqueSlug,
      name: cleanName,
      kind: ChatGroupKind.communityNip29,
      visibility: effectiveVis,
      description: cleanDesc,
      channelSlug: uniqueSlug,
      memberPubkeys: <String>[_personalProfile.pubkey],
      memberCount: 1,
      creatorPubkey: _personalProfile.pubkey,
      isJoined: true,
      canWrite: true,
      canModerate: true,
      lastMessagePreview: 'Community group created',
      lastMessageUnix: nowUnix,
    );
    _chatGroups.insert(0, grp);
    return ChatGroupOperationResult(
      success: true,
      group: grp,
      message: 'Community group "$cleanName" created.',
      traceId: traceId,
    );
  }

  @override
  ChatGroupOperationResult joinOrLeaveChatGroup({
    required String groupId,
    required bool join,
  }) {
    final String traceId = _nextTrace('grp-join');
    if (isActiveMemberTourist) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Guest visitors cannot join community groups.',
        traceId: traceId,
      );
    }
    final int idx =
        _chatGroups.indexWhere((ChatGroupModel g) => g.id == groupId);
    if (idx < 0 || _chatGroups[idx].isArchived) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'RELAY_EVENT_NOT_FOUND',
        message: 'Group could not be found.',
        traceId: traceId,
      );
    }
    final ChatGroupModel cur = _chatGroups[idx];
    if (cur.kind == ChatGroupKind.roleChannel) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Official role groups follow your community role automatically.',
        traceId: traceId,
      );
    }
    if (join &&
        cur.visibility == ChatGroupVisibility.inviteOnly &&
        !cur.memberPubkeys.contains(_personalProfile.pubkey)) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'This group is invite-only.',
        traceId: traceId,
      );
    }
    final List<String> updatedMembers = List<String>.of(cur.memberPubkeys);
    int updatedCount = cur.memberCount;
    if (join && !cur.isJoined) {
      if (!updatedMembers.contains(_personalProfile.pubkey)) {
        updatedMembers.add(_personalProfile.pubkey);
      }
      updatedCount = cur.memberCount + 1;
    } else if (!join && cur.isJoined) {
      updatedMembers.remove(_personalProfile.pubkey);
      updatedCount = (cur.memberCount - 1).clamp(0, 999999);
    }
    final ChatGroupModel next = cur.copyWith(
      isJoined: join,
      memberPubkeys: List<String>.unmodifiable(updatedMembers),
      memberCount: updatedCount,
    );
    _chatGroups[idx] = next;
    return ChatGroupOperationResult(
      success: true,
      group: next,
      message: join ? 'Joined ${next.name}.' : 'Left ${next.name}.',
      traceId: traceId,
    );
  }

  @override
  List<GroupChatMessageModel> loadGroupChatMessages(String groupId) {
    if (isActiveMemberTourist) {
      return const <GroupChatMessageModel>[];
    }
    final List<GroupChatMessageModel> list =
        _groupChatMessages[groupId.trim()] ?? const <GroupChatMessageModel>[];
    return List<GroupChatMessageModel>.unmodifiable(
      list.where(
        (GroupChatMessageModel m) =>
            !_mutedPubkeys.contains(m.senderPubkey.trim().toLowerCase()),
      ),
    );
  }

  @override
  GroupMessageOperationResult sendGroupChatMessage({
    required String groupId,
    required String content,
    String? imageUrl,
    String? imageSha256,
    String? imageMime,
    Uint8List? localPhotoBytes,
  }) {
    final String traceId = _nextTrace('grp-send');
    if (isActiveMemberTourist) {
      return GroupMessageOperationResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Guest visitors cannot post in community groups.',
        traceId: traceId,
      );
    }
    final int idx =
        _chatGroups.indexWhere((ChatGroupModel g) => g.id == groupId);
    if (idx < 0 || _chatGroups[idx].isArchived) {
      return GroupMessageOperationResult(
        success: false,
        errorCode: 'RELAY_EVENT_NOT_FOUND',
        message: 'Group could not be found.',
        traceId: traceId,
      );
    }
    final ChatGroupModel grp = _chatGroups[idx];
    if (!grp.isJoined || !grp.canWrite) {
      return GroupMessageOperationResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Join this group first to send messages.',
        traceId: traceId,
      );
    }
    final bool hasAnyImage = imageUrl != null ||
        imageSha256 != null ||
        imageMime != null ||
        (localPhotoBytes != null && localPhotoBytes.isNotEmpty);
    if (grp.kind == ChatGroupKind.privateE2ee && hasAnyImage) {
      return GroupMessageOperationResult(
        success: false,
        errorCode: 'BLOSSOM_CLASS_B2_PLAINTEXT_BLOCKED',
        message: 'Photos are not enabled in private encrypted groups yet.',
        traceId: traceId,
      );
    }
    String? pinnedImgUrl;
    String? cleanSha;
    String? cleanMime;
    if (hasAnyImage) {
      if (imageUrl != null && imageUrl.trim().isNotEmpty) {
        final String trimmedUrl = imageUrl.trim();
        final String? extractedSha = AppRuntimeFacade.extractPinnedBlossomSha256(
          trimmedUrl,
          allowedBlossomOriginUrl: activeBlossomOriginUrl,
        );
        if (activeBlossomOriginUrl == null &&
            trimmedUrl.toLowerCase().startsWith('blossom://') &&
            extractedSha != null) {
          pinnedImgUrl = 'blossom://$extractedSha';
        } else {
          pinnedImgUrl = AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
            trimmedUrl,
            allowedBlossomOriginUrl: activeBlossomOriginUrl,
          );
        }
        if (pinnedImgUrl == null) {
          return GroupMessageOperationResult(
            success: false,
            errorCode: 'BLOSSOM_ORIGIN_INSECURE',
            message: 'Group photo must be hosted on your community media server.',
            traceId: traceId,
          );
        }
      }
      cleanSha = imageSha256?.trim().toLowerCase();
      cleanMime = imageMime?.trim().toLowerCase();
    }
    final String clean = content.trim();
    if ((!hasAnyImage && clean.isEmpty) || utf8.encode(clean).length > 4096) {
      return GroupMessageOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter a message between 1 and 4,096 bytes.',
        traceId: traceId,
      );
    }
    if (clean.isNotEmpty) {
      if (_hasForbiddenControlOrBidi(clean)) {
        return GroupMessageOperationResult(
          success: false,
          errorCode: 'WALLET_INVOICE_MALFORMED',
          message: 'Remove unsupported control or hidden formatting characters.',
          traceId: traceId,
        );
      }
      if (_hasRawHtmlOrScript(clean)) {
        return GroupMessageOperationResult(
          success: false,
          errorCode: 'CLASSROOM_RAW_HTML_REJECTED',
          message: 'Plain text only — raw HTML or script tags are not allowed.',
          traceId: traceId,
        );
      }
      if (_containsZeroGpsViolation(clean)) {
        return GroupMessageOperationResult(
          success: false,
          errorCode: 'ZERO_GPS_VIOLATION',
          message:
              'For your privacy, exact GPS coordinates and map links are not allowed.',
          traceId: traceId,
        );
      }
    }
    final GroupChatMessageModel msg = GroupChatMessageModel(
      id: 'gmsg_${_groupMsgCounter++}',
      groupId: groupId,
      senderPubkey: _personalProfile.pubkey,
      senderName: _personalProfile.displayName,
      senderInitials: _personalProfile.initials,
      body: clean,
      timestampLabel: formatDmClockTime(nowUnix),
      createdAtUnix: nowUnix,
      isOutgoing: true,
      protocolLabel: grp.kind == ChatGroupKind.privateE2ee
          ? 'Private Group · E2EE'
          : (grp.kind == ChatGroupKind.roleChannel
              ? 'Role Group'
              : 'Community Group'),
      imageUrl: pinnedImgUrl,
      imageSha256: cleanSha,
      imageMime: cleanMime,
      localPhotoBytes: localPhotoBytes,
    );
    _groupChatMessages
        .putIfAbsent(groupId, () => <GroupChatMessageModel>[])
        .add(msg);
    _chatGroups[idx] = grp.copyWith(
      lastMessagePreview: clean.isNotEmpty ? clean : 'Photo',
      lastMessageUnix: nowUnix,
    );
    markChatThreadRead(groupId);
    return GroupMessageOperationResult(
      success: true,
      chatMessage: msg,
      message: 'Message sent.',
      traceId: traceId,
    );
  }

  @override
  ChatGroupOperationResult archiveChatGroup({
    required String groupId,
    required String reason,
  }) {
    final String traceId = _nextTrace('grp-archive');
    if (isActiveMemberTourist) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Guest visitors cannot archive community groups.',
        traceId: traceId,
      );
    }
    final int idx =
        _chatGroups.indexWhere((ChatGroupModel g) => g.id == groupId);
    if (idx < 0) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'RELAY_EVENT_NOT_FOUND',
        message: 'Group could not be found.',
        traceId: traceId,
      );
    }
    final ChatGroupModel grp = _chatGroups[idx];
    if (grp.kind != ChatGroupKind.communityNip29) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Only member community groups can be archived here.',
        traceId: traceId,
      );
    }
    final bool authorized = isActiveMemberSteward ||
        grp.creatorPubkey == _personalProfile.pubkey;
    if (!authorized) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Only community stewards or the group creator can archive this group.',
        traceId: traceId,
      );
    }
    final String cleanReason = reason.trim();
    if (cleanReason.isEmpty) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'MODERATION_REPORT_INVALID',
        message: 'Enter a short reason before archiving this group.',
        traceId: traceId,
      );
    }
    if (_hasForbiddenControlOrBidi(cleanReason)) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Remove unsupported control or hidden formatting characters.',
        traceId: traceId,
      );
    }
    if (_hasRawHtmlOrScript(cleanReason)) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'CLASSROOM_RAW_HTML_REJECTED',
        message: 'Plain text only — raw HTML or script tags are not allowed.',
        traceId: traceId,
      );
    }
    if (_containsZeroGpsViolation(cleanReason)) {
      return ChatGroupOperationResult(
        success: false,
        errorCode: 'ZERO_GPS_VIOLATION',
        message:
            'For your privacy, exact GPS coordinates and map links are not allowed.',
        traceId: traceId,
      );
    }
    final ChatGroupModel archived = grp.copyWith(isArchived: true);
    _chatGroups[idx] = archived;
    return ChatGroupOperationResult(
      success: true,
      group: archived,
      message: 'Community group archived.',
      traceId: traceId,
    );
  }

  @override
  void markChatThreadRead(String threadId) {
    final String clean = threadId.trim();
    if (clean.isEmpty) return;
    final List<GroupChatMessageModel>? grpMsgs = _groupChatMessages[clean];
    if (grpMsgs != null) {
      for (final GroupChatMessageModel m in grpMsgs) {
        if (!m.isOutgoing) {
          _readChatMessageIds.add(m.id);
        }
      }
      return;
    }
    for (final PrivateDmMessage dm in _privateDms) {
      if (dm.peerPubkey == clean && !dm.isOutgoing) {
        _readChatMessageIds.add(dm.id);
      }
    }
  }

  @override
  int getUnreadCountForThread(String threadId) {
    final String clean = threadId.trim();
    if (clean.isEmpty) return 0;
    final List<GroupChatMessageModel>? grpMsgs = _groupChatMessages[clean];
    if (grpMsgs != null) {
      return grpMsgs
          .where(
            (GroupChatMessageModel m) =>
                !m.isOutgoing && !_readChatMessageIds.contains(m.id),
          )
          .length;
    }
    return _privateDms
        .where(
          (PrivateDmMessage dm) =>
              dm.peerPubkey == clean &&
              !dm.isOutgoing &&
              !isClassroomProgressEnvelope(dm.body) &&
              !_readChatMessageIds.contains(dm.id),
        )
        .length;
  }

  @override
  int get totalUnreadChatsCount {
    int total = _privateDms
        .where(
          (PrivateDmMessage dm) =>
              !dm.isOutgoing &&
              !isClassroomProgressEnvelope(dm.body) &&
              !_readChatMessageIds.contains(dm.id),
        )
        .length;
    for (final ChatGroupModel grp in loadChatGroups()) {
      if (grp.isJoined && !grp.isArchived) {
        total += getUnreadCountForThread(grp.id);
      }
    }
    return total;
  }

  MarketProductItem _hydrateListingPhoto(MarketProductItem p) {
    final List<String> refs = p.effectiveImageRefs;
    final List<Uint8List> hydratedPhotos = <Uint8List>[];
    for (final String ref in refs) {
      final String? digest = AppRuntimeFacade.extractBlossomSha256(ref);
      final Uint8List? cached =
          digest != null ? _listingPhotoCache.get(digest) : null;
      if (cached != null) {
        hydratedPhotos.add(cached);
      }
    }
    final Uint8List? firstPhoto =
        hydratedPhotos.isNotEmpty ? hydratedPhotos.first : null;
    final bool ownListing = p.merchantPubkey == _personalProfile.pubkey ||
        (isMerchantOrStaff && p.merchantPubkey == _shopProfile.pubkey);

    return p.copyWith(
      photoBytes: firstPhoto,
      clearPhotoBytes: firstPhoto == null,
      photoBytesList: List<Uint8List>.unmodifiable(hydratedPhotos),
      isOwnListing: ownListing,
    );
  }

  @override
  List<MarketProductItem> loadMarketProducts() => loadMarketListings();

  @override
  List<MarketProductItem> loadMarketListings() =>
      List<MarketProductItem>.unmodifiable(
        _products.map(_hydrateListingPhoto),
      );

  @override
  int get cachedListingPhotoCount => _listingPhotoCache.count;

  @override
  MarketListingPublishResult publishMarketListing({
    required String title,
    String description = '',
    required int priceSats,
    String? priceAmountStr,
    String? currency,
    String? category,
    String? discountLabel,
    Uint8List? photoBytes,
    List<Uint8List>? photoBytesList,
    List<String>? retainedImageRefs,
    List<String>? tags,
    MarketStockMode stockMode = MarketStockMode.singleItem,
    MarketFulfillmentMode fulfillmentMode = MarketFulfillmentMode.pickup,
    MarketPaymentPreference paymentPreference =
        MarketPaymentPreference.payAtPickup,
    String? pickupArea,
    String? listingId,
    ProfileSlot? authorSlot,
    bool? isShopSlot,
  }) {
    final String traceId = _nextTrace('mkt-pub');
    if (isWebSurface) {
      return MarketListingPublishResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Publishing market listings requires your phone app.',
        traceId: traceId,
      );
    }

    final String cleanTitle = title.trim();
    if (cleanTitle.isEmpty || cleanTitle.runes.length > 80) {
      return MarketListingPublishResult(
        success: false,
        errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
        message: 'Product name must be between 1 and 80 characters.',
        traceId: traceId,
      );
    }

    final String cleanDesc = description.trim();
    if (cleanDesc.runes.length > 500) {
      return MarketListingPublishResult(
        success: false,
        errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
        message: 'Short description must be 500 characters or fewer.',
        traceId: traceId,
      );
    }

    if (priceSats < 1 || priceSats > maxBolt11AmountSats) {
      return MarketListingPublishResult(
        success: false,
        errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
        message: 'Price must be between 1 sat and 100,000,000 sats.',
        traceId: traceId,
      );
    }

    final List<String> activeCategories =
        loadActiveCommunity().effectiveMarketCategories;
    final String? cleanCategory =
        (category == null || category.trim().isEmpty) ? null : category.trim();
    if (cleanCategory == null || !activeCategories.contains(cleanCategory)) {
      return MarketListingPublishResult(
        success: false,
        errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
        message: 'Please select a category for your listing.',
        traceId: traceId,
      );
    }

    final ProfileSlot resolvedSlot = authorSlot ??
        (isShopSlot != null
            ? (isShopSlot ? ProfileSlot.shop : ProfileSlot.personal)
            : ProfileSlot.personal);
    final bool useShop = resolvedSlot == ProfileSlot.shop && isMerchantOrStaff;

    final String? cleanDiscount =
        (discountLabel == null || discountLabel.trim().isEmpty)
            ? null
            : discountLabel.trim();
    if (cleanDiscount != null) {
      if (cleanDiscount.runes.length > 28) {
        return MarketListingPublishResult(
          success: false,
          errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
          message: 'Discount badge must be 28 characters or fewer.',
          traceId: traceId,
        );
      }
      if (!useShop &&
          AppRuntimeFacade.containsReservedMarketDiscountWord(cleanDiscount)) {
        return MarketListingPublishResult(
          success: false,
          errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
          message:
              'Discount badges cannot use reserved trust words like Verified, Official, Steward, Admin, or Moderator.',
          traceId: traceId,
        );
      }
    }

    final String? cleanPickupArea =
        (pickupArea == null || pickupArea.trim().isEmpty)
            ? null
            : pickupArea.trim();
    if (cleanPickupArea != null && cleanPickupArea.runes.length > 48) {
      return MarketListingPublishResult(
        success: false,
        errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
        message: 'Pickup neighborhood must be 48 characters or fewer.',
        traceId: traceId,
      );
    }

    final List<String> cleanTags = <String>[];
    if (tags != null) {
      for (final String rawTag in tags) {
        if (rawTag.trim().isEmpty) continue;
        final String? normalized =
            AppRuntimeFacade.normalizeAndValidateMarketTag(rawTag);
        if (normalized == null) {
          return MarketListingPublishResult(
            success: false,
            errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
            message:
                'Search tags must be 2–24 letters, numbers, or hyphens and cannot use reserved trust words.',
            traceId: traceId,
          );
        }
        if (!cleanTags.contains(normalized)) {
          if (cleanTags.length >= 5) {
            return MarketListingPublishResult(
              success: false,
              errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
              message: 'You can add up to 5 search tags.',
              traceId: traceId,
            );
          }
          cleanTags.add(normalized);
        }
      }
    }

    final List<String> checkedFields = <String>[
      cleanTitle,
      cleanDesc,
      if (cleanDiscount != null) cleanDiscount,
      if (cleanPickupArea != null) cleanPickupArea,
      ...cleanTags,
    ];
    for (final String f in checkedFields) {
      if (_containsHtmlOrBidiViolation(f)) {
        return MarketListingPublishResult(
          success: false,
          errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
          message: 'Listing text contains disallowed characters.',
          traceId: traceId,
        );
      }
      if (_containsZeroGpsViolation(f)) {
        return MarketListingPublishResult(
          success: false,
          errorCode: 'ZERO_GPS_VIOLATION',
          message:
              'For your privacy, exact GPS coordinates and map links are not allowed.',
          traceId: traceId,
        );
      }
    }

    final List<Uint8List> inputPhotos = <Uint8List>[
      if (photoBytesList != null && photoBytesList.isNotEmpty)
        ...photoBytesList.take(4)
      else if (photoBytes != null)
        photoBytes,
    ];
    final List<String> imageRefs = <String>[];
    for (final Uint8List rawPhoto in inputPhotos) {
      Uint8List? sanitizedBytes;
      try {
        final PickedProfileImage sanitized = sanitizePickedImageBytes(rawPhoto);
        sanitizedBytes = sanitized.bytes;
        final String digest = sha256Hex(sanitizedBytes);
        imageRefs.add('blossom://$digest');
        _listingPhotoCache.putOwnedCopy(digest, sanitizedBytes);
      } on ImageValidationException catch (e) {
        return MarketListingPublishResult(
          success: false,
          errorCode: e.errorCode,
          message: e.message,
          traceId: traceId,
        );
      } on FormatException catch (e) {
        return MarketListingPublishResult(
          success: false,
          errorCode: 'IMAGE_FORMAT_UNSUPPORTED',
          message: e.message,
          traceId: traceId,
        );
      } finally {
        AppRuntimeFacade.zeroizeByteBuffer(sanitizedBytes);
      }
    }
    final String? imageRef = imageRefs.isNotEmpty ? imageRefs.first : null;

    final int seq = _productCounter++;
    final String effectiveListingId =
        (listingId != null && listingId.trim().isNotEmpty)
            ? listingId.trim().toLowerCase()
            : 'lst_${seq.toRadixString(16).padLeft(16, '0')}';
    final UserProfileModel author = useShop ? _shopProfile : _personalProfile;
    final String effectiveCurrency =
        (currency == null || currency.trim().isEmpty)
            ? 'SAT'
            : currency.trim().toUpperCase();
    final String effectiveAmountStr =
        (priceAmountStr == null || priceAmountStr.trim().isEmpty)
            ? '$priceSats'
            : priceAmountStr.trim();

    // Preserve existing imageRefs on Edit (`C2`) when caller supplies retainedImageRefs or no new photos
    final MarketProductItem? existingItem = _products.cast<MarketProductItem?>().firstWhere(
          (MarketProductItem? p) =>
              p != null &&
              p.listingId == effectiveListingId &&
              p.merchantPubkey == author.pubkey,
          orElse: () => null,
        );
    final List<String> finalImageRefs = <String>[...imageRefs];
    if (retainedImageRefs != null) {
      for (final String rawRef in retainedImageRefs) {
        final String cleanRef = rawRef.trim();
        if (cleanRef.isNotEmpty &&
            !finalImageRefs.contains(cleanRef) &&
            finalImageRefs.length < 4) {
          finalImageRefs.add(cleanRef);
        }
      }
    } else if (finalImageRefs.isEmpty && existingItem != null) {
      finalImageRefs.addAll(existingItem.effectiveImageRefs.take(4));
    }
    final String? finalImageRef =
        finalImageRefs.isNotEmpty ? finalImageRefs.first : imageRef;

    // Store photoBytes: null on the record and resolve dynamically from _listingPhotoCache
    // (matching RustFfiRuntimeFacade) so evicted/wiped entries degrade cleanly to null (`CR-FT2-02`).
    final MarketProductItem storedItem = MarketProductItem(
      id: existingItem?.id ?? 'prod_$seq',
      listingId: effectiveListingId,
      name: cleanTitle,
      description: cleanDesc,
      merchantName: author.displayName,
      merchantPubkey: author.pubkey,
      priceSats: priceSats,
      priceAmountStr: effectiveAmountStr,
      currency: effectiveCurrency,
      category: cleanCategory,
      discountTag: cleanDiscount,
      imageRef: finalImageRef,
      imageRefs: List<String>.unmodifiable(finalImageRefs),
      photoBytes: null,
      photoBytesList: const <Uint8List>[],
      tags: List<String>.unmodifiable(cleanTags),
      stockMode: stockMode,
      fulfillmentMode: fulfillmentMode,
      paymentPreference: paymentPreference,
      status: existingItem?.status ?? MarketListingStatus.available,
      pickupArea: cleanPickupArea,
      expiresAtUnix: useShop ? null : (nowUnix + 30 * 86400),
      authorSlot: useShop ? ProfileSlot.shop : ProfileSlot.personal,
      isOwnListing: true,
      isVerifiedMerchant: useShop,
      isVerifiedMerchantDiscount: useShop && cleanDiscount != null,
    );

    _products.removeWhere(
      (MarketProductItem p) =>
          p.listingId == effectiveListingId &&
          p.merchantPubkey == author.pubkey,
    );
    _products.insert(0, storedItem);
    final MarketProductItem hydratedItem = _hydrateListingPhoto(storedItem);

    final List<List<String>> eventTags = <List<String>>[
      <String>['-'],
      <String>['d', effectiveListingId],
      <String>[
        'listing_type',
        useShop ? 'verified_merchant' : 'member_p2p',
      ],
      <String>['title', cleanTitle],
      <String>['summary', cleanDesc],
      <String>['price', effectiveAmountStr, effectiveCurrency],
      <String>['sats', '$priceSats'],
      <String>['stock', stockMode.wireName],
      <String>['fulfillment', fulfillmentMode.wireName],
      <String>['payment', paymentPreference.wireName],
      <String>['status', storedItem.status.wireName],
      if (cleanPickupArea != null) <String>['location', cleanPickupArea],
      <String>['t', cleanCategory],
      for (final String tag in cleanTags) <String>['t', tag],
      if (cleanDiscount != null) <String>['discount', cleanDiscount],
      for (final String ref in finalImageRefs) <String>['image', ref],
    ];
    final String rawJson = jsonEncode(<String, dynamic>{
      'id': storedItem.id,
      'pubkey': author.pubkey,
      'created_at': nowUnix,
      'kind': 30402,
      'tags': eventTags,
      'content': cleanDesc,
    });
    return MarketListingPublishResult(
      success: true,
      listing: hydratedItem,
      rawEventJson: rawJson,
      message: 'Listing published to $communityShortName.',
      traceId: traceId,
    );
  }

  @override
  Future<MarketListingPublishResult> publishMarketListingWithPhotos({
    required String title,
    String description = '',
    required int priceSats,
    String? priceAmountStr,
    String? currency,
    String? category,
    String? discountLabel,
    Uint8List? photoBytes,
    List<Uint8List>? photoBytesList,
    List<String>? retainedImageRefs,
    List<String>? tags,
    MarketStockMode stockMode = MarketStockMode.singleItem,
    MarketFulfillmentMode fulfillmentMode = MarketFulfillmentMode.pickup,
    MarketPaymentPreference paymentPreference =
        MarketPaymentPreference.payAtPickup,
    String? pickupArea,
    String? listingId,
    ProfileSlot? authorSlot,
    bool? isShopSlot,
  }) async {
    final List<Uint8List> inputPhotos = <Uint8List>[
      if (photoBytesList != null && photoBytesList.isNotEmpty)
        ...photoBytesList.take(4)
      else if (photoBytes != null)
        photoBytes,
    ];
    final List<String> finalRetained = <String>[];
    if (inputPhotos.isNotEmpty) {
      final TownsquarePhotoUploadBatchResult uploaded =
          await uploadCommunityPhotos(inputPhotos);
      if (!uploaded.success) {
        return MarketListingPublishResult(
          success: false,
          errorCode: uploaded.errorCode,
          message: uploaded.message,
          traceId: uploaded.traceId,
        );
      }
      finalRetained.addAll(uploaded.urls);
    }
    if (retainedImageRefs != null) {
      for (final String rawRef in retainedImageRefs) {
        final String clean = rawRef.trim();
        if (clean.isNotEmpty &&
            !finalRetained.contains(clean) &&
            finalRetained.length < 4) {
          finalRetained.add(clean);
        }
      }
    }
    return publishMarketListing(
      title: title,
      description: description,
      priceSats: priceSats,
      priceAmountStr: priceAmountStr,
      currency: currency,
      category: category,
      discountLabel: discountLabel,
      photoBytes: null,
      photoBytesList: null,
      retainedImageRefs: finalRetained.isNotEmpty || retainedImageRefs != null
          ? finalRetained
          : null,
      tags: tags,
      stockMode: stockMode,
      fulfillmentMode: fulfillmentMode,
      paymentPreference: paymentPreference,
      pickupArea: pickupArea,
      listingId: listingId,
      authorSlot: authorSlot,
      isShopSlot: isShopSlot,
    );
  }

  @override
  MarketListingPublishResult updateMarketListingStatus(
    String listingId,
    MarketListingStatus status,
  ) {
    final String traceId = _nextTrace('mkt-status');
    final String cleanId = listingId.trim();
    final int idx = _products.indexWhere(
      (MarketProductItem p) => p.listingId == cleanId || p.id == cleanId,
    );
    if (idx < 0) {
      return MarketListingPublishResult(
        success: false,
        errorCode: 'MARKETPLACE_LISTING_NOT_FOUND',
        message: 'Listing could not be found.',
        traceId: traceId,
      );
    }
    final MarketProductItem existing = _products[idx];
    final bool own = existing.merchantPubkey == _personalProfile.pubkey ||
        (isMerchantOrStaff && existing.merchantPubkey == _shopProfile.pubkey);
    if (!own) {
      return MarketListingPublishResult(
        success: false,
        errorCode: 'AUTHORIZATION_DENIED',
        message: 'Only the listing owner can change its status.',
        traceId: traceId,
      );
    }
    final MarketProductItem updated = existing.copyWith(status: status);
    _products[idx] = updated;
    return MarketListingPublishResult(
      success: true,
      listing: _hydrateListingPhoto(updated),
      message: 'Listing marked ${status.label}.',
      traceId: traceId,
    );
  }

  @override
  MarketListingPublishResult renewMarketListing(String listingId) {
    final String traceId = _nextTrace('mkt-renew');
    final String cleanId = listingId.trim();
    final int idx = _products.indexWhere(
      (MarketProductItem p) => p.listingId == cleanId || p.id == cleanId,
    );
    if (idx < 0) {
      return MarketListingPublishResult(
        success: false,
        errorCode: 'MARKETPLACE_LISTING_NOT_FOUND',
        message: 'Listing could not be found.',
        traceId: traceId,
      );
    }
    final MarketProductItem existing = _products[idx];
    final bool own = existing.merchantPubkey == _personalProfile.pubkey ||
        (isMerchantOrStaff && existing.merchantPubkey == _shopProfile.pubkey);
    if (!own) {
      return MarketListingPublishResult(
        success: false,
        errorCode: 'AUTHORIZATION_DENIED',
        message: 'Only the listing owner can renew it.',
        traceId: traceId,
      );
    }
    if (existing.authorSlot == ProfileSlot.shop ||
        existing.isVerifiedShopListing) {
      return MarketListingPublishResult(
        success: false,
        errorCode: 'MARKETPLACE_LISTING_TYPE_INVALID',
        message: 'Verified shop listings do not expire and cannot be renewed.',
        traceId: traceId,
      );
    }
    final MarketProductItem renewed = existing.copyWith(
      expiresAtUnix: nowUnix + 30 * 86400,
    );
    _products.removeAt(idx);
    _products.insert(0, renewed);
    return MarketListingPublishResult(
      success: true,
      listing: _hydrateListingPhoto(renewed),
      message: 'Listing renewed for 30 days.',
      traceId: traceId,
    );
  }

  @override
  MarketListingPublishResult deleteMarketListing(String listingId) {
    final String traceId = _nextTrace('mkt-delete');
    final String cleanId = listingId.trim();
    final int idx = _products.indexWhere(
      (MarketProductItem p) => p.listingId == cleanId || p.id == cleanId,
    );
    if (idx < 0) {
      return MarketListingPublishResult(
        success: false,
        errorCode: 'MARKETPLACE_LISTING_NOT_FOUND',
        message: 'Listing could not be found.',
        traceId: traceId,
      );
    }
    final MarketProductItem existing = _products[idx];
    final bool own = existing.merchantPubkey == _personalProfile.pubkey ||
        (isMerchantOrStaff && existing.merchantPubkey == _shopProfile.pubkey);
    if (!own) {
      return MarketListingPublishResult(
        success: false,
        errorCode: 'AUTHORIZATION_DENIED',
        message: 'Only the listing owner can delete it.',
        traceId: traceId,
      );
    }
    _products.removeAt(idx);
    return MarketListingPublishResult(
      success: true,
      message: 'Listing removed from Market.',
      traceId: traceId,
    );
  }

  @override
  MarketProductItem addMarketProduct({
    required String name,
    required int priceSats,
    required String category,
    bool hasTenPercentDeal = false,
  }) {
    final List<String> activeCategories =
        loadActiveCommunity().effectiveMarketCategories;
    final String mappedCat = switch (category.trim()) {
      'Produce' || 'Pantry' => 'Food & Groceries',
      'Craft' => 'Crafts',
      final String c
          when activeCategories.contains(c) ||
              marketListingCategories.contains(c) =>
        c,
      _ => 'Other',
    };
    final MarketListingPublishResult res = publishMarketListing(
      title: name,
      priceSats: priceSats,
      category: mappedCat,
      discountLabel: hasTenPercentDeal ? '10% off' : null,
    );
    if (res.success && res.listing != null) {
      return res.listing!;
    }
    final int id = _productCounter++;
    final MarketProductItem item = MarketProductItem(
      id: 'prod_$id',
      name: name.trim(),
      merchantName: shopName,
      merchantPubkey: activeShopPubkey,
      priceSats: priceSats,
      category: mappedCat,
      discountTag: hasTenPercentDeal ? '10% off' : null,
    );
    _products.insert(0, item);
    return item;
  }

  @override
  List<MarketMerchantItem> loadMarketMerchants() {
    if (_isLiveCommunityMode) {
      return List<MarketMerchantItem>.unmodifiable(_liveCommunityMapMerchants);
    }
    int countForPubkey(String pk) => _products
        .where((MarketProductItem p) => p.merchantPubkey == pk)
        .length;
    String? discountForPubkey(String pk) {
      for (final MarketProductItem p in _products) {
        if (p.merchantPubkey == pk &&
            p.discountTag != null &&
            p.discountTag!.trim().isNotEmpty) {
          return p.discountTag!.trim();
        }
      }
      return null;
    }

    return <MarketMerchantItem>[
      MarketMerchantItem(
        id: 'merch_1',
        name: shopName,
        merchantPubkey: activeShopPubkey,
        specialty: 'Fresh Vegetables, Fruits & Daily Groceries',
        neighborhood:
            _shopProfile.neighborhoodLabel ?? 'Community Center · Stall #4',
        acceptsSpark: true,
        verified: true,
        verifiedByCommunity: true,
        avatarUrl: AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
          _shopProfile.pictureUrl,
          allowedBlossomOriginUrl: activeBlossomOriginUrl,
        ),
        activeDiscountBadge: discountForPubkey(activeShopPubkey),
        lat: -1.1462,
        lon: 36.9605,
        hasPublicMapPin: true,
        productCount: countForPubkey(activeShopPubkey),
      ),
      MarketMerchantItem(
        id: 'merch_2',
        name: 'Local Grain Mill',
        merchantPubkey: danielPubkey,
        specialty: 'Stone-Ground Unga, Beans & Millet',
        neighborhood: 'Market Square Road',
        acceptsSpark: true,
        verified: true,
        verifiedByCommunity: true,
        activeDiscountBadge: discountForPubkey(danielPubkey),
        lat: -1.1445,
        lon: 36.9632,
        hasPublicMapPin: true,
        productCount: countForPubkey(danielPubkey),
      ),
      MarketMerchantItem(
        id: 'merch_3',
        name: 'Community Tailors Collective',
        merchantPubkey: tailorsPubkey,
        specialty: 'School Uniforms, Baby Wraps & Repairs',
        neighborhood: 'Craft Annex',
        acceptsSpark: true,
        verified: true,
        verifiedByCommunity: true,
        activeDiscountBadge: discountForPubkey(tailorsPubkey),
        lat: -1.1484,
        lon: 36.9576,
        hasPublicMapPin: true,
        productCount: countForPubkey(tailorsPubkey),
      ),
    ];
  }

  @override
  List<MarketMerchantItem> loadRegionalMapMerchants() {
    if (_isLiveCommunityMode) {
      return List<MarketMerchantItem>.unmodifiable(_liveRegionalMapMerchants);
    }
    return const <MarketMerchantItem>[
      MarketMerchantItem(
        id: 'osm_ruiru_1',
        name: 'Ruiru Bitcoin Roastery',
        specialty: 'Coffee, Pastries & Lightning Wi-Fi',
        neighborhood: 'Ruiru-Kimbo Bypass',
        openingHours: 'Mo-Sa 07:00-19:00',
        acceptsSpark: false,
        acceptsLightning: true,
        acceptsOnchain: true,
        verified: false,
        verifiedByCommunity: false,
        source: 'osm_external',
        osmNodeId: 9001001,
        lat: -1.1498,
        lon: 36.9648,
        hasPublicMapPin: true,
        productCount: 0,
      ),
    ];
  }

  @override
  List<MarketMerchantItem> loadAllMapMerchants() =>
      AppRuntimeFacade.mergeAndDeduplicateMapMerchants(
        loadMarketMerchants(),
        loadRegionalMapMerchants(),
      );

  @override
  CommunityMapConfig? loadCommunityMapConfig() {
    if (_mapConfigOverride != null) {
      return _mapConfigOverride;
    }
    if (_isLiveCommunityMode) {
      return null;
    }
    return const CommunityMapConfig(
      tileProxyEnabled: true,
      centerLat: -1.1462,
      centerLon: 36.9605,
      defaultZoom: 14.5,
      minZoom: 10.0,
      maxZoom: 17.0,
      southLat: -1.19,
      westLon: 36.91,
      northLat: -1.10,
      eastLon: 37.01,
      radiusMeters: 5000,
    );
  }

  @override
  Future<bool> refreshCommunityMapMerchants() async {
    if (_refreshMapOverride != null) {
      return _refreshMapOverride();
    }
    return true;
  }

  /// Test helper: updates live map config & pins deterministically in offline tests.
  void setLiveMapDataForTest({
    CommunityMapConfig? mapConfig,
    bool clearMapConfig = false,
    List<MarketMerchantItem>? communityMerchants,
    List<MarketMerchantItem>? regionalMerchants,
  }) {
    if (clearMapConfig) {
      _mapConfigOverride = null;
    } else if (mapConfig != null) {
      _mapConfigOverride = mapConfig;
    }
    if (communityMerchants != null) {
      _liveCommunityMapMerchants
        ..clear()
        ..addAll(communityMerchants);
    }
    if (regionalMerchants != null) {
      _liveRegionalMapMerchants
        ..clear()
        ..addAll(regionalMerchants);
    }
  }

  /// Test helper: appends an unread incoming group chat message for notification tests.
  void addIncomingGroupMessageForTest({
    required String groupId,
    required String senderPubkey,
    required String senderName,
    required String body,
    int? createdAtUnix,
  }) {
    final List<GroupChatMessageModel> list = _groupChatMessages.putIfAbsent(
      groupId,
      () => <GroupChatMessageModel>[],
    );
    final int ts = createdAtUnix ?? nowUnix;
    list.add(
      GroupChatMessageModel(
        id: 'gmsg_in_${_groupMsgCounter++}',
        groupId: groupId,
        senderPubkey: senderPubkey,
        senderName: senderName,
        senderInitials: _initialsForDisplayName(senderName),
        body: body,
        timestampLabel: formatDmClockTime(ts),
        createdAtUnix: ts,
        isOutgoing: false,
        protocolLabel: 'Community Group',
      ),
    );
  }

  /// Test helper: appends an incoming neighbor reply on a Townsquare post for notification tests.
  void addIncomingTownsquareReplyForTest({
    required String rootPostId,
    required String authorPubkey,
    required String authorName,
    required String body,
    int? createdAtUnix,
  }) {
    final List<TownsquareReplyItem> list = _townsquareReplies.putIfAbsent(
      rootPostId,
      () => <TownsquareReplyItem>[],
    );
    final int ts = createdAtUnix ?? nowUnix;
    list.add(
      TownsquareReplyItem(
        id: 'ts_reply_in_${_replyCounter++}',
        rootPostId: rootPostId,
        authorPubkey: authorPubkey,
        authorName: authorName,
        authorInitials: _initialsForDisplayName(authorName),
        body: body,
        timestampLabel: formatFeedTimestamp(ts, nowUnix: nowUnix),
        createdAtUnix: ts,
      ),
    );
  }

  /// Test helper: seeds a Steward-visible confidential moderation report.
  void addReceivedConfidentialReportForTest(ConfidentialReportSummary report) {
    _receivedConfidentialReports.insert(0, report);
  }

  /// Test helper: updates active member roles dynamically for role-access testing.
  void setActiveMemberRolesForTest(List<String> roles) {
    _activeMemberRoles
      ..clear()
      ..addAll(roles);
  }

  /// Test helper: marks an earned certificate's Learn & Earn reward as paid.
  void markCertificateRewardPaidForTest(String certificateId) {
    for (int i = 0; i < _classroomCertificates.length; i++) {
      if (_classroomCertificates[i].certificateId == certificateId) {
        final ClassroomCertificateModel updated =
            _classroomCertificates[i].copyWith(
          rewardStatus: ClassroomRewardStatus.paid,
        );
        _classroomCertificates[i] = updated;
        for (int c = 0; c < _classroomCourses.length; c++) {
          if (_classroomCourses[c].id == updated.courseId) {
            _classroomCourses[c] = _classroomCourses[c].copyWith(
              rewardStatus: ClassroomRewardStatus.paid,
            );
          }
        }
        return;
      }
    }
  }

  /// Test helper: count of automatically queued encrypted NIP-17 progress receipts.
  int get queuedProgressReceiptsCountForTest => _queuedProgressReceipts.length;

  /// Test helper: count of encrypted Educator Homework / Q&A submissions.
  int get submittedHomeworkCountForTest => _submittedHomework.length;

  /// Test helper: injects a peer's visible course certificate badge for PublicProfileSheet tests.
  void injectPeerCertificateForTest(
    String pubkey,
    ClassroomCertificateModel certificate,
  ) {
    _peerCertificates
        .putIfAbsent(pubkey, () => <ClassroomCertificateModel>[])
        .add(certificate);
  }

  @override
  List<String> loadActiveMemberRoles() =>
      List<String>.unmodifiable(_activeMemberRoles);

  @override
  List<ClassroomCourseModel> loadClassroomCourses({
    List<String>? callerRolesOverride,
  }) {
    final List<String> roles = callerRolesOverride ?? _activeMemberRoles;
    return List<ClassroomCourseModel>.unmodifiable(
      _classroomCourses.where(
        (ClassroomCourseModel course) =>
            canLearnerAccessCourse(course.allowedRoles, roles),
      ),
    );
  }

  @override
  bool recordClassroomCourseOpened(String courseId) {
    final int idx = _classroomCourses.indexWhere(
      (ClassroomCourseModel c) => c.id == courseId,
    );
    if (idx < 0) return false;
    final ClassroomCourseModel course = _classroomCourses[idx];
    if (!canLearnerAccessCourse(course.allowedRoles, _activeMemberRoles)) {
      return false;
    }
    if (course.enrolledAtUnix != null) {
      return true;
    }
    _classroomCourses[idx] = course.copyWith(enrolledAtUnix: nowUnix);
    return true;
  }

  @override
  List<ClassroomCertificateModel> loadClassroomCertificates() =>
      List<ClassroomCertificateModel>.unmodifiable(_classroomCertificates);

  @override
  List<ClassroomCertificateModel> loadProfileVisibleCertificates(
    String pubkey,
  ) {
    if (pubkey == _personalProfile.pubkey) {
      return List<ClassroomCertificateModel>.unmodifiable(
        _classroomCertificates
            .where((ClassroomCertificateModel c) => c.showOnProfile),
      );
    }
    final List<ClassroomCertificateModel>? peerCerts = _peerCertificates[pubkey];
    if (peerCerts == null) {
      return const <ClassroomCertificateModel>[];
    }
    return List<ClassroomCertificateModel>.unmodifiable(
      peerCerts.where((ClassroomCertificateModel c) => c.showOnProfile),
    );
  }

  @override
  ClassroomLessonCompletionResult completeClassroomLesson({
    required String courseId,
    required String lessonId,
    Map<String, String> quizAnswers = const <String, String>{},
  }) {
    final int courseIdx = _classroomCourses.indexWhere(
      (ClassroomCourseModel c) => c.id == courseId,
    );
    if (courseIdx < 0) {
      return ClassroomLessonCompletionResult(
        courseId: courseId,
        lessonId: lessonId,
        completed: false,
        scorePct: 0,
        passed: false,
        progressReceiptEncrypted: false,
        progressRecipientCount: 0,
        courseCompletedNow: false,
        errorCode: 'CLASSROOM_CURRICULUM_MISSING_LESSON',
        message: 'Course not found.',
      );
    }
    final ClassroomCourseModel course = _classroomCourses[courseIdx];
    if (!canLearnerAccessCourse(course.allowedRoles, _activeMemberRoles)) {
      return ClassroomLessonCompletionResult(
        courseId: courseId,
        lessonId: lessonId,
        completed: false,
        scorePct: 0,
        passed: false,
        progressReceiptEncrypted: false,
        progressRecipientCount: 0,
        courseCompletedNow: false,
        errorCode: 'CHANNEL_ACL_DENIED',
        message: 'You do not have access to this course.',
      );
    }
    final int lessonIdx = course.lessons.indexWhere(
      (ClassroomLessonModel l) => l.id == lessonId,
    );
    if (lessonIdx < 0) {
      return ClassroomLessonCompletionResult(
        courseId: courseId,
        lessonId: lessonId,
        completed: false,
        scorePct: 0,
        passed: false,
        progressReceiptEncrypted: false,
        progressRecipientCount: 0,
        courseCompletedNow: false,
        errorCode: 'CLASSROOM_CURRICULUM_MISSING_LESSON',
        message: 'Lesson not found.',
      );
    }
    final ClassroomLessonModel lesson = course.lessons[lessonIdx];
    if (lesson.isLocked) {
      return ClassroomLessonCompletionResult(
        courseId: courseId,
        lessonId: lessonId,
        completed: false,
        scorePct: 0,
        passed: false,
        progressReceiptEncrypted: false,
        progressRecipientCount: 0,
        courseCompletedNow: false,
        errorCode: 'CLASSROOM_DRIP_LOCKED',
        message: 'This lesson is currently locked.',
      );
    }

    int scorePct = 100;
    if (lesson.hasQuiz) {
      final ({int scorePct, bool passed, Map<String, bool> perQuestion}) eval =
          lesson.quiz!.evaluate(quizAnswers);
      scorePct = eval.scorePct;
      if (!eval.passed) {
        return ClassroomLessonCompletionResult(
          courseId: courseId,
          lessonId: lessonId,
          completed: false,
          scorePct: eval.scorePct,
          passed: false,
          progressReceiptEncrypted: false,
          progressRecipientCount: 0,
          courseCompletedNow: false,
          message:
              'Score ${eval.scorePct}% — review the lesson above and try again.',
        );
      }
    }

    final List<ClassroomLessonModel> nextLessons =
        List<ClassroomLessonModel>.of(course.lessons);
    final int bestScore = lesson.bestQuizScorePct != null &&
            lesson.bestQuizScorePct! > scorePct
        ? lesson.bestQuizScorePct!
        : scorePct;
    nextLessons[lessonIdx] = lesson.copyWith(
      isCompleted: true,
      lastQuizScorePct: scorePct,
      bestQuizScorePct: lesson.hasQuiz ? bestScore : lesson.bestQuizScorePct,
      quizPassed: lesson.hasQuiz ? true : lesson.quizPassed,
      completedAtUnix: lesson.completedAtUnix ?? nowUnix,
    );
    // Re-evaluate immediate dependent lessons whose lock depended on this lesson in FakeAppRuntimeFacade.
    for (int j = 0; j < nextLessons.length; j++) {
      final ClassroomLessonModel candidate = nextLessons[j];
      if (candidate.isLocked &&
          (candidate.lockReason == 'prerequisite_incomplete' ||
              candidate.lockReason == 'quiz_pass_required') &&
          (candidate.prerequisiteLessonId == lessonId ||
              (candidate.prerequisiteLessonId == null && j == lessonIdx + 1))) {
        nextLessons[j] = candidate.copyWith(
          isDripLocked: false,
          lockState: 'unlocked',
          lockReason: 'unlocked',
        );
      }
    }

    final bool wasAlreadyCompleted = course.isCompleted;
    ClassroomCourseModel updatedCourse = course.copyWith(lessons: nextLessons);

    final List<String> recipients = course.educatorPubkeys
        .where((String pk) => _hex64Pattern.hasMatch(pk.trim().toLowerCase()))
        .toList(growable: false);
    final bool progressEncrypted = recipients.isNotEmpty;
    if (progressEncrypted) {
      _queuedProgressReceipts.add((
        courseId: courseId,
        lessonId: lessonId,
        scorePct: scorePct,
        recipients: recipients,
        timestampUnix: nowUnix,
      ));
    }

    bool courseCompletedNow = false;
    ClassroomCertificateModel? issuedCertificate;
    if (updatedCourse.isCompleted && !wasAlreadyCompleted) {
      courseCompletedNow = true;
      ClassroomRewardStatus nextRewardStatus = ClassroomRewardStatus.none;
      if (updatedCourse.rewardSats > 0) {
        if (updatedCourse.rewardStatus == ClassroomRewardStatus.paid) {
          nextRewardStatus = ClassroomRewardStatus.paid;
        } else if (updatedCourse.rewardStatus ==
                ClassroomRewardStatus.spotsFilled ||
            (updatedCourse.rewardMaxSpots > 0 &&
                updatedCourse.rewardSpotsClaimed >=
                    updatedCourse.rewardMaxSpots)) {
          nextRewardStatus = ClassroomRewardStatus.spotsFilled;
        } else {
          nextRewardStatus = ClassroomRewardStatus.pendingEducatorApproval;
        }
      }
      final String certId =
          updatedCourse.certificateId ?? 'cert_${course.id}_$nowUnix';
      final String educatorName = course.educatorPubkeys.isNotEmpty
          ? (loadPublicProfile(course.educatorPubkeys.first)?.displayName ??
              'Community Educator')
          : 'Community Educator';
      issuedCertificate = ClassroomCertificateModel(
        certificateId: certId,
        courseId: course.id,
        courseTitle: course.title,
        communityName: loadActiveCommunity().name,
        educatorName: educatorName,
        issuedAtUnix: nowUnix,
        showOnProfile: updatedCourse.certificateShowOnProfile,
        rewardSats: updatedCourse.rewardSats,
        rewardStatus: nextRewardStatus,
      );
      updatedCourse = updatedCourse.copyWith(
        certificateId: certId,
        rewardStatus: nextRewardStatus,
      );
      final int existingCertIdx = _classroomCertificates.indexWhere(
        (ClassroomCertificateModel c) => c.courseId == course.id,
      );
      if (existingCertIdx >= 0) {
        _classroomCertificates[existingCertIdx] = issuedCertificate;
      } else {
        _classroomCertificates.insert(0, issuedCertificate);
      }
    }

    _classroomCourses[courseIdx] = updatedCourse;
    return ClassroomLessonCompletionResult(
      courseId: courseId,
      lessonId: lessonId,
      completed: true,
      scorePct: scorePct,
      passed: true,
      progressReceiptEncrypted: progressEncrypted,
      progressRecipientCount: recipients.length,
      courseCompletedNow: courseCompletedNow,
      certificate: issuedCertificate,
      message: 'Lesson completed & privately synced with your educator.',
    );
  }

  @override
  ClassroomHomeworkResult submitClassroomHomework({
    required String courseId,
    required String lessonId,
    required String messagePlainText,
    String? attachmentSha256,
  }) {
    final ClassroomCourseModel? course = _classroomCourses
        .cast<ClassroomCourseModel?>()
        .firstWhere(
          (ClassroomCourseModel? c) => c != null && c.id == courseId,
          orElse: () => null,
        );
    if (course == null ||
        !canLearnerAccessCourse(course.allowedRoles, _activeMemberRoles)) {
      return const ClassroomHomeworkResult(
        success: false,
        message: 'Course is unavailable for your current role.',
        recipientCount: 0,
        errorCode: 'CHANNEL_ACL_DENIED',
      );
    }
    final String cleanText = messagePlainText.trim();
    if (cleanText.isEmpty || cleanText.length > 2000) {
      return const ClassroomHomeworkResult(
        success: false,
        message: 'Enter a short question or homework note before sending.',
        recipientCount: 0,
        errorCode: 'CLASSROOM_HOMEWORK_EMPTY',
      );
    }
    if (_containsHtmlOrBidiViolation(cleanText)) {
      return const ClassroomHomeworkResult(
        success: false,
        message: 'HTML tags or control characters are not allowed.',
        recipientCount: 0,
        errorCode: 'CLASSROOM_RAW_HTML_REJECTED',
      );
    }
    if (_containsZeroGpsViolation(cleanText)) {
      return const ClassroomHomeworkResult(
        success: false,
        message: 'Exact GPS coordinates or map links are not allowed.',
        recipientCount: 0,
        errorCode: 'ZERO_GPS_VIOLATION',
      );
    }
    final String? cleanSha = attachmentSha256?.trim().toLowerCase();
    if (cleanSha != null &&
        cleanSha.isNotEmpty &&
        !_hex64Pattern.hasMatch(cleanSha)) {
      return const ClassroomHomeworkResult(
        success: false,
        message: 'Attachment digest is invalid.',
        recipientCount: 0,
        errorCode: 'BLOSSOM_HASH_MISMATCH',
      );
    }
    final List<String> recipients = course.educatorPubkeys
        .where((String pk) => _hex64Pattern.hasMatch(pk.trim().toLowerCase()))
        .toList(growable: false);
    if (recipients.isEmpty) {
      return const ClassroomHomeworkResult(
        success: false,
        message: 'No verified local educator is assigned to this course.',
        recipientCount: 0,
        errorCode: 'CLASSROOM_HOMEWORK_RECIPIENT_INVALID',
      );
    }
    _submittedHomework.add((
      courseId: courseId,
      lessonId: lessonId,
      messagePlainText: cleanText,
      attachmentSha256:
          (cleanSha != null && cleanSha.isNotEmpty) ? cleanSha : null,
      recipients: recipients,
      timestampUnix: nowUnix,
    ));
    return ClassroomHomeworkResult(
      success: true,
      message: 'Sent privately to your community educator.',
      recipientCount: recipients.length,
    );
  }

  @override
  bool toggleCourseOfflineSaved({
    required String courseId,
    required bool savedOffline,
  }) {
    final int idx = _classroomCourses.indexWhere(
      (ClassroomCourseModel c) => c.id == courseId,
    );
    if (idx < 0) return false;
    _classroomCourses[idx] =
        _classroomCourses[idx].copyWith(savedOffline: savedOffline);
    return true;
  }

  @override
  bool toggleCertificateOnProfile({
    required String certificateId,
    required bool showOnProfile,
  }) {
    final int idx = _classroomCertificates.indexWhere(
      (ClassroomCertificateModel c) => c.certificateId == certificateId,
    );
    if (idx < 0) return false;
    final ClassroomCertificateModel updated =
        _classroomCertificates[idx].copyWith(showOnProfile: showOnProfile);
    _classroomCertificates[idx] = updated;
    for (int c = 0; c < _classroomCourses.length; c++) {
      if (_classroomCourses[c].id == updated.courseId) {
        _classroomCourses[c] = _classroomCourses[c].copyWith(
          certificateShowOnProfile: showOnProfile,
        );
      }
    }
    return true;
  }

  @override
  List<ClassroomTrackItem> loadClassroomTracks() {
    final List<ClassroomCourseModel> visibleCourses = loadClassroomCourses();
    final List<ClassroomTrackItem> tracks = <ClassroomTrackItem>[];
    for (final ClassroomCourseModel course in visibleCourses) {
      for (final ClassroomLessonModel lesson in course.lessons) {
        tracks.add(lesson.toLegacyTrackItem());
      }
    }
    return List<ClassroomTrackItem>.unmodifiable(tracks);
  }

  @override
  void markClassroomLessonCompleted(String lessonId) {
    for (final ClassroomCourseModel course in _classroomCourses) {
      for (final ClassroomLessonModel lesson in course.lessons) {
        if (lesson.id == lessonId && !lesson.isDripLocked) {
          final Map<String, String> autoAnswers = <String, String>{};
          if (lesson.quiz != null) {
            for (final ClassroomQuizQuestionModel q in lesson.quiz!.questions) {
              autoAnswers[q.id] = q.correctChoiceId;
            }
          }
          completeClassroomLesson(
            courseId: course.id,
            lessonId: lesson.id,
            quizAnswers: autoAnswers,
          );
          return;
        }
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
    final String code = 'KIJIJI-POS-${seq.toString().padLeft(4, '0')}';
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
    if (amountSats <= 0 || amountSats > maxBolt11AmountSats) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter an amount between 1 and 100,000,000 sats.',
        traceId: traceId,
      );
    }
    final int seq = _txCounter++;
    final String invoice = _encodeFakeMainnetBolt11(
      amountSats: amountSats,
      seq: seq,
      domainTag: 19,
    );
    return WalletOperationResult(
      success: true,
      invoiceOrReceipt: invoice,
      message: 'Payment request ready for ${formatGroupedInt(amountSats)} sats',
      traceId: traceId,
    );
  }

  @override
  PosDisplayInvoiceState loadPosDisplayState() {
    final CommunitySummaryModel activeComm = loadActiveCommunity();
    return _posDisplayState.copyWith(
      shopName: shopName,
      fiatCurrency: activeComm.localCurrency,
    );
  }

  @override
  void publishToPosDisplay({
    required int amountSats,
    required String invoice,
    String? itemMemo,
  }) {
    final HomeSnapshot snap = loadHomeSnapshot();
    final int? fiatMajor = snap.fiatMajorForSats(amountSats);
    _posDisplayState = PosDisplayInvoiceState(
      shopName: shopName,
      displayToken: _posDisplayState.displayToken,
      amountSats: amountSats,
      fiatMajor: fiatMajor,
      fiatCurrency: snap.fiatCurrency,
      invoice: invoice.trim(),
      isPaid: false,
      createdAtLabel: 'Just now',
      itemMemo: (itemMemo != null && itemMemo.trim().isNotEmpty)
          ? itemMemo.trim()
          : null,
    );
  }

  @override
  void markPosDisplayPaid() {
    _posDisplayState = _posDisplayState.copyWith(isPaid: true);
  }

  @override
  void clearPosDisplay() {
    _posDisplayState = _posDisplayState.copyWith(
      clearAmountSats: true,
      clearFiatMajor: true,
      clearInvoice: true,
      isPaid: false,
      clearCreatedAtLabel: true,
      clearItemMemo: true,
    );
  }

  @override
  String rotatePosDisplayToken() {
    final String nextToken = AppRuntimeFacade.generateReadOnlyPosDisplayToken();
    _posDisplayState = _posDisplayState.copyWith(displayToken: nextToken);
    return nextToken;
  }

  @override
  String buildPosDisplayShareUrl({
    String? baseOrigin,
  }) {
    final CommunitySummaryModel active = loadActiveCommunity();
    final String fallbackDomain =
        (active.isJoined &&
                active.lnurlDomain.trim().isNotEmpty &&
                AppRuntimeFacade.isValidPublicFqdn(active.lnurlDomain.trim()) &&
                !AppRuntimeFacade.isPlaceholderRelayUrl(active.lnurlDomain))
            ? active.lnurlDomain.trim().toLowerCase()
            : platformLnurlDomain;
    return AppRuntimeFacade.buildShareUrlForPosDisplay(
      baseOrigin ?? 'https://$fallbackDomain',
      loadPosDisplayState().displayToken,
      fallbackDomain: fallbackDomain,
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
    AppRuntimeFacade.zeroizeByteBuffer(_personalProfile.pictureBytes);
    AppRuntimeFacade.zeroizeByteBuffer(_personalProfile.bannerBytes);
    AppRuntimeFacade.zeroizeByteBuffer(_shopProfile.pictureBytes);
    AppRuntimeFacade.zeroizeByteBuffer(_shopProfile.bannerBytes);
    _listingPhotoCache.clearAndZeroize();
    _blossomImageCache.clearAndZeroize();
    _personalProfile = _personalProfile.copyWith(
      clearPictureBytes: true,
      clearBannerBytes: true,
    );
    _shopProfile = _shopProfile.copyWith(
      clearPictureBytes: true,
      clearBannerBytes: true,
    );
    _posDisplayState = PosDisplayInvoiceState(
      shopName: shopName,
      displayToken: AppRuntimeFacade.generateReadOnlyPosDisplayToken(),
      fiatCurrency: loadActiveCommunity().localCurrency,
    );
    _personalSpendPinUnlocked = false;
    _personalSpendPinUnlockedAtUnix = null;
    _shopSpendPinUnlocked = false;
    _shopSpendPinUnlockedAtUnix = null;
    _hasCustomSparkApiKeyOverride = false;
    _pendingPayoutConfirmations.clear();
    _recentZapAttempts.clear();
    _priorPersonalCommunityHandle = null;
    _priorShopCommunityHandle = null;
    _pendingPairings.clear();
    _staffMembers.clear();
    _privateDms.clear();
    _followedPubkeys.clear();
    _publicFollowedPubkeys.clear();
    _trendingCacheFetchedAtUnix = null;
    _trendingCacheItems = null;
    _readNotificationIds.clear();
    _savedTownsquarePostIds.clear();
    _rsvpEventPostIds.clear();
    _repostedPostIds.clear();
    _mutedPubkeys.clear();
    _hiddenPostIds.clear();
    _readChatMessageIds.clear();
    _townsquareReplies.clear();
    _groupChatMessages.clear();
    _webGuard.lockAndWipeWebSession();
  }

  @override
  void dispose() {
    lockAndWipeWebSession();
  }

  @override
  UserProfileModel loadOwnProfile({required bool isShop}) {
    final UserProfileModel base = isShop ? _shopProfile : _personalProfile;
    return base.copyWith(isFollowing: _followedPubkeys.contains(base.pubkey));
  }

  @override
  UserProfileModel? loadPublicProfile(
    String pubkey, {
    TownsquareScope? scope,
  }) {
    final String clean = pubkey.trim();
    if (clean.isEmpty) return null;
    final UserProfileModel? intlProfile = _internationalProfilesByPubkey[clean] ??
        _internationalProfilesByPubkey[clean.toLowerCase()];
    // SEC-SA-07: Strict International scope isolation — NEVER leak LocalCommunity
    // neighborhoodLabel, roleBadge, or isShopProfile into International views.
    if (scope == TownsquareScope.international) {
      if (intlProfile == null) return null;
      return intlProfile.copyWith(
        isShopProfile: false,
        clearNeighborhoodLabel: true,
        roleBadge: 'Nostr Member',
        clearAuthoritativeRole: true,
        isVerifiedMerchant: false,
        isCommunitySteward: false,
        isFollowing:
            _publicFollowedPubkeys.contains(intlProfile.pubkey.toLowerCase()),
      );
    }
    for (final UserProfileModel p in loadKnownProfiles()) {
      if (p.pubkey == clean) {
        return p;
      }
    }
    if (intlProfile != null) {
      return intlProfile.copyWith(
        isFollowing: _followedPubkeys.contains(intlProfile.pubkey),
      );
    }
    return null;
  }

  final Map<String, UserProfileModel> _internationalProfilesByPubkey =
      <String, UserProfileModel>{};

  @override
  bool isInternationalProfile(String pubkey) {
    final String clean = pubkey.trim();
    if (clean.isEmpty) return false;
    final String cleanLower = clean.toLowerCase();
    // CR-R2-01 / SEC-S24R2-03: Own Personal/Shop & LocalCommunity profiles NEVER classify as International.
    if (_personalProfile.pubkey.toLowerCase() == cleanLower ||
        _shopProfile.pubkey.toLowerCase() == cleanLower) {
      return false;
    }
    for (final UserProfileModel p in loadKnownProfiles()) {
      if (p.pubkey.toLowerCase() == cleanLower) {
        return false;
      }
    }
    return _internationalProfilesByPubkey.containsKey(clean) ||
        _internationalProfilesByPubkey.containsKey(cleanLower);
  }

  void registerInternationalProfileForTest(UserProfileModel profile) {
    final String clean = profile.pubkey.trim();
    if (clean.isNotEmpty) {
      _internationalProfilesByPubkey[clean] = profile;
    }
  }

  @override
  UserProfileModel? findProfileByLud16OrName(String query) {
    final String clean = query.trim().toLowerCase();
    if (clean.isEmpty) return null;
    for (final UserProfileModel p in loadKnownProfiles()) {
      if (p.lud16?.toLowerCase() == clean ||
          p.displayName.toLowerCase() == clean ||
          p.handle?.toLowerCase() == clean) {
        return p;
      }
    }
    for (final UserProfileModel p in loadKnownProfiles()) {
      if (p.displayName.toLowerCase().contains(clean) ||
          (p.lud16 != null && p.lud16!.toLowerCase().contains(clean))) {
        return p;
      }
    }
    return null;
  }

  @override
  UserProfileModel? loadVerifiedLinkedProfile(UserProfileModel profile) =>
      AppRuntimeFacade.resolveVerifiedLinkedProfile(this, profile);

  @override
  List<UserProfileModel> loadKnownProfiles() {
    final Map<String, UserProfileModel> byPubkey = <String, UserProfileModel>{
      _personalProfile.pubkey: _personalProfile,
      if (!_isLiveCommunityMode || isMerchantOrStaff)
        _shopProfile.pubkey: _shopProfile,
    };
    if (!_isLiveCommunityMode) {
      for (final UserProfileModel p in _seedPeerProfiles) {
        byPubkey[p.pubkey] = _peerProfileOverrides[p.pubkey] ?? p;
      }
    }
    for (final UserProfileModel p in _extraPeerProfiles) {
      byPubkey[p.pubkey] = _peerProfileOverrides[p.pubkey] ?? p;
    }
    for (final MapEntry<String, UserProfileModel> entry
        in _peerProfileOverrides.entries) {
      byPubkey.putIfAbsent(entry.key, () => entry.value);
    }
    return List<UserProfileModel>.unmodifiable(
      byPubkey.values.map(
        (UserProfileModel p) =>
            p.copyWith(isFollowing: _followedPubkeys.contains(p.pubkey)),
      ),
    );
  }

  @override
  bool isFollowingPubkey(String pubkey) => _followedPubkeys.contains(pubkey);

  @override
  bool toggleFollowPubkey(String pubkey) {
    if (!_followedPubkeys.add(pubkey)) {
      _followedPubkeys.remove(pubkey);
      return false;
    }
    return true;
  }

  @override
  List<String> loadPublicFollowedPubkeys() =>
      List<String>.unmodifiable(_publicFollowedPubkeys.toList()..sort());

  @override
  bool isFollowingPublicPubkey(String pubkey) =>
      _publicFollowedPubkeys.contains(pubkey.trim().toLowerCase());

  @override
  bool togglePublicFollowPubkey(String pubkey) {
    final String norm = pubkey.trim().toLowerCase();
    if (norm.isEmpty) return false;
    if (!_publicFollowedPubkeys.add(norm)) {
      _publicFollowedPubkeys.remove(norm);
      return false;
    }
    return true;
  }

  @override
  Future<InternationalTrendingResult> loadInternationalTrending48h({
    bool forceRefresh = false,
  }) async {
    if (!forceRefresh &&
        _trendingCacheFetchedAtUnix != null &&
        _trendingCacheItems != null &&
        (nowUnix - _trendingCacheFetchedAtUnix!) >= 0 &&
        (nowUnix - _trendingCacheFetchedAtUnix!) < 120) {
      return InternationalTrendingResult(
        fetchedAtUnix: _trendingCacheFetchedAtUnix!,
        cached: true,
        items: List<TownsquarePostItem>.unmodifiable(_trendingCacheItems!),
      );
    }
    final int cutoff = nowUnix - 48 * 3600;
    final List<TownsquarePostItem> sourcePosts =
        _initialInternationalTrendingPosts ??
            loadTownsquareFeed(scope: TownsquareScope.international);
    final List<TownsquarePostItem> eligible = sourcePosts
        .where(
          (TownsquarePostItem p) =>
              p.createdAtUnix <= 0 || p.createdAtUnix >= cutoff,
        )
        .toList()
      ..sort((TownsquarePostItem a, TownsquarePostItem b) {
        final int likeCmp = b.likesCount.compareTo(a.likesCount);
        if (likeCmp != 0) return likeCmp;
        final int engCmp = (b.repostsCount + b.repliesCount)
            .compareTo(a.repostsCount + a.repliesCount);
        if (engCmp != 0) return engCmp;
        return b.createdAtUnix.compareTo(a.createdAtUnix);
      });
    final List<TownsquarePostItem> capped =
        eligible.length > 60 ? eligible.sublist(0, 60) : eligible;
    _trendingCacheFetchedAtUnix = nowUnix;
    _trendingCacheItems = capped;
    return InternationalTrendingResult(
      fetchedAtUnix: nowUnix,
      cached: false,
      items: List<TownsquarePostItem>.unmodifiable(capped),
    );
  }

  @override
  Future<InternationalProfileSearchResult> searchInternationalProfiles(
    String query,
  ) async {
    final String trimmed = query.trim();
    final String lower = trimmed.toLowerCase();
    if (lower.startsWith('nsec1') ||
        lower.startsWith('ncryptsec1') ||
        lower.contains('nsec1') ||
        lower.contains('ncryptsec1')) {
      return const InternationalProfileSearchResult(
        success: false,
        errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
        message: 'Private Nostr keys (nsec/ncryptsec) cannot be searched.',
      );
    }
    if (trimmed.length < 2 || trimmed.length > 64) {
      return const InternationalProfileSearchResult(
        success: false,
        errorCode: 'PROFILE_METADATA_INVALID',
        message: 'Enter an npub1… key or at least 2 characters to search.',
      );
    }
    final Map<String, InternationalProfileSearchItem> found =
        <String, InternationalProfileSearchItem>{};
    for (final UserProfileModel prof in _internationalProfilesByPubkey.values) {
      final String pk = prof.pubkey.toLowerCase();
      final bool matches = pk == lower ||
          prof.displayName.toLowerCase().contains(lower) ||
          prof.about.toLowerCase().contains(lower) ||
          (prof.nip05?.toLowerCase().contains(lower) ?? false);
      if (matches) {
        found[pk] = InternationalProfileSearchItem(
          pubkey: pk,
          npub: 'npub1${pk.substring(0, pk.length >= 16 ? 16 : pk.length)}',
          displayName: prof.displayName,
          about: prof.about,
          pictureUrl: prof.pictureUrl,
          nip05: prof.nip05,
          lud16: prof.lud16,
          isFollowing: isFollowingPublicPubkey(pk),
        );
      }
    }
    for (final TownsquarePostItem post in _internationalFeed) {
      final String? pkRaw = post.authorPubkey?.trim().toLowerCase();
      if (pkRaw == null || pkRaw.isEmpty || found.containsKey(pkRaw)) continue;
      if (pkRaw == lower || post.authorName.toLowerCase().contains(lower)) {
        found[pkRaw] = InternationalProfileSearchItem(
          pubkey: pkRaw,
          npub: 'npub1${pkRaw.substring(0, pkRaw.length >= 16 ? 16 : pkRaw.length)}',
          displayName: post.authorName,
          about: 'Public Nostr author',
          pictureUrl: post.authorPictureUrl,
          isFollowing: isFollowingPublicPubkey(pkRaw),
        );
      }
    }
    if (found.isEmpty &&
        (RegExp(r'^[0-9a-f]{64}$').hasMatch(lower) ||
            (lower.startsWith('npub1') && lower.length == 63))) {
      final String pk = RegExp(r'^[0-9a-f]{64}$').hasMatch(lower)
          ? lower
          : 'aa'.padRight(64, '0');
      found[pk] = InternationalProfileSearchItem(
        pubkey: pk,
        npub: lower.startsWith('npub1') ? lower : 'npub1${pk.substring(0, 16)}',
        displayName: 'Nostr ${pk.substring(0, 8)}…',
        about: '',
        isFollowing: isFollowingPublicPubkey(pk),
      );
    }
    return InternationalProfileSearchResult(
      success: true,
      profiles: List<InternationalProfileSearchItem>.unmodifiable(
        found.values.take(20).toList(),
      ),
    );
  }

  @override
  void markNotificationRead(String notificationId) {
    final String clean = notificationId.trim();
    if (clean.isEmpty) return;
    _readNotificationIds.add(clean);
    final List<String> merged =
        SettingsPreferencesModel.normalizeReadNotificationIds(
      <String>[
        ..._settingsPreferences.readNotificationIds,
        clean,
      ],
    );
    _settingsPreferences =
        _settingsPreferences.copyWith(readNotificationIds: merged);
  }

  @override
  bool isNotificationRead(String notificationId) {
    final String clean = notificationId.trim();
    if (clean.isEmpty) return false;
    return _readNotificationIds.contains(clean) ||
        _settingsPreferences.readNotificationIds.contains(clean);
  }

  @override
  bool isSuppressedSeededNotification(String notificationId) =>
      notificationId == 'notif_ts_reply_ts_discount_1_ts_reply_demo_1';

  @override
  List<MerchantVerificationClaimModel>
      loadCachedPendingMerchantClaimsForNotifications() =>
          List<MerchantVerificationClaimModel>.unmodifiable(
            _pendingMerchantClaimsForSteward,
          );

  @override
  MerchantVerificationClaimModel? loadCachedMyMerchantClaimForNotifications() =>
      _myMerchantClaim;

  @override
  List<PendingAdminSignRequestModel>
      loadCachedPendingAdminSignRequestsForNotifications() =>
          List<PendingAdminSignRequestModel>.unmodifiable(
            _pendingAdminSignRequests,
          );

  /// Test helper injecting a live incoming Townsquare reply for notification & thread tests.
  void injectTownsquareReplyForTest(TownsquareReplyItem reply) {
    _townsquareReplies
        .putIfAbsent(reply.rootPostId, () => <TownsquareReplyItem>[])
        .add(reply);
  }

  /// Test helper injecting a pending merchant claim for Steward notification tests.
  void addPendingMerchantClaimForTest(MerchantVerificationClaimModel claim) {
    _pendingMerchantClaimsForSteward.add(claim);
  }

  @override
  ProfileOperationResult reserveLightningHandle({
    required bool isShop,
    required String handle,
  }) {
    final String traceId = _nextTrace('lud16-res');
    if (isWebSurface) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Lightning handle binding requires native hardware custody.',
        traceId: traceId,
      );
    }
    final String normalized = handle.trim().toLowerCase();
    if (!_handlePattern.hasMatch(normalized)) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'LIGHTNING_HANDLE_INVALID',
        message:
            'Handle must be 3–32 lowercase letters, numbers, dots, hyphens, or underscores.',
        traceId: traceId,
      );
    }
    if (_reservedHandles.contains(normalized)) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'LIGHTNING_HANDLE_RESERVED',
        message: 'That handle is reserved for system safety.',
        traceId: traceId,
      );
    }
    final CommunitySummaryModel activeComm = loadActiveCommunity();
    final String lud16 = '$normalized@$_platformLnurlDomain';
    final String nextState = walletBackupState == WalletBackupState.active
        ? Lud16States.activeSparkBound
        : Lud16States.reservedPendingBackup;
    final UserProfileModel current = isShop ? _shopProfile : _personalProfile;
    final bool shopPayoutChanged =
        isShop && current.lud16 != null && current.lud16 != lud16;
    final UserProfileModel updated = current.copyWith(
      handle: normalized,
      lud16: lud16,
      permanentLud16: lud16,
      activeAddressSource: ActiveLightningAddressSource.permanentKijiji,
      lud16State: nextState,
      addressRailMode: activeComm.addressRailMode,
      nip05: nextState == Lud16States.activeSparkBound ? lud16 : null,
      clearNip05: nextState != Lud16States.activeSparkBound,
      payoutTargetChangedRecently:
          shopPayoutChanged || current.payoutTargetChangedRecently,
      payoutTargetUpdatedAtUnix: shopPayoutChanged
          ? nowUnix
          : current.payoutTargetUpdatedAtUnix,
    );
    if (isShop) {
      _shopProfile = updated;
      _priorShopCommunityHandle = normalized;
    } else {
      _personalProfile = updated;
      _priorPersonalCommunityHandle = normalized;
    }
    return ProfileOperationResult(
      success: true,
      profile: updated,
      lud16: lud16,
      lud16State: nextState,
      message: nextState == Lud16States.activeSparkBound
          ? 'Lightning Address $lud16 is ready to receive.'
          : 'Name $lud16 saved — complete your 3-word backup check to activate.',
      traceId: traceId,
    );
  }

  @override
  ProfileOperationResult setCustomByoLightningAddress({
    required bool isShop,
    required String lud16,
  }) {
    final String traceId = _nextTrace('lud16-byo');
    if (isWebSurface) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Lightning Address changes require your phone app.',
        traceId: traceId,
      );
    }
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return ProfileOperationResult(
        success: false,
        errorCode: blockCode,
        message:
            'Back up your 12 recovery words before setting an external Lightning Address.',
        traceId: traceId,
      );
    }
    if (isShop && !_isShopPinSessionActive) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Enter your Shop PIN to change your shop\'s Lightning Address.',
        traceId: traceId,
      );
    }
    final String? normalized = AppRuntimeFacade.validateLud16FormatStrict(lud16);
    if (normalized == null || _containsHtmlOrBidiViolation(lud16)) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'PROFILE_METADATA_INVALID',
        message: 'Enter a valid public Lightning Address like name@yourdomain.com.',
        traceId: traceId,
      );
    }
    final UserProfileModel current = isShop ? _shopProfile : _personalProfile;
    if (current.lud16State == Lud16States.activeSparkBound ||
        current.lud16State == Lud16States.reservedPendingBackup) {
      if (current.handle != null && current.handle!.isNotEmpty) {
        if (isShop) {
          _priorShopCommunityHandle ??= current.handle;
        } else {
          _priorPersonalCommunityHandle ??= current.handle;
        }
      }
    }
    final String localHandle = normalized.split('@').first;
    final String? preservedPermanent =
        (current.permanentLud16 != null && current.permanentLud16!.trim().isNotEmpty)
            ? current.permanentLud16
            : ((current.lud16State == Lud16States.activeSparkBound ||
                        current.lud16State ==
                            Lud16States.reservedPendingBackup) &&
                    current.lud16 != null &&
                    current.lud16!.trim().isNotEmpty
                ? current.lud16
                : null);
    final UserProfileModel updated = current.copyWith(
      handle: localHandle,
      lud16: normalized,
      permanentLud16: preservedPermanent,
      lud16State: Lud16States.activeByoOverride,
      addressRailMode: 'BYO_LIGHTNING_ADDRESS',
      payoutTargetChangedRecently:
          isShop ? true : current.payoutTargetChangedRecently,
      payoutTargetUpdatedAtUnix:
          isShop ? nowUnix : current.payoutTargetUpdatedAtUnix,
    );
    if (isShop) {
      _shopProfile = updated;
    } else {
      _personalProfile = updated;
    }
    return ProfileOperationResult(
      success: true,
      profile: updated,
      lud16: normalized,
      lud16State: Lud16States.activeByoOverride,
      message: isShop
          ? 'Your shop\'s external Lightning Address is saved (72-hour safety notice active).'
          : 'Your external Lightning Address $normalized is saved.',
      traceId: traceId,
    );
  }

  @override
  ProfileOperationResult resetToCommunityLightningAddress({
    required bool isShop,
  }) {
    final String traceId = _nextTrace('lud16-reset');
    if (isWebSurface) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Lightning Address changes require your phone app.',
        traceId: traceId,
      );
    }
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return ProfileOperationResult(
        success: false,
        errorCode: blockCode,
        message: 'Back up your 12 recovery words before switching wallet address.',
        traceId: traceId,
      );
    }
    if (isShop && !_isShopPinSessionActive) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Enter your Shop PIN to switch your shop back to this app\'s wallet.',
        traceId: traceId,
      );
    }
    final CommunitySummaryModel activeComm = loadActiveCommunity();
    final UserProfileModel current = isShop ? _shopProfile : _personalProfile;
    final String? priorHandle =
        isShop ? _priorShopCommunityHandle : _priorPersonalCommunityHandle;
    final UserProfileModel updated;
    if (priorHandle != null && _handlePattern.hasMatch(priorHandle)) {
      final String restoredLud16 = '$priorHandle@$_platformLnurlDomain';
      updated = current.copyWith(
        handle: priorHandle,
        lud16: restoredLud16,
        permanentLud16: restoredLud16,
        activeAddressSource: ActiveLightningAddressSource.permanentKijiji,
        lud16State: Lud16States.activeSparkBound,
        addressRailMode: activeComm.addressRailMode,
        nip05: restoredLud16,
        payoutTargetChangedRecently:
            isShop ? true : current.payoutTargetChangedRecently,
        payoutTargetUpdatedAtUnix:
            isShop ? nowUnix : current.payoutTargetUpdatedAtUnix,
      );
    } else {
      updated = current.copyWith(
        clearHandle: true,
        clearLud16: true,
        clearNip05: true,
        lud16State: Lud16States.unclaimed,
        addressRailMode: activeComm.addressRailMode,
        payoutTargetChangedRecently:
            isShop ? true : current.payoutTargetChangedRecently,
        payoutTargetUpdatedAtUnix:
            isShop ? nowUnix : current.payoutTargetUpdatedAtUnix,
      );
    }
    if (isShop) {
      _shopProfile = updated;
    } else {
      _personalProfile = updated;
    }
    return ProfileOperationResult(
      success: true,
      profile: updated,
      lud16: updated.lud16,
      lud16State: updated.lud16State,
      message: updated.lud16 != null
          ? (isShop
              ? 'Switched shop back to ${updated.lud16} (72-hour safety notice active).'
              : 'Switched back to your app wallet (${updated.lud16}).')
          : (isShop
              ? 'External address removed (72-hour safety notice active).'
              : 'External address removed. Claim a community name in Edit Profile.'),
      traceId: traceId,
    );
  }

  /// Tracks Option 1 Dual-Upload public Blossom URLs & upload counts in tests (`CR-SD-B01`).
  String? lastPublishedPublicPictureUrl;
  String? lastPublishedPublicBannerUrl;
  int publicBlossomUploadCount = 0;
  int communityBlossomUploadCount = 0;

  @override
  ProfileOperationResult updateOwnProfile({
    required bool isShop,
    required String displayName,
    required String about,
    String? pictureAssetPath,
    String? bannerAssetPath,
    String? publicPictureUrl,
    String? publicBannerUrl,
    bool clearPicture = false,
    bool clearBanner = false,
    String? website,
    String? neighborhoodLabel,
    String? linkedShopPubkey,
    String? linkedOwnerPubkey,
  }) {
    final String traceId = _nextTrace('profile-pub');
    final String cleanName = displayName.trim();
    final String cleanAbout = about.trim();
    final String? cleanWebsite =
        (website == null || website.trim().isEmpty) ? null : website.trim();
    final String? cleanNeighborhood =
        (neighborhoodLabel == null || neighborhoodLabel.trim().isEmpty)
            ? null
            : neighborhoodLabel.trim();

    if (cleanName.isEmpty || cleanName.length > 64) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'PROFILE_METADATA_INVALID',
        message: 'Display name must be between 1 and 64 characters.',
        traceId: traceId,
      );
    }
    if (cleanAbout.length > 500) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'PROFILE_METADATA_INVALID',
        message: 'Bio must be 500 characters or fewer.',
        traceId: traceId,
      );
    }
    final List<String> textFields = <String>[
      cleanName,
      cleanAbout,
      if (cleanWebsite != null) cleanWebsite,
      if (cleanNeighborhood != null) cleanNeighborhood,
    ];
    for (final String field in textFields) {
      if (_containsHtmlOrBidiViolation(field)) {
        return ProfileOperationResult(
          success: false,
          errorCode: 'PROFILE_METADATA_INVALID',
          message:
              'Profile fields must not contain HTML markup, scripts, or BiDi override characters.',
          traceId: traceId,
        );
      }
      if (_containsZeroGpsViolation(field)) {
        return ProfileOperationResult(
          success: false,
          errorCode: 'ZERO_GPS_VIOLATION',
          message:
              'For your privacy, exact GPS coordinates and map links are not allowed in your profile.',
          traceId: traceId,
        );
      }
    }
    if (cleanWebsite != null && !cleanWebsite.toLowerCase().startsWith('https://')) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'PROFILE_METADATA_INVALID',
        message: 'Website URL must use https://.',
        traceId: traceId,
      );
    }

    final UserProfileModel current = isShop ? _shopProfile : _personalProfile;
    if (clearPicture) {
      AppRuntimeFacade.zeroizeByteBuffer(current.pictureBytes);
    }
    if (clearBanner) {
      AppRuntimeFacade.zeroizeByteBuffer(current.bannerBytes);
    }
    final String? pinnedOrigin = activeBlossomOriginUrl;
    final String? sanitizedPicUrl = (!clearPicture && pictureAssetPath != null)
        ? AppRuntimeFacade.resolveDisplayImageUrl(
            pictureAssetPath,
            isInternational: false,
            showInternationalImages: false,
            allowedBlossomOriginUrl: pinnedOrigin,
            privateCommunityHosts: privateCommunityHosts,
            allowPublicHttps: !isShop,
          )
        : null;
    final String? sanitizedBannerUrl = (!clearBanner && bannerAssetPath != null)
        ? AppRuntimeFacade.resolveDisplayImageUrl(
            bannerAssetPath,
            isInternational: false,
            showInternationalImages: false,
            allowedBlossomOriginUrl: pinnedOrigin,
            privateCommunityHosts: privateCommunityHosts,
            allowPublicHttps: !isShop,
          )
        : null;
    final String? nextPicAsset = clearPicture
        ? null
        : ((pictureAssetPath != null &&
                pictureAssetPath.trim().startsWith('assets/'))
            ? pictureAssetPath.trim()
            : (sanitizedPicUrl ?? current.pictureAssetPath));
    final String? nextBannerAsset = clearBanner
        ? null
        : ((bannerAssetPath != null &&
                bannerAssetPath.trim().startsWith('assets/'))
            ? bannerAssetPath.trim()
            : (sanitizedBannerUrl ?? current.bannerAssetPath));
    final String? nextPicUrl =
        clearPicture ? null : (sanitizedPicUrl ?? current.pictureUrl);
    final String? nextBannerUrl =
        clearBanner ? null : (sanitizedBannerUrl ?? current.bannerUrl);
    final UserProfileModel updated = current.copyWith(
      displayName: cleanName,
      about: cleanAbout,
      pictureAssetPath: nextPicAsset,
      clearPictureAssetPath: clearPicture,
      pictureUrl: nextPicUrl,
      clearPictureUrl: clearPicture,
      clearPictureBytes: clearPicture,
      bannerAssetPath: nextBannerAsset,
      clearBannerAssetPath: clearBanner,
      bannerUrl: nextBannerUrl,
      clearBannerUrl: clearBanner,
      clearBannerBytes: clearBanner,
      website: cleanWebsite,
      clearWebsite: cleanWebsite == null,
      neighborhoodLabel: cleanNeighborhood,
      clearNeighborhoodLabel: cleanNeighborhood == null,
      linkedShopPubkey: linkedShopPubkey ?? current.linkedShopPubkey,
      linkedOwnerPubkey: linkedOwnerPubkey ?? current.linkedOwnerPubkey,
    );
    if (isShop) {
      _shopProfile = updated;
      shopName = cleanName;
    } else {
      _personalProfile = updated;
      if (clearPicture) {
        lastPublishedPublicPictureUrl = null;
      } else if (publicPictureUrl != null) {
        lastPublishedPublicPictureUrl = ExternalMediaLinkSanitizer.sanitizeUrl(
          publicPictureUrl,
          forceImageKind: true,
          blockedHosts: privateCommunityHosts,
        )?.url;
      }
      if (clearBanner) {
        lastPublishedPublicBannerUrl = null;
      } else if (publicBannerUrl != null) {
        lastPublishedPublicBannerUrl = ExternalMediaLinkSanitizer.sanitizeUrl(
          publicBannerUrl,
          forceImageKind: true,
          blockedHosts: privateCommunityHosts,
        )?.url;
      }
    }
    final String rawEvent = jsonEncode(<String, dynamic>{
      'kind': 0,
      'pubkey': updated.pubkey,
      'content': jsonEncode(<String, dynamic>{
        'name': updated.displayName,
        'about': updated.about,
        'lud16': updated.lud16,
        'picture': updated.pictureUrl,
        'banner': updated.bannerUrl,
        'website': updated.website,
        'neighborhood': updated.neighborhoodLabel,
      }),
    });
    return ProfileOperationResult(
      success: true,
      profile: updated,
      rawEventJson: rawEvent,
      lud16: updated.lud16,
      lud16State: updated.lud16State,
      message: isShop
          ? 'Shop profile saved.'
          : 'Personal profile saved.',
      traceId: traceId,
    );
  }

  @override
  ProfileOperationResult updateOwnProfileImageBytes({
    required bool isShop,
    Uint8List? pictureBytes,
    Uint8List? bannerBytes,
    bool clearPicture = false,
    bool clearBanner = false,
  }) {
    final String traceId = _nextTrace('profile-img');
    Uint8List? cleanPic;
    Uint8List? cleanBanner;
    try {
      if (pictureBytes != null) {
        cleanPic = sanitizePickedImageBytes(pictureBytes).bytes;
      }
      if (bannerBytes != null) {
        cleanBanner = sanitizePickedImageBytes(bannerBytes).bytes;
      }
    } on ImageValidationException catch (e) {
      return ProfileOperationResult(
        success: false,
        errorCode: e.errorCode,
        message: e.message,
        traceId: traceId,
      );
    } on FormatException catch (e) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'IMAGE_FORMAT_UNSUPPORTED',
        message: e.message,
        traceId: traceId,
      );
    }

    final UserProfileModel current = isShop ? _shopProfile : _personalProfile;
    if (clearPicture || cleanPic != null) {
      AppRuntimeFacade.zeroizeByteBuffer(current.pictureBytes);
    }
    if (clearBanner || cleanBanner != null) {
      AppRuntimeFacade.zeroizeByteBuffer(current.bannerBytes);
    }
    final UserProfileModel updated = current.copyWith(
      pictureBytes: cleanPic,
      clearPictureBytes: clearPicture,
      bannerBytes: cleanBanner,
      clearBannerBytes: clearBanner,
    );
    if (isShop) {
      _shopProfile = updated;
    } else {
      _personalProfile = updated;
    }
    return ProfileOperationResult(
      success: true,
      profile: updated,
      lud16: updated.lud16,
      lud16State: updated.lud16State,
      message: 'Photo updated with location metadata removed.',
      traceId: traceId,
    );
  }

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
    final ProfileOperationResult localRes = updateOwnProfileImageBytes(
      isShop: isShop,
      pictureBytes: isBanner ? null : image.bytes,
      bannerBytes: isBanner ? image.bytes : null,
    );
    if (!localRes.success || localRes.profile == null) {
      return localRes;
    }
    final UserProfileModel current = localRes.profile!;
    final Uint8List cleanBytes =
        (isBanner ? current.bannerBytes : current.pictureBytes) ?? image.bytes;
    final String digest = sha256Hex(cleanBytes);
    final bool usePublicBlossom =
        !isShop && current.syncProfileToPublicNostr && isLiveNetworkEnabled;
    final String? pinnedOrigin = activeBlossomOriginUrl;
    final bool hasCommunityBlossom =
        pinnedOrigin != null && pinnedOrigin.trim().isNotEmpty;
    String? previewUrl;
    String? publicMetaUrl;
    if (usePublicBlossom) {
      publicBlossomUploadCount += 1;
      final String ext = image.mimeType == 'image/png'
          ? 'png'
          : (image.mimeType == 'image/webp' ? 'webp' : 'jpg');
      publicMetaUrl = ExternalMediaLinkSanitizer.sanitizeUrl(
        '$_publicBlossomServerUrl/$digest.$ext',
        forceImageKind: true,
        blockedHosts: privateCommunityHosts,
      )?.url;
      if (hasCommunityBlossom) {
        communityBlossomUploadCount += 1;
        _blossomImageCache.putOwnedCopy(digest, cleanBytes);
        previewUrl = AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
          '$pinnedOrigin/blossom/$digest',
          allowedBlossomOriginUrl: pinnedOrigin,
        );
      } else {
        previewUrl = publicMetaUrl;
      }
    } else {
      communityBlossomUploadCount += 1;
      _blossomImageCache.putOwnedCopy(digest, cleanBytes);
      previewUrl = !hasCommunityBlossom
          ? null
          : AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
              '$pinnedOrigin/blossom/$digest',
              allowedBlossomOriginUrl: pinnedOrigin,
            );
    }
    final bool hasDraftOverrides = displayName != null ||
        about != null ||
        website != null ||
        neighborhoodLabel != null;
    if (hasDraftOverrides) {
      final String effectiveName =
          (displayName != null && displayName.trim().isNotEmpty)
              ? displayName.trim()
              : current.displayName;
      final ProfileOperationResult saveRes = updateOwnProfile(
        isShop: isShop,
        displayName: effectiveName,
        about: about ?? current.about,
        pictureAssetPath: isBanner
            ? (current.pictureUrl ?? current.pictureAssetPath)
            : (previewUrl ?? current.pictureAssetPath),
        bannerAssetPath: isBanner
            ? (previewUrl ?? current.bannerAssetPath)
            : (current.bannerUrl ?? current.bannerAssetPath),
        publicPictureUrl: isBanner ? null : publicMetaUrl,
        publicBannerUrl: isBanner ? publicMetaUrl : null,
        website: website ?? current.website,
        neighborhoodLabel: neighborhoodLabel ?? current.neighborhoodLabel,
        linkedShopPubkey: current.linkedShopPubkey,
        linkedOwnerPubkey: current.linkedOwnerPubkey,
      );
      if (!saveRes.success) {
        return ProfileOperationResult(
          success: false,
          profile: current,
          errorCode: saveRes.errorCode,
          message: saveRes.message,
          traceId: saveRes.traceId ?? localRes.traceId,
        );
      }
      if (!isShop && publicMetaUrl == null) {
        if (isBanner) {
          lastPublishedPublicBannerUrl = null;
        } else {
          lastPublishedPublicPictureUrl = null;
        }
      }
      return ProfileOperationResult(
        success: true,
        profile: saveRes.profile,
        rawEventJson: saveRes.rawEventJson,
        lud16: saveRes.lud16,
        lud16State: saveRes.lud16State,
        message: isBanner
            ? 'Cover photo updated with location metadata removed.'
            : 'Profile photo updated with location metadata removed.',
        traceId: saveRes.traceId ?? localRes.traceId,
      );
    }
    final UserProfileModel updated = current.copyWith(
      pictureAssetPath: isBanner
          ? current.pictureAssetPath
          : (previewUrl ?? current.pictureAssetPath),
      pictureUrl:
          isBanner ? current.pictureUrl : (previewUrl ?? current.pictureUrl),
      bannerAssetPath: isBanner
          ? (previewUrl ?? current.bannerAssetPath)
          : current.bannerAssetPath,
      bannerUrl:
          isBanner ? (previewUrl ?? current.bannerUrl) : current.bannerUrl,
    );
    if (isShop) {
      _shopProfile = updated;
    } else {
      _personalProfile = updated;
      if (isBanner) {
        lastPublishedPublicBannerUrl = publicMetaUrl;
      } else {
        lastPublishedPublicPictureUrl = publicMetaUrl;
      }
    }
    return ProfileOperationResult(
      success: true,
      profile: updated,
      lud16: updated.lud16,
      lud16State: updated.lud16State,
      message: isBanner
          ? 'Cover photo updated with location metadata removed.'
          : 'Profile photo updated with location metadata removed.',
      traceId: localRes.traceId,
    );
  }

  /// Optional test hook overriding [hydrateOwnProfileFromPublicRelays].
  Future<ProfileHydrationResult> Function()? hydrateOwnProfileOverride;

  /// Optional deterministic public Nostr profile payload applied by default
  /// in [hydrateOwnProfileFromPublicRelays] when [hydrateOwnProfileOverride] is null.
  ProfileHydrationResult? cannedHydrationResult;

  int hydrateOwnProfileCallCount = 0;

  @override
  Future<ProfileHydrationResult> hydrateOwnProfileFromPublicRelays() async {
    hydrateOwnProfileCallCount += 1;
    final String traceId = _nextTrace('hydrate-profile');
    if (hydrateOwnProfileOverride != null) {
      return hydrateOwnProfileOverride!();
    }
    final ProfileHydrationResult? canned = cannedHydrationResult;
    if (canned != null) {
      if (canned.success && canned.hydrated) {
        final String? safePic = AppRuntimeFacade.resolveDisplayImageUrl(
          canned.pictureUrl,
          isInternational: false,
          showInternationalImages: false,
          allowedBlossomOriginUrl: activeBlossomOriginUrl,
          privateCommunityHosts: privateCommunityHosts,
          allowPublicHttps: true,
        );
        final String? safeBanner = AppRuntimeFacade.resolveDisplayImageUrl(
          canned.bannerUrl,
          isInternational: false,
          showInternationalImages: false,
          allowedBlossomOriginUrl: activeBlossomOriginUrl,
          privateCommunityHosts: privateCommunityHosts,
          allowPublicHttps: true,
        );
        final String? validExtLud16 = canned.appliedExternalLud16 &&
                canned.lud16 != null &&
                canned.lud16!.trim().isNotEmpty
            ? AppRuntimeFacade.validateLud16FormatStrict(canned.lud16!)
            : null;
        _personalProfile = _personalProfile.copyWith(
          displayName: (canned.displayName != null &&
                  canned.displayName!.trim().isNotEmpty)
              ? canned.displayName!.trim()
              : _personalProfile.displayName,
          about: canned.about ?? _personalProfile.about,
          pictureUrl: safePic ?? _personalProfile.pictureUrl,
          bannerUrl: safeBanner ?? _personalProfile.bannerUrl,
          website: canned.website ?? _personalProfile.website,
          nip05: canned.nip05 ?? _personalProfile.nip05,
          lud16: validExtLud16 ?? _personalProfile.lud16,
          lud16State: validExtLud16 != null
              ? Lud16States.activeByoOverride
              : _personalProfile.lud16State,
        );
      }
      return ProfileHydrationResult(
        success: canned.success,
        hydrated: canned.hydrated,
        displayName: canned.displayName,
        about: canned.about,
        pictureUrl: canned.pictureUrl,
        bannerUrl: canned.bannerUrl,
        website: canned.website,
        lud16: canned.lud16,
        nip05: canned.nip05,
        appliedExternalLud16: canned.appliedExternalLud16,
        profile: _personalProfile,
        message: canned.message,
        errorCode: canned.errorCode,
        traceId: canned.traceId ?? traceId,
      );
    }
    return ProfileHydrationResult(
      success: true,
      hydrated: false,
      profile: _personalProfile,
      message: 'No public Nostr profile updates found.',
      traceId: traceId,
    );
  }

  @override
  ProfileOperationResult setSyncProfileToPublicNostr(bool enabled) {
    final String traceId = _nextTrace('public-sync-toggle');
    _personalProfile = _personalProfile.copyWith(
      syncProfileToPublicNostr: enabled,
    );
    return ProfileOperationResult(
      success: true,
      profile: _personalProfile,
      lud16: _personalProfile.lud16,
      lud16State: _personalProfile.lud16State,
      message: enabled
          ? 'Public Nostr profile sync turned on.'
          : 'Public Nostr profile sync turned off. Your profile stays community-only.',
      traceId: traceId,
    );
  }

  @override
  List<CommunitySummaryModel> loadJoinedCommunities() =>
      List<CommunitySummaryModel>.unmodifiable(
        _communities.where((CommunitySummaryModel c) => c.isJoined),
      );

  static const CommunitySummaryModel _unjoinedLiveCommunity =
      CommunitySummaryModel(
    id: '',
    name: 'Kijiji',
    shortName: 'Kijiji',
    relayUrl: '',
    lnurlDomain: '',
    addressRailMode: 'COMMUNITY_SPARK_MANAGED',
    isMockupFallbackDomain: false,
    approxMemberCount: 0,
    verifiedMerchantCount: 0,
    weatherCode: 'sunny',
    cityTemperatureCelsius: 24,
    localCurrency: 'KES',
    welcomeSummary:
        'Join a community to connect with neighbors and local merchants.',
    isJoined: false,
  );

  static String? _deriveFakeBlossomOriginForCommunity(
    CommunitySummaryModel community,
  ) {
    if (community.id == 'kijiji-local') {
      return 'https://media.kijiji.example';
    }
    final String relay = community.relayUrl.trim();
    if (relay.isEmpty) {
      return null;
    }
    final Uri? uri = Uri.tryParse(relay);
    final String host = uri?.host.toLowerCase() ?? '';
    if (host.isEmpty || !AppRuntimeFacade.isValidPublicFqdn(host)) {
      return null;
    }
    return 'https://media.$host';
  }

  @override
  String? get activeBlossomOriginUrl {
    final String synced = _syncStatus.activeBlossomUrl.trim();
    if (synced.isNotEmpty &&
        AppRuntimeFacade._parsePinnedHttpsOriginHost(synced) != null) {
      return synced;
    }
    final CommunitySummaryModel active = loadActiveCommunity();
    if (!active.isJoined) {
      return null;
    }
    return _deriveFakeBlossomOriginForCommunity(active);
  }

  @override
  String? get activeRelayHost {
    final String syncedRelay = _syncStatus.activeRelayUrl.trim();
    if (syncedRelay.isNotEmpty) {
      final Uri? uri = Uri.tryParse(syncedRelay);
      final String host = uri?.host.trim().toLowerCase() ?? '';
      if (host.isNotEmpty && AppRuntimeFacade.isValidPublicFqdn(host)) {
        return host;
      }
    }
    final CommunitySummaryModel active = loadActiveCommunity();
    if (!active.isJoined) return null;
    final Uri? uri = Uri.tryParse(active.relayUrl.trim());
    final String host = uri?.host.trim().toLowerCase() ?? '';
    return host.isNotEmpty && AppRuntimeFacade.isValidPublicFqdn(host)
        ? host
        : null;
  }

  @override
  CommunitySummaryModel loadActiveCommunity() {
    if (_communities.isEmpty) {
      return _unjoinedLiveCommunity;
    }
    return _communities.firstWhere(
      (CommunitySummaryModel c) => c.id == _activeCommunityId,
      orElse: () => _communities.first,
    );
  }

  @override
  CommunitySummaryModel previewClosedCommunityByInvite(String inviteCode) {
    final String clean = inviteCode.trim();
    final String upper = clean.toUpperCase();
    if (upper == 'KILIFI-KIJIJI-2026') {
      return _communities.firstWhere(
        (CommunitySummaryModel c) => c.id == 'kijiji-local',
        orElse: () => _communities.first,
      );
    }
    final CommunitySummaryModel kilifi = _communities.firstWhere(
      (CommunitySummaryModel c) => c.id == 'kilifi_circular',
      orElse: () => _communities.last,
    );
    if (clean.isEmpty ||
        upper == 'KIJIJI-KILIFI-2026' ||
        clean.toLowerCase().startsWith('inv_')) {
      return kilifi;
    }
    return CommunitySummaryModel(
      id: 'comm_${clean.toLowerCase().replaceAll(RegExp(r'[^a-z0-9]'), '_')}',
      name: 'Circular Community ($clean)',
      shortName: 'Invite Community',
      relayUrl: 'wss://community.circular.example',
      lnurlDomain: 'community.circular.example',
      addressRailMode: 'COMMUNITY_SPARK_MANAGED',
      isMockupFallbackDomain: false,
      approxMemberCount: 120,
      verifiedMerchantCount: 12,
      weatherCode: 'sunny',
      cityTemperatureCelsius: 27,
      localCurrency: 'KES',
      welcomeSummary:
          'Invite-only Bitcoin circular economy community for local neighbors and merchants.',
      isJoined: false,
    );
  }

  @override
  CommunityOperationResult joinCommunityWithInvite({
    required String relayUrl,
    required String inviteCode,
  }) {
    final String traceId = _nextTrace('comm-join');
    final String cleanRelay = relayUrl.trim();
    final String cleanInvite = inviteCode.trim();
    if (!cleanRelay.toLowerCase().startsWith('wss://') ||
        cleanRelay.length <= 6 ||
        cleanRelay.contains(' ')) {
      return CommunityOperationResult(
        success: false,
        errorCode: 'RELAY_TLS_REQUIRED',
        message: 'Community relay URL must use encrypted wss:// transport.',
        traceId: traceId,
      );
    }
    if (cleanInvite.length < 6) {
      return CommunityOperationResult(
        success: false,
        errorCode: 'COMMUNITY_INVITE_INVALID',
        message: 'Enter a valid closed-community invite code (e.g. KIJIJI-KILIFI-2026).',
        traceId: traceId,
      );
    }
    final int existingIdx = _communities.indexWhere(
      (CommunitySummaryModel c) =>
          c.relayUrl.toLowerCase() == cleanRelay.toLowerCase() ||
          (cleanInvite.toUpperCase() == 'KIJIJI-KILIFI-2026' &&
              c.id == 'kilifi_circular') ||
          (cleanInvite.toUpperCase() == 'KILIFI-KIJIJI-2026' &&
              c.id == 'kijiji-local'),
    );
    if (existingIdx >= 0) {
      final CommunitySummaryModel joined =
          _communities[existingIdx].copyWith(isJoined: true);
      _communities[existingIdx] = joined;
      return CommunityOperationResult(
        success: true,
        community: joined,
        relayUrl: joined.relayUrl,
        message: 'Joined ${joined.name}.',
        traceId: traceId,
      );
    }
    final CommunitySummaryModel preview =
        previewClosedCommunityByInvite(cleanInvite).copyWith(
      isJoined: true,
      relayUrl: cleanRelay,
    );
    _communities.add(preview);
    return CommunityOperationResult(
      success: true,
      community: preview,
      relayUrl: preview.relayUrl,
      message: 'Joined ${preview.name}.',
      traceId: traceId,
    );
  }

  @override
  CommunityOperationResult switchActiveCommunity(String communityId) {
    final String traceId = _nextTrace('comm-switch');
    final int idx = _communities.indexWhere(
      (CommunitySummaryModel c) => c.id == communityId && c.isJoined,
    );
    if (idx < 0) {
      return CommunityOperationResult(
        success: false,
        errorCode: 'COMMUNITY_NOT_JOINED',
        message: 'Join this community before switching to it.',
        traceId: traceId,
      );
    }
    final CommunitySummaryModel target = _communities[idx];
    final bool communityChanged = target.id != _activeCommunityId;
    _activeCommunityId = target.id;
    communityName = target.name;
    communityShortName = target.shortName;
    cityWeatherCode = target.weatherCode;
    cityTemperatureCelsius = target.cityTemperatureCelsius;
    final String? nextBlossom = _deriveFakeBlossomOriginForCommunity(target);
    _syncStatus = _syncStatus.copyWith(
      activeRelayUrl: target.relayUrl,
      activeBlossomUrl: nextBlossom ?? '',
    );
    if (communityChanged) {
      // Reset community-scoped feeds, groups, DMs, bookmarks, RSVPs, pins, and hides (`SEC-T4-09`).
      final Set<String> communityPostIds =
          _communityFeed.map((TownsquarePostItem p) => p.id).toSet();
      _communityFeed.clear();
      for (final String pid in communityPostIds) {
        _townsquareReplies.remove(pid);
      }
      _savedTownsquarePostIds.clear();
      _rsvpEventPostIds.clear();
      _repostedPostIds.clear();
      _likedPostIds.clear();
      _hiddenPostIds.clear();
      _chatGroups.clear();
      _groupChatMessages.clear();
      _memberGroupCreationTimestamps.clear();
      _privateDms.clear();
      _readChatMessageIds.clear();
      _classroomCourses.clear();
    }
    // Update community-managed handles to active community domain (preserving BYO override!)
    if (_personalProfile.lud16State != Lud16States.activeByoOverride &&
        _personalProfile.handle != null) {
      final String updatedLud16 =
          '${_personalProfile.handle!}@${target.lnurlDomain}';
      _personalProfile = _personalProfile.copyWith(
        lud16: updatedLud16,
        nip05: updatedLud16,
        addressRailMode: target.addressRailMode,
      );
    }
    if (_shopProfile.lud16State != Lud16States.activeByoOverride &&
        _shopProfile.handle != null) {
      final String updatedLud16 = '${_shopProfile.handle!}@${target.lnurlDomain}';
      _shopProfile = _shopProfile.copyWith(
        lud16: updatedLud16,
        nip05: updatedLud16,
        addressRailMode: target.addressRailMode,
      );
    }
    return CommunityOperationResult(
      success: true,
      community: target,
      relayUrl: target.relayUrl,
      message: 'Switched active community to ${target.name}.',
      traceId: traceId,
    );
  }

  @override
  List<String> loadPublicRelays() => List<String>.unmodifiable(_publicRelays);

  static String? _canonicalWssHost(String raw) {
    final String clean = raw.trim();
    if (clean.isEmpty ||
        clean.contains(r'\') ||
        RegExp(r'[\s\u0000-\u001F\u007F]').hasMatch(clean)) {
      return null;
    }
    final Uri? uri = Uri.tryParse(clean);
    if (uri == null ||
        uri.scheme.toLowerCase() != 'wss' ||
        !uri.hasAuthority ||
        uri.userInfo.isNotEmpty ||
        uri.authority.contains('@')) {
      return null;
    }
    final String host = uri.host.toLowerCase().replaceAll(RegExp(r'\.+$'), '');
    if (host.isEmpty ||
        !host.contains('.') ||
        host.startsWith('.') ||
        host.contains('..')) {
      return null;
    }
    return host;
  }

  @override
  CommunityOperationResult addPublicRelay(String wssUrl) {
    final String traceId = _nextTrace('relay-add');
    final String clean = wssUrl.trim();
    final String? host = _canonicalWssHost(clean);
    if (host == null) {
      return CommunityOperationResult(
        success: false,
        errorCode: 'RELAY_TLS_REQUIRED',
        message: 'Only encrypted wss:// public relay URLs are permitted (ws:// blocked).',
        traceId: traceId,
      );
    }
    final Set<String> blockedCommunityHosts = <String>{
      'relay.kijiji.example',
      'kilifi.circular.example',
    };
    for (final CommunitySummaryModel c in _communities) {
      final String? commHost = _canonicalWssHost(c.relayUrl);
      if (commHost != null) {
        blockedCommunityHosts.add(commHost);
      }
    }
    if (blockedCommunityHosts.contains(host)) {
      return CommunityOperationResult(
        success: false,
        errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
        message:
            'Your private community server stays separate from international public relays to protect local posts.',
        traceId: traceId,
      );
    }
    final String lower = clean.toLowerCase();
    if (!_publicRelays.any((String r) => r.toLowerCase() == lower)) {
      _publicRelays.add(clean);
    }
    return CommunityOperationResult(
      success: true,
      relayUrl: clean,
      message: 'Added public relay $clean.',
      traceId: traceId,
    );
  }

  @override
  void removePublicRelay(String wssUrl) {
    _publicRelays.removeWhere(
      (String r) => r.toLowerCase() == wssUrl.trim().toLowerCase(),
    );
  }

  @override
  List<PrivateDmMessage> loadPrivateDms({String? peerPubkey}) {
    final Iterable<PrivateDmMessage> visible = _privateDms.where(
      (PrivateDmMessage m) => !isClassroomProgressEnvelope(m.body),
    );
    if (peerPubkey == null || peerPubkey.trim().isEmpty) {
      return List<PrivateDmMessage>.unmodifiable(visible);
    }
    final String clean = peerPubkey.trim();
    return List<PrivateDmMessage>.unmodifiable(
      visible.where((PrivateDmMessage m) => m.peerPubkey == clean),
    );
  }

  @override
  DmOperationResult sendPrivateDm({
    required String recipientPubkey,
    required String content,
    String protocol = 'nip17',
  }) {
    final String traceId = _nextTrace('dm-send');
    final String cleanProto = protocol.trim().toLowerCase();
    if (cleanProto != 'nip17') {
      return DmOperationResult(
        success: false,
        errorCode: 'RELAY_NIP04_FORBIDDEN',
        message: 'Unencrypted legacy direct messages are blocked for your privacy.',
        traceId: traceId,
      );
    }
    final String cleanPeer = recipientPubkey.trim();
    final String cleanBody = content.trim();
    if (cleanPeer.isEmpty ||
        cleanBody.isEmpty ||
        utf8.encode(cleanBody).length > 4096) {
      return DmOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Enter a recipient and message between 1 and 4,096 bytes.',
        traceId: traceId,
      );
    }
    final UserProfileModel? peer = loadPublicProfile(cleanPeer);
    if (isActiveMemberTourist &&
        (peer == null || !isAuthoritativeMerchantOrSteward(peer))) {
      return DmOperationResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message:
            'As a guest, you can message verified merchants and community stewards.',
        traceId: traceId,
      );
    }
    final String peerName = peer?.displayName ??
        (cleanPeer.length >= 8 ? 'Member ${cleanPeer.substring(0, 8)}…' : cleanPeer);
    final PrivateDmMessage dm = PrivateDmMessage(
      id: 'dm_${_dmCounter++}',
      peerPubkey: cleanPeer,
      peerName: peerName,
      body: cleanBody,
      timestampLabel: formatDmClockTime(nowUnix),
      isOutgoing: true,
      protocolLabel: 'Private · End-to-End Encrypted',
      createdAtUnix: nowUnix,
      peerPictureUrl: peer?.pictureUrl,
    );
    _privateDms.add(dm);
    markChatThreadRead(cleanPeer);
    return DmOperationResult(
      success: true,
      dm: dm,
      message: 'Private encrypted message sent.',
      traceId: traceId,
    );
  }

  @override
  List<WalletContactItem> loadWalletContacts() =>
      List<WalletContactItem>.unmodifiable(_walletContacts);

  @override
  WalletContactItem addWalletContact({
    required String displayName,
    required String lud16,
    String roleBadge = 'Neighbor',
    String? pubkey,
  }) {
    final WalletContactItem item = WalletContactItem(
      id: 'contact_${_contactCounter++}',
      pubkey: pubkey,
      displayName: displayName.trim(),
      roleBadge: roleBadge.trim().isEmpty ? 'Neighbor' : roleBadge.trim(),
      lud16: lud16.trim().toLowerCase(),
      neighborhoodLabel: communityShortName,
    );
    _walletContacts.insert(0, item);
    return item;
  }

  @override
  bool removeWalletContact(String contactId) {
    final String clean = contactId.trim();
    if (clean.isEmpty) return false;
    final int before = _walletContacts.length;
    _walletContacts.removeWhere((WalletContactItem c) => c.id == clean);
    return _walletContacts.length < before;
  }

  @override
  List<ConfidentialReportSummary> loadReceivedConfidentialReports() {
    if (!isActiveMemberSteward) {
      return const <ConfidentialReportSummary>[];
    }
    return List<ConfidentialReportSummary>.unmodifiable(
      _receivedConfidentialReports,
    );
  }

  @override
  List<AppNotificationItem> loadNotifications() =>
      AppRuntimeFacade.deriveNotifications(this);

  @override
  ReportOperationResult submitConfidentialReport({
    required String category,
    required String targetRef,
  }) {
    final String traceId = _nextTrace('report');
    final String cleanCat = category.trim().toLowerCase();
    final String cleanTarget = targetRef.trim();
    if (!_validReportCategories.contains(cleanCat) || cleanTarget.isEmpty) {
      return ReportOperationResult(
        success: false,
        errorCode: 'MODERATION_REPORT_INVALID',
        message: 'Choose a valid report category and target reference.',
        traceId: traceId,
      );
    }
    final String reportId = 'rpt_ephemeral_${_reportCounter++}';
    // Double-ephemeral NIP-56/NIP-59 wrapper: strictly 0 reporter pubkey emitted!
    final String rawJson = jsonEncode(<String, dynamic>{
      'report_id': reportId,
      'protocol': 'nip56_nip59_double_ephemeral',
      'category': cleanCat,
      'target_ref': cleanTarget,
      'ephemeral_seal_pubkey':
          'e9e8e7e6e5e4e3e2e1e0d9d8d7d6d5d4c3c2c1c0b9b8b7b6a5a4a3a2a1a0f9f8',
    });
    return ReportOperationResult(
      success: true,
      reportId: reportId,
      category: cleanCat,
      rawEventJson: rawJson,
      message:
          'Sent confidentially to community stewards — your identity is never shared.',
      traceId: traceId,
    );
  }

  // ---- Slice M2.2 deterministic zero-sleep offline doubles ----

  String? _configuredSpendPin;
  String? _configuredShopSpendPin;
  int _failedPersonalPinAttempts = 0;
  int _failedShopPinAttempts = 0;
  int _physicalQrCounter = 1;
  SettingsPreferencesModel _settingsPreferences;
  bool _accountProvisioned;
  SyncStatusDto _syncStatus;

  /// Optional test hook overriding [fetchCommunityNip11Preview].
  final Future<Nip11CommunityPreviewDto> Function(String relayUrl)?
      previewOverride;

  /// Optional test hook overriding [joinCommunityLive].
  final Future<JoinCommunityLiveResultDto> Function({
    required String relayUrl,
    Uint8List? inviteCodeUtf8,
    String? expectedBlossomUrl,
  })? joinLiveOverride;

  /// Optional test hook overriding [syncActiveCommunity].
  final Future<SyncActiveCommunityResultDto> Function({
    required bool includePublicInternational,
    required bool flushOutboxFirst,
  })? syncOverride;

  int syncCallCount = 0;
  int flushOutboxCallCount = 0;
  int importAccountCallCount = 0;
  bool lastImportRestoredWallet = false;
  bool disposedAndDrained = false;

  bool get isAccountProvisioned => _accountProvisioned;

  void setSyncStatusForTest(SyncStatusDto next) {
    _syncStatus = next;
  }

  @override
  WalletOperationResult provisionSovereignAccount(String spendPin) {
    final String traceId = _nextTrace('provision');
    if (isWebSurface) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Account keys are stored only on your phone.',
        traceId: traceId,
      );
    }
    if (!isValidSpendPinFormat(spendPin)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Choose a Spend PIN between 4 and 12 digits.',
        traceId: traceId,
      );
    }
    if (_accountProvisioned) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Account already exists on this device.',
        traceId: traceId,
      );
    }
    _configuredSpendPin = spendPin;
    _accountProvisioned = true;
    _personalSpendPinUnlocked = false;
    _personalSpendPinUnlockedAtUnix = null;
    walletBackupState = WalletBackupState.lockedUnbacked;
    _personalProfile = _personalProfile.copyWith(
      syncProfileToPublicNostr: false,
    );
    return WalletOperationResult(
      success: true,
      invoiceOrReceipt: defaultPersonalPubkey,
      message: 'Account created cleanly.',
      traceId: traceId,
    );
  }

  @override
  Future<WalletOperationResult> importSovereignAccount({
    required String spendPin,
    required String nostrKey,
    String? nostrPassphrase,
    String? walletMnemonic,
  }) async {
    final String traceId = _nextTrace('import-account');
    if (isWebSurface) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Account keys are stored only on your phone.',
        traceId: traceId,
      );
    }
    if (!isValidSpendPinFormat(spendPin)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Choose a Spend PIN between 4 and 12 digits.',
        traceId: traceId,
      );
    }
    if (_accountProvisioned) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Account already exists on this device.',
        traceId: traceId,
      );
    }
    final String cleanKey = nostrKey.trim();
    final String lowerKey = cleanKey.toLowerCase();
    if (spendPin.contains('\u0000') ||
        cleanKey.contains('\u0000') ||
        (nostrPassphrase != null && nostrPassphrase.contains('\u0000')) ||
        (walletMnemonic != null && walletMnemonic.contains('\u0000'))) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Invalid control character in key input',
        traceId: traceId,
      );
    }
    if (cleanKey.isEmpty) {
      return WalletOperationResult(
        success: false,
        errorCode: 'INVALID_NOSTR_KEY',
        message:
            'Paste your private nsec1... or encrypted ncryptsec1... key to continue.',
        traceId: traceId,
      );
    }
    if (lowerKey.startsWith('npub1')) {
      return WalletOperationResult(
        success: false,
        errorCode: 'INVALID_NOSTR_KEY',
        message:
            "That's your public npub address — to sign in and post, paste your private nsec1... or encrypted ncryptsec1... key.",
        traceId: traceId,
      );
    }
    final bool isNsec = lowerKey.startsWith('nsec1') &&
        RegExp(r'^nsec1[02-9ac-hj-np-z]{40,}$').hasMatch(lowerKey);
    final bool isNcryptsec = lowerKey.startsWith('ncryptsec1') &&
        RegExp(r'^ncryptsec1[02-9ac-hj-np-z]{40,}$').hasMatch(lowerKey);
    if (!isNsec && !isNcryptsec) {
      return WalletOperationResult(
        success: false,
        errorCode: 'INVALID_NOSTR_KEY',
        message: 'Enter a valid private nsec1... or encrypted ncryptsec1... key.',
        traceId: traceId,
      );
    }
    if (isNcryptsec && (nostrPassphrase == null || nostrPassphrase.isEmpty)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'INVALID_PASSPHRASE',
        message: 'Enter the backup passphrase for your encrypted ncryptsec1... key.',
        traceId: traceId,
      );
    }

    bool restoredWallet = false;
    if (walletMnemonic != null && walletMnemonic.trim().isNotEmpty) {
      final List<String> words = walletMnemonic
          .trim()
          .split(RegExp(r'\s+'))
          .where((String w) => w.isNotEmpty)
          .toList();
      final bool allAlpha =
          words.every((String w) => RegExp(r'^[a-zA-Z]{2,16}$').hasMatch(w));
      if (words.length != 12 || !allAlpha) {
        return WalletOperationResult(
          success: false,
          errorCode: 'INVALID_MNEMONIC',
          message: 'Enter all 12 recovery words separated by spaces.',
          traceId: traceId,
        );
      }
      restoredWallet = true;
    }

    importAccountCallCount++;
    lastImportRestoredWallet = restoredWallet;
    _configuredSpendPin = spendPin;
    _accountProvisioned = true;
    _personalSpendPinUnlocked = false;
    _personalSpendPinUnlockedAtUnix = null;
    walletBackupState = restoredWallet
        ? WalletBackupState.active
        : WalletBackupState.lockedUnbacked;
    return WalletOperationResult(
      success: true,
      invoiceOrReceipt: defaultPersonalPubkey,
      message: restoredWallet
          ? 'Account and 12-word Bitcoin wallet restored cleanly.'
          : 'Account imported cleanly.',
      traceId: traceId,
    );
  }

  @override
  Future<Nip11CommunityPreviewDto> fetchCommunityNip11Preview(
    String relayUrl,
  ) async {
    if (previewOverride != null) {
      return previewOverride!(relayUrl);
    }
    final ParsedCommunityInviteUri? parsed = parseCommunityInviteUri(relayUrl);
    try {
      if (parsed == null) {
        throw RuntimeCommandException(
          errorCode: 'RELAY_NIP11_NON_COMPLIANT',
          message: 'Please enter a valid encrypted community address.',
          traceId: _nextTrace('nip11-err'),
        );
      }
      final Uri uri = Uri.parse(parsed.canonicalWssUrl);
      final String host = uri.host.toLowerCase();
      final String blossomOrigin = 'https://media.$host';
      final CommunitySummaryModel? matching = _communities
          .cast<CommunitySummaryModel?>()
          .firstWhere(
            (CommunitySummaryModel? c) =>
                c != null && c.relayUrl.toLowerCase() == parsed.canonicalWssUrl,
            orElse: () => null,
          );
      final DirectoryCard7Fields card = DirectoryCard7Fields(
        name: matching?.name ?? 'Local Community ($host)',
        welcomeSummary: matching?.welcomeSummary ??
            'Local neighbors, shops, and savings circles.',
        approxMemberCount: matching?.approxMemberCount ?? 180,
        verifiedMerchantCount: matching?.verifiedMerchantCount ?? 22,
        supportedLanguages: const <String>['en', 'sw'],
        localCurrency: matching?.localCurrency ?? 'KES',
        hasPublicClassroomPreview: true,
        publicClassroomPreviewRefs: const <String>['intro-savings'],
      );
      return Nip11CommunityPreviewDto(
        canonicalWssUrl: parsed.canonicalWssUrl,
        blossomUrl: blossomOrigin,
        supportedNips: const <int>[
          1, 9, 10, 11, 17, 22, 23, 25, 29, 40, 42, 43, 44, 50, 51, 52, 56, 57,
          58, 59, 65, 70, 78, 86, 92, 98, 99,
        ],
        authRequired: true,
        restrictedWrites: true,
        pubkey: defaultShopPubkey,
        lnurlDomain: matching?.lnurlDomain ?? host,
        addressRailMode: matching?.addressRailMode ?? 'COMMUNITY_SPARK_MANAGED',
        directoryCard: card,
      );
    } finally {
      parsed?.wipeInviteBytes();
    }
  }

  @override
  Future<JoinCommunityLiveResultDto> joinCommunityLive({
    required String relayUrl,
    Uint8List? inviteCodeUtf8,
    String? expectedBlossomUrl,
  }) async {
    try {
      if (joinLiveOverride != null) {
        return await joinLiveOverride!(
          relayUrl: relayUrl,
          inviteCodeUtf8: inviteCodeUtf8,
          expectedBlossomUrl: expectedBlossomUrl,
        );
      }
      final Nip11CommunityPreviewDto preview =
          await fetchCommunityNip11Preview(relayUrl);
      if (expectedBlossomUrl != null &&
          expectedBlossomUrl.trim().isNotEmpty &&
          expectedBlossomUrl.trim().toLowerCase() !=
              preview.blossomUrl.toLowerCase()) {
        throw RuntimeCommandException(
          errorCode: 'BLOSSOM_ORIGIN_INSECURE',
          message: 'Community media host changed during verification.',
          traceId: _nextTrace('join-blossom-mismatch'),
        );
      }
      if (inviteCodeUtf8 != null && inviteCodeUtf8.isNotEmpty) {
        final String decoded = utf8.decode(inviteCodeUtf8).trim().toUpperCase();
        if (decoded == 'INVALID' || decoded == 'EXPIRED') {
          throw RuntimeCommandException(
            errorCode: 'ADMISSION_INVITE_INVALID',
            message:
                "That invite couldn't be used. Ask for a fresh one and try again.",
            traceId: _nextTrace('join-invalid'),
          );
        }
        if (decoded == 'RATE_LIMIT') {
          throw RuntimeCommandException(
            errorCode: 'ADMISSION_RATE_LIMITED',
            message: 'Too many attempts. Please wait a few minutes.',
            traceId: _nextTrace('join-ratelimit'),
          );
        }
      }

      final String host = Uri.parse(preview.canonicalWssUrl).host.toLowerCase();
      final String commId = host.replaceAll('.', '_');
      final int existingIdx = _communities.indexWhere(
        (CommunitySummaryModel c) =>
            c.relayUrl.toLowerCase() == preview.canonicalWssUrl.toLowerCase(),
      );
      if (existingIdx >= 0) {
        _communities[existingIdx] = _communities[existingIdx].copyWith(
          isJoined: true,
        );
        _activeCommunityId = _communities[existingIdx].id;
      } else {
        _communities.add(
          CommunitySummaryModel(
            id: commId,
            name: preview.directoryCard.name,
            shortName: preview.directoryCard.name,
            relayUrl: preview.canonicalWssUrl,
            lnurlDomain: preview.lnurlDomain,
            addressRailMode: preview.addressRailMode,
            isMockupFallbackDomain: false,
            approxMemberCount: preview.directoryCard.approxMemberCount,
            verifiedMerchantCount: preview.directoryCard.verifiedMerchantCount,
            weatherCode: 'sunny',
            cityTemperatureCelsius: 24,
            localCurrency: preview.directoryCard.localCurrency,
            welcomeSummary: preview.directoryCard.welcomeSummary,
            isJoined: true,
          ),
        );
        _activeCommunityId = commId;
      }

      _syncStatus = _syncStatus.copyWith(
        connectivity: SyncConnectivityState.online,
        activeRelayUrl: preview.canonicalWssUrl,
        activeBlossomUrl: preview.blossomUrl,
        lastSyncUnix: nowUnix,
        revokedOrClosed: false,
        clearLastErrorCode: true,
      );

      return JoinCommunityLiveResultDto(
        communityId: _activeCommunityId,
        communityName: preview.directoryCard.name,
        relayUrl: preview.canonicalWssUrl,
        blossomUrl: preview.blossomUrl,
        admittedLive: true,
        syncedEventCount: 3,
        role: 'neighbor',
        directoryCard: preview.directoryCard,
      );
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(inviteCodeUtf8);
    }
  }

  @override
  Future<SyncActiveCommunityResultDto> syncActiveCommunity({
    bool includePublicInternational = true,
    bool flushOutboxFirst = true,
  }) async {
    syncCallCount++;
    if (syncOverride != null) {
      final SyncActiveCommunityResultDto out = await syncOverride!(
        includePublicInternational: includePublicInternational,
        flushOutboxFirst: flushOutboxFirst,
      );
      _syncStatus = out.status;
      return out;
    }
    final int flushed = flushOutboxFirst ? _syncStatus.pendingOutboxCount : 0;
    _syncStatus = _syncStatus.copyWith(
      connectivity: SyncConnectivityState.online,
      lastSyncUnix: nowUnix,
      pendingOutboxCount:
          flushOutboxFirst ? 0 : _syncStatus.pendingOutboxCount,
      clearLastErrorCode: true,
    );
    return SyncActiveCommunityResultDto(
      status: _syncStatus,
      pulledCommunityEvents: 1,
      pulledPublicEvents: includePublicInternational ? 1 : 0,
      flushedOutboxCount: flushed,
    );
  }

  @override
  Future<FlushOutboxResultDto> flushOutbox() async {
    flushOutboxCallCount++;
    final int flushed = _syncStatus.pendingOutboxCount;
    _syncStatus = _syncStatus.copyWith(
      pendingOutboxCount: 0,
      connectivity: SyncConnectivityState.online,
      clearLastErrorCode: true,
    );
    return FlushOutboxResultDto(
      flushedCount: flushed,
      remainingCount: 0,
      droppedRejectedCount: 0,
    );
  }

  @override
  Future<SyncStatusDto> querySyncStatus() =>
      Future<SyncStatusDto>.value(_syncStatus);

  @override
  Future<BlossomUploadResultDto> uploadBlossomImageFile({
    required String stagedFilePath,
    required String mime,
    String storageClass = 'B-1',
  }) async {
    final String cleanMime = mime.trim().toLowerCase();
    if (cleanMime != 'image/jpeg' &&
        cleanMime != 'image/png' &&
        cleanMime != 'image/webp') {
      throw RuntimeCommandException(
        errorCode: 'BLOSSOM_MIME_REJECTED',
        message: 'Unsupported image format.',
        traceId: _nextTrace('blossom-mime'),
      );
    }
    if (storageClass != 'A' && storageClass != 'B-1') {
      throw RuntimeCommandException(
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Invalid media storage class.',
        traceId: _nextTrace('blossom-class'),
      );
    }
    if (stagedFilePath.trim().isEmpty || stagedFilePath.contains('..')) {
      throw RuntimeCommandException(
        errorCode: 'BLOSSOM_SSRF_BLOCKED',
        message: 'Invalid media staging file path.',
        traceId: _nextTrace('blossom-path'),
      );
    }
    final String digest = sha256Hex(Uint8List.fromList(utf8.encode(stagedFilePath)));
    final String origin = _syncStatus.activeBlossomUrl;
    return BlossomUploadResultDto(
      sha256: digest,
      blossomUrl: origin,
      fullUrl: '$origin/blossom/$digest',
      mime: cleanMime,
      sizeBytes: 128,
      storageClass: storageClass,
      scanStatus: 'CLEAN',
    );
  }

  @override
  Future<BlossomUploadResultDto> uploadPublicBlossomImageFile({
    required String stagedFilePath,
    required String mime,
  }) async {
    final String cleanMime = mime.trim().toLowerCase();
    if (cleanMime != 'image/jpeg' &&
        cleanMime != 'image/png' &&
        cleanMime != 'image/webp') {
      throw RuntimeCommandException(
        errorCode: 'BLOSSOM_MIME_REJECTED',
        message: 'Unsupported image format.',
        traceId: _nextTrace('pub-blossom-mime'),
      );
    }
    if (stagedFilePath.trim().isEmpty || stagedFilePath.contains('..')) {
      throw RuntimeCommandException(
        errorCode: 'BLOSSOM_SSRF_BLOCKED',
        message: 'Invalid media staging file path.',
        traceId: _nextTrace('pub-blossom-path'),
      );
    }
    if (_isPrivateCommunityMediaRef(_publicBlossomServerUrl)) {
      throw RuntimeCommandException(
        errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
        message: 'Private community servers cannot host public International media.',
        traceId: _nextTrace('pub-blossom-scope'),
      );
    }
    final String digest =
        sha256Hex(Uint8List.fromList(utf8.encode(stagedFilePath)));
    final String ext = cleanMime == 'image/jpeg'
        ? 'jpg'
        : (cleanMime == 'image/webp' ? 'webp' : 'png');
    return BlossomUploadResultDto(
      sha256: digest,
      blossomUrl: _publicBlossomServerUrl,
      fullUrl: '$_publicBlossomServerUrl/$digest.$ext',
      mime: cleanMime,
      sizeBytes: 128,
      storageClass: 'PUBLIC_INTERNATIONAL',
      scanStatus: 'CLEAN',
    );
  }

  @override
  Future<TownsquarePhotoUploadBatchResult> uploadInternationalPostPhotos(
    List<Uint8List> photos,
  ) async {
    final String traceId = _nextTrace('intl-photo-batch');
    if (isWebSurface && isLiveNetworkEnabled) {
      return TownsquarePhotoUploadBatchResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message:
            'Public photo uploads to Nostr Blossom servers require the Android/iOS app.',
        traceId: traceId,
      );
    }
    if (photos.isEmpty) {
      return TownsquarePhotoUploadBatchResult(
        success: true,
        urls: const <String>[],
        traceId: traceId,
      );
    }
    final List<String> uploadedUrls = <String>[];
    for (final Uint8List raw in photos.take(4)) {
      try {
        final PickedProfileImage sanitized = sanitizePickedImageBytes(raw);
        final String digest = sha256Hex(sanitized.bytes);
        _listingPhotoCache.putOwnedCopy(digest, sanitized.bytes);
        final String ext = sanitized.mimeType == 'image/jpeg'
            ? 'jpg'
            : (sanitized.mimeType == 'image/webp' ? 'webp' : 'png');
        uploadedUrls.add('$_publicBlossomServerUrl/$digest.$ext');
      } on ImageValidationException catch (e) {
        return TownsquarePhotoUploadBatchResult(
          success: false,
          errorCode: e.errorCode,
          message: e.message,
          traceId: traceId,
        );
      } on FormatException catch (e) {
        return TownsquarePhotoUploadBatchResult(
          success: false,
          errorCode: 'IMAGE_FORMAT_UNSUPPORTED',
          message: e.message,
          traceId: traceId,
        );
      }
    }
    return TownsquarePhotoUploadBatchResult(
      success: true,
      urls: List<String>.unmodifiable(uploadedUrls),
      message: 'Photos uploaded to public Blossom server.',
      traceId: traceId,
    );
  }

  @override
  Future<TownsquarePhotoUploadBatchResult> uploadCommunityPhotos(
    List<Uint8List> photos,
  ) async {
    final String traceId = _nextTrace('comm-photo-batch');
    if (isWebSurface && isLiveNetworkEnabled) {
      return TownsquarePhotoUploadBatchResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Uploading community photos requires your phone app.',
        traceId: traceId,
      );
    }
    if (photos.isEmpty) {
      return TownsquarePhotoUploadBatchResult(
        success: true,
        urls: const <String>[],
        traceId: traceId,
      );
    }
    final List<String> uploadedRefs = <String>[];
    for (final Uint8List raw in photos.take(4)) {
      Uint8List? cleanBytes;
      try {
        final PickedProfileImage sanitized = sanitizePickedImageBytes(raw);
        cleanBytes = sanitized.bytes;
        final String digest = sha256Hex(cleanBytes);
        _listingPhotoCache.putOwnedCopy(digest, cleanBytes);
        _blossomImageCache.putOwnedCopy(digest, cleanBytes);
        final String ref = 'blossom://$digest';
        if (!uploadedRefs.contains(ref)) {
          uploadedRefs.add(ref);
        }
      } on ImageValidationException catch (e) {
        return TownsquarePhotoUploadBatchResult(
          success: false,
          errorCode: e.errorCode,
          message: e.message,
          traceId: traceId,
        );
      } on FormatException catch (e) {
        return TownsquarePhotoUploadBatchResult(
          success: false,
          errorCode: 'IMAGE_FORMAT_UNSUPPORTED',
          message: e.message,
          traceId: traceId,
        );
      } finally {
        AppRuntimeFacade.zeroizeByteBuffer(cleanBytes);
      }
    }
    return TownsquarePhotoUploadBatchResult(
      success: true,
      urls: List<String>.unmodifiable(uploadedRefs),
      message: 'Photos uploaded to community server.',
      traceId: traceId,
    );
  }

  /// Seeds a Blossom image in volatile RAM for offline widget tests (`C2`).
  void seedBlossomImageBytesForTest(String urlOrSha256, Uint8List bytes) {
    final String? digest = AppRuntimeFacade.extractPinnedBlossomSha256(
      urlOrSha256,
      allowedBlossomOriginUrl: activeBlossomOriginUrl,
    );
    if (digest != null && bytes.isNotEmpty) {
      _blossomImageCache.putOwnedCopy(digest, bytes);
    }
  }

  @override
  Uint8List? peekCachedBlossomImageBytes(String urlOrSha256) {
    final String? digest = AppRuntimeFacade.extractPinnedBlossomSha256(
      urlOrSha256,
      allowedBlossomOriginUrl: activeBlossomOriginUrl,
    );
    if (digest == null) return null;
    final Uint8List? hit = _blossomImageCache.get(digest);
    if (hit != null) return hit;
    final Uint8List? listingHit = _listingPhotoCache.get(digest);
    return listingHit != null ? Uint8List.fromList(listingHit) : null;
  }

  @override
  Future<Uint8List?> fetchAuthenticatedBlossomImage(String urlOrSha256) async {
    return peekCachedBlossomImageBytes(urlOrSha256);
  }

  @override
  Future<bool> copySensitiveToClipboard(
    String text, {
    int autoClearSeconds = 60,
  }) {
    return const ScreenSecurityChannel().copySensitiveToClipboard(
      text,
      autoClearSeconds: autoClearSeconds,
    );
  }

  @override
  bool isAuthoritativeMerchantOnly(UserProfileModel profile) {
    if (profile.isVerifiedMerchant) {
      return true;
    }
    final String pkLower = profile.pubkey.trim().toLowerCase();
    if (pkLower.isNotEmpty) {
      if (_hasShopVault &&
          canPublishMerchantDeals &&
          pkLower == _shopProfile.pubkey.toLowerCase()) {
        return true;
      }
      for (final MarketMerchantItem pin in _liveCommunityMapMerchants) {
        if (pin.verifiedByCommunity &&
            pin.merchantPubkey != null &&
            pin.merchantPubkey!.trim().toLowerCase() == pkLower) {
          return true;
        }
      }
    }
    return AppRuntimeFacade.isAuthoritativeMerchantOnlyProfile(profile);
  }

  @override
  bool isAuthoritativeMerchantOrSteward(UserProfileModel profile) {
    if (profile.isVerifiedMerchant || profile.isCommunitySteward) {
      return true;
    }
    final String pkLower = profile.pubkey.trim().toLowerCase();
    if (pkLower.isNotEmpty) {
      if (_hasShopVault && pkLower == _shopProfile.pubkey.toLowerCase()) {
        return true;
      }
      if (pkLower == _personalProfile.pubkey.toLowerCase() &&
          (isActiveMemberSteward || canPublishMerchantDeals)) {
        return true;
      }
      for (final MarketMerchantItem pin in _liveCommunityMapMerchants) {
        if (pin.verifiedByCommunity &&
            pin.merchantPubkey != null &&
            pin.merchantPubkey!.trim().toLowerCase() == pkLower) {
          return true;
        }
      }
    }
    return AppRuntimeFacade.isVerifiedMerchantOrStewardProfile(profile);
  }

  @override
  Future<BlossomFetchResultDto> fetchBlossomImageFile({
    required String sha256,
    String storageClass = 'B-1',
    String? blossomUrl,
  }) async {
    final String cleanHash = sha256.trim().toLowerCase();
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(cleanHash)) {
      throw RuntimeCommandException(
        errorCode: 'BLOSSOM_HASH_MISMATCH',
        message: 'Invalid media hash.',
        traceId: _nextTrace('blossom-hash'),
      );
    }
    if (storageClass == 'B-1' &&
        blossomUrl != null &&
        blossomUrl.trim().isNotEmpty) {
      throw RuntimeCommandException(
        errorCode: 'BLOSSOM_SSRF_BLOCKED',
        message: 'Private community media cannot override the pinned media host.',
        traceId: _nextTrace('blossom-b1-pin'),
      );
    }
    return BlossomFetchResultDto(
      sha256: cleanHash,
      cachedFilePath: 'media_cache/${storageClass == 'A' ? 'a' : 'b1'}/$cleanHash',
      mime: 'image/png',
      sizeBytes: 128,
      storageClass: storageClass,
    );
  }

  /// Test hook controlling the return value of [completeNativeDeviceResetStorageWipe].
  bool completeNativeDeviceResetStorageWipeResultForTest = true;

  @override
  Future<bool> completeNativeDeviceResetStorageWipe() async {
    _blossomImageCache.clearAndZeroize();
    _listingPhotoCache.clearAndZeroize();
    return completeNativeDeviceResetStorageWipeResultForTest;
  }

  @override
  Future<void> disposeAndDrain() async {
    disposedAndDrained = true;
    dispose();
  }

  // ==========================================================================
  // Milestone 2 · Slice M2.3 Offline Fake Runtime Implementations
  // ==========================================================================

  @override
  WalletOperationResult setActiveWalletSlot(ProfileSlot slot) {
    final String traceId = _nextTrace('slot');
    if (slot == ProfileSlot.shop && !_hasShopVault) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Shop wallet is not provisioned on this device.',
        traceId: traceId,
      );
    }
    _activeWalletSlot = slot;
    return WalletOperationResult(
      success: true,
      message: slot == ProfileSlot.shop
          ? 'Switched to Shop Wallet'
          : 'Switched to Personal Wallet',
      traceId: traceId,
    );
  }

  int refreshFiatRatesCallCount = 0;

  @override
  FiatRateRefreshResult refreshFiatRates() {
    refreshFiatRatesCallCount += 1;
    final String traceId = _nextTrace('rates');
    final CommunitySummaryModel activeComm = loadActiveCommunity();
    final String currency = _effectiveFiatCurrency(activeComm);
    rateFetchedAtUnix = nowUnix;
    if (_rateHistory.isEmpty ||
        (_rateHistory.last.timestampUnix + 300 <= nowUnix)) {
      _rateHistory.add(
        RateHistoryPoint(
          timestampUnix: nowUnix,
          satsPerFiatMajorX100: satsPerFiatMajorX100,
        ),
      );
      while (_rateHistory.length > 24) {
        _rateHistory.removeAt(0);
      }
    }
    return FiatRateRefreshResult(
      success: true,
      currency: currency,
      satsPerFiatMajorX100: satsPerFiatMajorX100,
      fetchedAtUnix: rateFetchedAtUnix,
      source: 'cache',
      rateHistory: rateHistory,
      message: 'Rates refreshed.',
      traceId: traceId,
    );
  }

  @override
  Future<FiatRateRefreshResult> refreshFiatRatesAsync() =>
      Future<FiatRateRefreshResult>.value(refreshFiatRates());

  @override
  WalletOperationResult configureFiatPreferences(String? currency) {
    final String traceId = _nextTrace('fiat-pref');
    if (currency == null || currency.trim().isEmpty) {
      _preferredCurrencyOverride = null;
      return WalletOperationResult(
        success: true,
        message: 'Using community default currency.',
        traceId: traceId,
      );
    }
    final String normalized = currency.trim().toUpperCase();
    if (!allowedFiatPreferences.contains(normalized)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'EXCHANGE_RATE_UNAVAILABLE',
        message: 'Unsupported currency preference.',
        traceId: traceId,
      );
    }
    _preferredCurrencyOverride = normalized;
    return WalletOperationResult(
      success: true,
      message: normalized == 'SATS_ONLY'
          ? 'Showing sats only.'
          : 'Currency preference updated to $normalized.',
      traceId: traceId,
    );
  }

  @override
  WalletOperationResult configureQuickZapDefault(int amountSats) {
    final String traceId = _nextTrace('quick-zap');
    if (amountSats < 1 || amountSats > quickZapMaxConfigSats) {
      return WalletOperationResult(
        success: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        message: 'Quick-Zap default must be between 1 and 5,000 sats.',
        traceId: traceId,
      );
    }
    _quickZapDefaultSats = amountSats;
    return WalletOperationResult(
      success: true,
      message: 'Quick-Zap default set to ${formatGroupedInt(amountSats)} sats.',
      traceId: traceId,
    );
  }

  static const String _bech32Charset = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

  static String? _tryDecodeBech32LnurlUrl(String rawLower) {
    if (!rawLower.startsWith('lnurl1') || rawLower.length < 14) {
      return null;
    }
    final String dataPart = rawLower.substring(6);
    if (dataPart.length <= 6) return null;
    final String payloadPart = dataPart.substring(0, dataPart.length - 6);
    final List<int> words = <int>[];
    for (int i = 0; i < payloadPart.length; i++) {
      final int idx = _bech32Charset.indexOf(payloadPart[i]);
      if (idx < 0) return null;
      words.add(idx);
    }
    int acc = 0;
    int bits = 0;
    final List<int> out = <int>[];
    for (final int v in words) {
      acc = (acc << 5) | v;
      bits += 5;
      while (bits >= 8) {
        bits -= 8;
        out.add((acc >> bits) & 0xFF);
      }
    }
    try {
      return utf8.decode(out, allowMalformed: false);
    } on FormatException {
      return null;
    }
  }

  static int? _parseBolt11AmountSats(String invLower, String prefix) {
    final int sep = invLower.lastIndexOf('1');
    if (sep <= prefix.length) return null;
    final String amountStr = invLower.substring(prefix.length, sep);
    if (amountStr.isEmpty) return null;
    final RegExpMatch? m = RegExp(r'^(\d+)([munp]?)$').firstMatch(amountStr);
    if (m == null) return null;
    final int? numVal = int.tryParse(m.group(1)!);
    if (numVal == null || numVal <= 0) return null;
    final String mult = m.group(2) ?? '';
    switch (mult) {
      case '':
        return numVal * 100000000;
      case 'm':
        return numVal * 100000;
      case 'u':
        return numVal * 100;
      case 'n':
        return (numVal % 10 == 0) ? (numVal ~/ 10) : null;
      case 'p':
        return (numVal % 10000 == 0) ? (numVal ~/ 10000) : null;
      default:
        return null;
    }
  }

  @override
  SmartSendClassificationResult classifyPaymentTarget(String raw) {
    final String traceId = _nextTrace('classify');
    final String trimmed = raw.trim();
    if (trimmed.isEmpty) {
      return SmartSendClassificationResult(
        isValid: false,
        errorCode: 'WALLET_INVOICE_MALFORMED',
        errorMessage: 'Enter or paste a payment target.',
        traceId: traceId,
      );
    }
    final bool isRegtest = _bitcoinNetwork.toLowerCase() == 'regtest';
    String candidate = trimmed;
    final String lowerOrig = trimmed.toLowerCase();
    if (lowerOrig.startsWith('lightning:')) {
      candidate = trimmed.substring('lightning:'.length).trim();
    } else if (lowerOrig.startsWith('bitcoin:')) {
      candidate = trimmed.substring('bitcoin:'.length).trim();
      final int qIdx = candidate.indexOf('?');
      if (qIdx >= 0) {
        candidate = candidate.substring(0, qIdx).trim();
      }
    }
    final String lower = candidate.toLowerCase();

    // 1. Hard-block plaintext http:// LNURL (`NEG-03`)
    if (lower.startsWith('http://')) {
      return SmartSendClassificationResult(
        isValid: false,
        errorCode: 'WALLET_PLAINTEXT_HTTP_LNURL_BLOCKED',
        errorMessage: 'Plaintext http:// LNURL links are blocked for your security.',
        traceId: traceId,
      );
    }

    // 2. Bech32 lnurl1... (decode and verify https:// only!)
    if (lower.startsWith('lnurl1')) {
      final String? decoded = _tryDecodeBech32LnurlUrl(lower);
      if (decoded == null) {
        return SmartSendClassificationResult(
          isValid: false,
          errorCode: 'WALLET_INVOICE_MALFORMED',
          errorMessage: 'Invalid LNURL code.',
          traceId: traceId,
        );
      }
      if (decoded.trim().toLowerCase().startsWith('http://')) {
        return SmartSendClassificationResult(
          isValid: false,
          errorCode: 'WALLET_PLAINTEXT_HTTP_LNURL_BLOCKED',
          errorMessage: 'Plaintext http:// LNURL links are blocked for your security.',
          traceId: traceId,
        );
      }
      return classifyPaymentTarget(decoded);
    }

    // 3. HTTPS LNURL
    if (lower.startsWith('https://')) {
      try {
        final ClassifiedPayoutTarget parsed =
            AppRuntimeFacade.classifyAndHashPayoutTargetV1(candidate);
        return SmartSendClassificationResult(
          isValid: true,
          targetKind: SmartSendTargetKind.lnurlHttps,
          canonicalTarget: parsed.canonicalTarget,
          requiresPin: false,
          traceId: traceId,
        );
      } on FormatException catch (e) {
        return SmartSendClassificationResult(
          isValid: false,
          errorCode: e.message,
          errorMessage: 'That HTTPS LNURL address cannot be reached safely.',
          traceId: traceId,
        );
      }
    }

    // 4. Lightning Address (user@public.fqdn)
    if (candidate.contains('@')) {
      final String? validLud16 =
          AppRuntimeFacade.validateLud16FormatStrict(candidate);
      if (validLud16 == null) {
        return SmartSendClassificationResult(
          isValid: false,
          errorCode: 'HANDLE_FORMAT_INVALID',
          errorMessage: 'Enter a valid Lightning Address (user@domain.com).',
          traceId: traceId,
        );
      }
      return SmartSendClassificationResult(
        isValid: true,
        targetKind: SmartSendTargetKind.lightningAddress,
        canonicalTarget: validLud16,
        requiresPin: false,
        traceId: traceId,
      );
    }

    // 5. BOLT11 invoice (`lnbcrt` on Regtest, `lnbc` excl. `lnbcrt` on Mainnet)
    if (lower.startsWith('lnbcrt') ||
        lower.startsWith('lnbc') ||
        lower.startsWith('lntb')) {
      final bool isInvoiceRegtest = lower.startsWith('lnbcrt');
      final bool isInvoiceMainnet =
          lower.startsWith('lnbc') && !isInvoiceRegtest;
      if ((isRegtest && !isInvoiceRegtest) ||
          (!isRegtest && !isInvoiceMainnet)) {
        return SmartSendClassificationResult(
          isValid: false,
          errorCode: 'WALLET_INVOICE_MALFORMED',
          errorMessage: 'Invoice network does not match this wallet.',
          traceId: traceId,
        );
      }
      final String prefix = isRegtest ? 'lnbcrt' : 'lnbc';
      final int sep = lower.lastIndexOf('1');
      if (sep <= prefix.length - 1 || lower.length - sep < 8) {
        return SmartSendClassificationResult(
          isValid: false,
          errorCode: 'WALLET_INVOICE_MALFORMED',
          errorMessage: 'Lightning invoice is malformed.',
          traceId: traceId,
        );
      }
      final int? embeddedSats = _parseBolt11AmountSats(lower, prefix);
      return SmartSendClassificationResult(
        isValid: true,
        targetKind: SmartSendTargetKind.bolt11,
        canonicalTarget: lower,
        embeddedAmountSats: embeddedSats,
        requiresPin: false,
        traceId: traceId,
      );
    }

    // 6. Spark address (`sparkrt1...` on Regtest, `spark1...` on Mainnet)
    if (lower.startsWith('sparkrt1') ||
        lower.startsWith('spark1') ||
        lower.startsWith('sparkt1')) {
      final bool isSparkRegtest = lower.startsWith('sparkrt1');
      final bool isSparkMainnet = lower.startsWith('spark1');
      if ((isRegtest && !isSparkRegtest) ||
          (!isRegtest && !isSparkMainnet) ||
          lower.length < 16) {
        return SmartSendClassificationResult(
          isValid: false,
          errorCode: 'WALLET_INVOICE_MALFORMED',
          errorMessage: 'Spark address network does not match this wallet.',
          traceId: traceId,
        );
      }
      return SmartSendClassificationResult(
        isValid: true,
        targetKind: SmartSendTargetKind.sparkAddress,
        canonicalTarget: lower,
        requiresPin: false,
        traceId: traceId,
      );
    }

    // 7. On-chain Bitcoin L1 (`bcrt1...` on Regtest, `bc1...`/`1...`/`3...` on Mainnet)
    final bool isL1Regtest =
        (lower.startsWith('bcrt1q') || lower.startsWith('bcrt1p')) &&
            lower.length >= 20 &&
            lower.length <= 90;
    final bool isL1Mainnet =
        ((lower.startsWith('bc1q') || lower.startsWith('bc1p')) &&
                lower.length >= 20 &&
                lower.length <= 90) ||
            ((candidate.startsWith('1') || candidate.startsWith('3')) &&
                RegExp(r'^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$')
                    .hasMatch(candidate));
    if (isL1Regtest || isL1Mainnet || lower.startsWith('tb1')) {
      if ((isRegtest && !isL1Regtest) || (!isRegtest && !isL1Mainnet)) {
        return SmartSendClassificationResult(
          isValid: false,
          errorCode: 'WALLET_ONCHAIN_ADDRESS_INVALID',
          errorMessage: 'Bitcoin address network does not match this wallet.',
          traceId: traceId,
        );
      }
      return SmartSendClassificationResult(
        isValid: true,
        targetKind: SmartSendTargetKind.bitcoinL1,
        canonicalTarget: lower.startsWith('bc') ? lower : candidate,
        requiresPin: true,
        traceId: traceId,
      );
    }

    return SmartSendClassificationResult(
      isValid: false,
      errorCode: 'WALLET_INVOICE_MALFORMED',
      errorMessage: 'Unsupported or invalid Bitcoin payment target.',
      traceId: traceId,
    );
  }

  @override
  ReceiveAddressResult createReceiveAddress({
    required ProfileSlot slot,
    required String rail,
  }) {
    final String traceId = _nextTrace('recv-addr');
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return ReceiveAddressResult(
        success: false,
        slot: slot,
        rail: rail,
        errorCode: blockCode,
        message: 'Back up your 12 recovery words before receiving Bitcoin.',
        traceId: traceId,
      );
    }
    if (slot == ProfileSlot.shop && !_hasShopVault) {
      return ReceiveAddressResult(
        success: false,
        slot: slot,
        rail: rail,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Shop wallet is not provisioned on this device.',
        traceId: traceId,
      );
    }
    final bool isRegtest = _bitcoinNetwork.toLowerCase() == 'regtest';
    final String cleanRail = rail.trim().toLowerCase();
    if (cleanRail == 'bitcoin_l1') {
      final String addr = isRegtest
          ? (slot == ProfileSlot.shop
              ? 'bcrt1qshop0kijiji0regtest0addr00000000000001'
              : 'bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080')
          : (slot == ProfileSlot.shop
              ? 'bc1qshop0kijiji0mainnet0addr00000000000001'
              : 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
      return ReceiveAddressResult(
        success: true,
        slot: slot,
        rail: 'bitcoin_l1',
        address: addr,
        message: 'Bitcoin deposit address ready.',
        traceId: traceId,
      );
    }
    if (cleanRail == 'spark') {
      final String addr = isRegtest
          ? (slot == ProfileSlot.shop
              ? 'sparkrt1qshop0kijiji0regtest00000000000001'
              : 'sparkrt1qpersonal0kijiji0regtest0000000001')
          : (slot == ProfileSlot.shop
              ? 'spark1qshop0kijiji0mainnet000000000000001'
              : 'spark1qpersonal0kijiji0mainnet00000000001');
      return ReceiveAddressResult(
        success: true,
        slot: slot,
        rail: 'spark',
        address: addr,
        message: 'Spark receive address ready.',
        traceId: traceId,
      );
    }
    return ReceiveAddressResult(
      success: false,
      slot: slot,
      rail: rail,
      errorCode: 'WALLET_INVOICE_MALFORMED',
      message: 'Unsupported receive rail.',
      traceId: traceId,
    );
  }

  @override
  ProfileOperationResult claimCommunityLnurlAlias({
    required ProfileSlot slot,
    required String handle,
    bool setActive = false,
  }) {
    final String traceId = _nextTrace('claim-alias');
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return ProfileOperationResult(
        success: false,
        errorCode: blockCode,
        message: 'Back up your 12 recovery words first.',
        traceId: traceId,
      );
    }
    final String? aliasDomain = optionalCommunityAliasDomain;
    if (aliasDomain == null) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'HANDLE_FORMAT_INVALID',
        message: 'Active community does not offer a separate alias domain.',
        traceId: traceId,
      );
    }
    final String cleanHandle = handle.trim().toLowerCase();
    if (!_handlePattern.hasMatch(cleanHandle) ||
        _reservedHandles.contains(cleanHandle)) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'HANDLE_FORMAT_INVALID',
        message: 'Invalid handle format.',
        traceId: traceId,
      );
    }
    final bool isShop = slot == ProfileSlot.shop;
    if (isShop && setActive && !_isShopPinSessionActive) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Enter your Shop Spend PIN to switch your shop address.',
        traceId: traceId,
      );
    }
    final UserProfileModel current = isShop ? _shopProfile : _personalProfile;
    final String aliasLud16 = '$cleanHandle@$aliasDomain';
    final String permLud16 =
        current.permanentLud16 ?? '$cleanHandle@$_platformLnurlDomain';
    final UserProfileModel updated = current.copyWith(
      permanentLud16: permLud16,
      communityAliasLud16: aliasLud16,
      lud16: setActive ? aliasLud16 : (current.lud16 ?? permLud16),
      lud16State: Lud16States.activeSparkBound,
      activeAddressSource: setActive
          ? ActiveLightningAddressSource.communityAlias
          : current.activeAddressSource,
      payoutTargetChangedRecently:
          isShop && setActive ? true : current.payoutTargetChangedRecently,
      payoutTargetUpdatedAtUnix:
          isShop && setActive ? nowUnix : current.payoutTargetUpdatedAtUnix,
    );
    if (isShop) {
      _shopProfile = updated;
    } else {
      _personalProfile = updated;
    }
    return ProfileOperationResult(
      success: true,
      profile: updated,
      lud16: updated.lud16,
      lud16State: updated.lud16State,
      message: 'Community alias $aliasLud16 claimed.',
      traceId: traceId,
    );
  }

  @override
  ProfileOperationResult selectActiveLightningAddress({
    required ProfileSlot slot,
    required ActiveLightningAddressSource source,
  }) {
    final String traceId = _nextTrace('select-addr');
    final String? blockCode =
        WalletActivationGuard.blockReasonCode(walletBackupState);
    if (blockCode != null) {
      return ProfileOperationResult(
        success: false,
        errorCode: blockCode,
        message: 'Back up your 12 recovery words first.',
        traceId: traceId,
      );
    }
    final bool isShop = slot == ProfileSlot.shop;
    if (isShop && !_isShopPinSessionActive) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Enter your Shop Spend PIN to change your shop address.',
        traceId: traceId,
      );
    }
    final UserProfileModel current = isShop ? _shopProfile : _personalProfile;
    final String? nextLud16 = source == ActiveLightningAddressSource.communityAlias
        ? current.communityAliasLud16
        : (current.permanentLud16 ?? current.lud16);
    if (nextLud16 == null || nextLud16.isEmpty) {
      return ProfileOperationResult(
        success: false,
        errorCode: 'HANDLE_FORMAT_INVALID',
        message: 'Requested Lightning Address is not available yet.',
        traceId: traceId,
      );
    }
    final UserProfileModel updated = current.copyWith(
      lud16: nextLud16,
      lud16State: Lud16States.activeSparkBound,
      activeAddressSource: source,
      payoutTargetChangedRecently:
          isShop ? true : current.payoutTargetChangedRecently,
      payoutTargetUpdatedAtUnix:
          isShop ? nowUnix : current.payoutTargetUpdatedAtUnix,
    );
    if (isShop) {
      _shopProfile = updated;
    } else {
      _personalProfile = updated;
    }
    return ProfileOperationResult(
      success: true,
      profile: updated,
      lud16: updated.lud16,
      lud16State: updated.lud16State,
      message: 'Active Lightning Address updated to $nextLud16.',
      traceId: traceId,
    );
  }

  @override
  HomeTilesSnapshot loadHomeTiles() {
    final HomeSnapshot snap = loadHomeSnapshot();
    final List<HomeTileModel> tiles = <HomeTileModel>[];

    // Slot 1: Backup Required (ONLY while LockedUnbacked)
    if (walletBackupState == WalletBackupState.lockedUnbacked) {
      tiles.add(const BackupRequiredHomeTile());
    }

    // Slot 2: Unread DMs (ONLY when > 0; STRICTLY ZERO DM plaintext body!)
    final List<PrivateDmMessage> incomingDms = _privateDms
        .where(
          (PrivateDmMessage m) =>
              !m.isOutgoing && !_readChatMessageIds.contains(m.id),
        )
        .toList();
    if (incomingDms.isNotEmpty) {
      final Map<String, UnreadDmSenderSummary> byPeer =
          <String, UnreadDmSenderSummary>{};
      for (final PrivateDmMessage dm in incomingDms.reversed) {
        if (byPeer.containsKey(dm.peerPubkey)) continue;
        final String? pinnedAvatar =
            AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
          dm.peerPictureUrl,
          allowedBlossomOriginUrl: activeBlossomOriginUrl,
        );
        byPeer[dm.peerPubkey] = UnreadDmSenderSummary(
          pubkeyHex64: dm.peerPubkey,
          displayName: dm.peerName,
          avatarUrl: pinnedAvatar,
          latestTimestampUnix: dm.createdAtUnix ?? nowUnix,
        );
        if (byPeer.length >= 5) break;
      }
      tiles.add(
        UnreadDmsHomeTile(
          unreadCount: incomingDms.length,
          senders: List<UnreadDmSenderSummary>.unmodifiable(byPeer.values),
        ),
      );
    }

    // Slot 3: Bento Row (Shop POS + Live Spark Rate)
    tiles.add(
      BentoRowHomeTile(
        showShopPos: snap.isMerchantOrStaff,
        shopName: snap.shopName,
        shopPubkey: snap.shopPubkey,
        fiatCurrency: snap.fiatCurrency,
        satsPerFiatMajorX100: snap.satsPerFiatMajorX100,
        rateFetchedAtUnix: snap.rateFetchedAtUnix,
        fiatDisplaySuppressedByUser: snap.fiatDisplaySuppressedByUser,
        rateHistory: snap.rateHistory,
        rateDeltaBps: snap.rateDeltaBps,
      ),
    );

    // Slot 4: 7-Day Agenda Strip anchored strictly to ClockPort `nowUnix`
    final int todayUtcIndex = nowUnix >= 0 ? (nowUnix ~/ 86400) : 0;
    final Map<int, List<AgendaEventSummary>> eventsByDay =
        <int, List<AgendaEventSummary>>{};
    for (final TownsquarePostItem post in _communityFeed) {
      if (post.kind != TownsquarePostKind.event) continue;
      final int evUnix = (post.eventStartUnix != null && post.eventStartUnix! > 0)
          ? post.eventStartUnix!
          : (post.createdAtUnix > 0 ? post.createdAtUnix : nowUnix);
      final int evDay = evUnix ~/ 86400;
      if (evDay >= todayUtcIndex && evDay < todayUtcIndex + 7) {
        final String title =
            (post.eventTitle ?? post.eventMeta ?? post.body).trim();
        if (title.isEmpty) continue;
        eventsByDay.putIfAbsent(evDay, () => <AgendaEventSummary>[]).add(
              AgendaEventSummary(
                id: post.id,
                eventPostId: post.id,
                title: title,
                timeLabel:
                    (post.eventMeta ?? formatDmClockTime(evUnix, useUtc: true)),
                locationLabel: post.eventLocationLabel,
                startUnix: evUnix,
                isGoing: _rsvpEventPostIds.contains(post.id) || post.isGoing,
              ),
            );
      }
    }
    final List<AgendaDayItem> days = List<AgendaDayItem>.generate(
      7,
      (int offset) {
        final int dayIdx = todayUtcIndex + offset;
        return AgendaDayItem.fromUtcDayIndex(
          dayIdx,
          isToday: offset == 0,
          events: eventsByDay[dayIdx] ?? const <AgendaEventSummary>[],
        );
      },
      growable: false,
    );
    tiles.add(AgendaSevenDayHomeTile(days: days));

    // Slot 5: Next Classroom Lesson (ONLY when >= 1 real uncompleted unlocked lesson exists)
    final List<ClassroomTrackItem> visibleTracks = loadClassroomTracks();
    ClassroomTrackItem? nextLesson;
    for (final ClassroomTrackItem track in visibleTracks) {
      if (!track.isCompleted && !track.isDripLocked) {
        nextLesson = track;
        break;
      }
    }
    if (nextLesson != null) {
      tiles.add(
        NextClassroomLessonHomeTile(
          lessonId: nextLesson.id,
          title: nextLesson.title,
          metaLabel: '${nextLesson.formatLabel} · ${nextLesson.durationLabel}',
          completedLessons: snap.completedLessons,
          totalLessons: snap.totalLessons,
        ),
      );
    }

    return HomeTilesSnapshot(
      nowUnix: nowUnix,
      tiles: List<HomeTileModel>.unmodifiable(tiles),
      completedLessonsCount: snap.completedLessons,
      totalLessonsCount: snap.totalLessons,
    );
  }

  @override
  Future<bool> openExternalHttpsUrl(
    String url, {
    Set<String> blockedHosts = const <String>{},
  }) {
    return ExternalLinkLauncher.openHttpsUrl(
      url,
      blockedHosts: blockedHosts,
    );
  }

  static final RegExp _receiptForbiddenHex64 = RegExp(r'[0-9a-fA-F]{64}');
  static final RegExp _receiptForbiddenPrefix = RegExp(
    r'(?:npub1|nsec1|ncryptsec1|lnbc|lntb|lnbcrt|spark1|sparkrt1|sparkt1|sparks1|nostr\+walletconnect://|pos_|inv_|pair_|del_|xfer_|pqr_|pop_|adm_|spend_pin|spend pin|pin:|pin=|passphrase)',
    caseSensitive: false,
  );
  static final RegExp _receiptGpsPattern = RegExp(
    r'(?:geo:|lat\s*[:=]|lon\s*[:=]|lng\s*[:=]|-?\d{1,2}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,})',
    caseSensitive: false,
  );

  static bool _containsBip39LikePhrase(String lower) {
    int consecutive = 0;
    for (final String rawTok in lower.split(RegExp(r'\s+'))) {
      final String clean = rawTok.replaceAll(RegExp(r'^[,.;:]+|[,.;:]+$'), '');
      if (clean.length >= 3 &&
          clean.length <= 8 &&
          RegExp(r'^[a-z]+$').hasMatch(clean)) {
        consecutive += 1;
        if (consecutive >= 12) return true;
      } else {
        consecutive = 0;
      }
    }
    return false;
  }

  static bool _hasReceiptControlOrPiiViolation(String value) {
    for (int i = 0; i < value.length; i++) {
      final int c = value.codeUnitAt(i);
      if (c < 0x20 || c >= 0x7F) {
        return true;
      }
    }
    final String lower = value.toLowerCase();
    return _receiptForbiddenHex64.hasMatch(lower) ||
        _receiptForbiddenPrefix.hasMatch(lower) ||
        _receiptGpsPattern.hasMatch(lower) ||
        _containsBip39LikePhrase(lower);
  }

  static bool _isAllowedPublicHttpsQr(String raw) {
    final Uri? parsed = Uri.tryParse(raw.trim());
    if (parsed == null ||
        parsed.scheme.toLowerCase() != 'https' ||
        parsed.userInfo.isNotEmpty ||
        parsed.host.isEmpty) {
      return false;
    }
    return AppRuntimeFacade.isValidPublicFqdn(parsed.host);
  }

  @override
  FormattedEscposReceiptResult formatEscposReceipt(
    ReceiptDocumentModel receipt,
  ) {
    final String traceId = _nextTrace('escpos');
    final Map<String, dynamic> wire = receipt.toRustWireJson();
    final List<String> checkedFields = <String>[
      (wire['shop_or_wallet_label'] as String?) ?? '',
      (wire['community_name'] as String?) ?? '',
      (wire['receipt_ref_short'] as String?) ?? '',
      (wire['settled_at_utc_bucket'] as String?) ?? '',
      (wire['payment_method_label'] as String?) ?? '',
      (wire['thank_you_line'] as String?) ?? '',
      if (wire['fiat_currency'] is String) wire['fiat_currency'] as String,
      if (wire['fiat_major_label'] is String)
        wire['fiat_major_label'] as String,
    ];
    for (final String field in checkedFields) {
      if (_hasReceiptControlOrPiiViolation(field)) {
        return FormattedEscposReceiptResult(
          success: false,
          errorCode: 'RECEIPT_PII_VIOLATION',
          message: 'Receipt contains restricted control bytes or private data.',
          traceId: traceId,
        );
      }
    }
    final String? qr = wire['public_merchant_qr_text'] as String?;
    if (qr != null && qr.isNotEmpty) {
      final bool isAllowedQr =
          AppRuntimeFacade.validateLud16FormatStrict(qr) != null ||
              _isAllowedPublicHttpsQr(qr);
      if (!isAllowedQr || _hasReceiptControlOrPiiViolation(qr)) {
        return FormattedEscposReceiptResult(
          success: false,
          errorCode: 'RECEIPT_PII_VIOLATION',
          message: 'Receipt QR payload must be a public address or HTTPS URL.',
          traceId: traceId,
        );
      }
    }
    final StringBuffer text = StringBuffer()
      ..writeln(receipt.shopOrWalletLabel)
      ..writeln(receipt.communityName)
      ..writeln('--------------------------------')
      ..writeln('Amount: ${formatGroupedInt(receipt.amountSats)} sats');
    if (receipt.fiatMajorLabel != null &&
        receipt.fiatMajorLabel!.isNotEmpty &&
        receipt.fiatCurrency != null) {
      text.writeln('Fiat: ${receipt.fiatMajorLabel} ${receipt.fiatCurrency}');
    }
    text
      ..writeln('Method: ${receipt.paymentMethodLabel}')
      ..writeln('Time: ${receipt.settledAtUtcBucket}')
      ..writeln('Ref: ${receipt.receiptRefShort}')
      ..writeln('--------------------------------')
      ..writeln(receipt.thankYouLine);
    final List<int> rawBytes = <int>[
      0x1B, 0x40, // ESC @ initialize printer
      ...utf8.encode(text.toString()),
      0x0A, 0x0A, 0x0A, // feed
      0x1D, 0x56, 0x01, // GS V 1 partial cut
    ];
    final Uint8List out = Uint8List.fromList(rawBytes);
    return FormattedEscposReceiptResult(
      success: true,
      escposBytes: out,
      byteLen: out.length,
      message: 'Receipt formatted.',
      traceId: traceId,
    );
  }

  // ==========================================================================
  // ADR-0006 §11 — Tab 5 Workshop Toolbox & Tab 6 Samsung-Style Settings (Fake)
  // ==========================================================================

  String _primaryActiveRoleSlug() {
    final Set<String> lower = _activeMemberRoles
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    if (lower.isEmpty) return 'tourist';
    const List<String> precedence = <String>[
      'owner',
      'board_admin',
      'moderator',
      'educator',
      'verified_merchant',
      'shop_manager',
      'cashier_pos',
      'program_member',
      'neighbor',
      'probation_member',
      'tourist',
    ];
    for (final String r in precedence) {
      if (lower.contains(r)) return r;
    }
    return 'tourist';
  }

  bool _canIssuePhysicalQrForActiveRole() {
    final String role = _primaryActiveRoleSlug();
    const Set<String> allowed = <String>{
      'neighbor',
      'program_member',
      'verified_merchant',
      'educator',
      'moderator',
      'board_admin',
      'owner',
    };
    return allowed.contains(role);
  }

  bool _isAdminDashboardEligibleRole() {
    final String role = _primaryActiveRoleSlug();
    return role == 'owner' ||
        role == 'board_admin' ||
        role == 'moderator' ||
        role == 'educator';
  }

  static String? _canonicalHttpsOriginFromRelayUrl(String rawUrl) {
    final Uri? parsed = Uri.tryParse(rawUrl.trim());
    if (parsed == null || parsed.host.trim().isEmpty) return null;
    final String scheme = parsed.scheme.toLowerCase();
    if (scheme != 'wss' && scheme != 'https') return null;
    final String host = parsed.host.toLowerCase();
    final bool includePort = parsed.hasPort && parsed.port != 443;
    return includePort ? 'https://$host:${parsed.port}' : 'https://$host';
  }

  @override
  WorkshopSnapshot loadWorkshopTools() {
    final String activeRole = _primaryActiveRoleSlug();
    final bool canIssueQr = _canIssuePhysicalQrForActiveRole();
    final bool canAdminDashboardLogin = _isAdminDashboardEligibleRole();
    final bool aiEnabled = !_isLiveCommunityMode;
    final List<WorkshopToolItem> tools = <WorkshopToolItem>[
      if (canAdminDashboardLogin)
        const WorkshopToolItem(
          id: 'builtin_admin_dashboard_login',
          title: 'Admin Dashboard Login',
          subtitle: 'Sign in to web admin with QR or code',
          iconId: 'shield',
          kind: WorkshopToolKind.builtinDrawer,
          drawerType: 'admin_dashboard_login',
          allowedRoles: <String>[
            'educator',
            'moderator',
            'board_admin',
            'owner',
          ],
          category: 'steward',
        ),
      if (canIssueQr)
        const WorkshopToolItem(
          id: 'builtin_invite_neighbor',
          title: 'Invite a Neighbor',
          subtitle: '90s in-person QR invite',
          iconId: 'qrCode',
          kind: WorkshopToolKind.builtinDrawer,
          drawerType: 'invite_neighbor_qr',
          allowedRoles: <String>[
            'neighbor',
            'program_member',
            'verified_merchant',
            'shop_manager',
            'cashier_pos',
            'educator',
            'moderator',
            'board_admin',
            'owner',
          ],
          category: 'community',
        ),
      if (aiEnabled)
        const WorkshopToolItem(
          id: 'builtin_local_ai',
          title: 'Local AI Helper',
          subtitle: 'Private plain-text guide',
          iconId: 'sparkle',
          kind: WorkshopToolKind.builtinDrawer,
          drawerType: 'local_ai_assistant',
          allowedRoles: <String>[
            'tourist',
            'probation_member',
            'neighbor',
            'program_member',
            'verified_merchant',
            'shop_manager',
            'cashier_pos',
            'educator',
            'moderator',
            'board_admin',
            'owner',
          ],
          category: 'learning',
        ),
      const WorkshopToolItem(
        id: 'builtin_community_info',
        title: 'Community Info & Stewards',
        subtitle: 'House rules & steward contacts',
        iconId: 'info',
        kind: WorkshopToolKind.builtinDrawer,
        drawerType: 'community_info_stewards',
        allowedRoles: <String>[
          'tourist',
          'probation_member',
          'neighbor',
          'program_member',
          'verified_merchant',
          'shop_manager',
          'cashier_pos',
          'educator',
          'moderator',
          'board_admin',
          'owner',
        ],
        category: 'community',
      ),
      if (!_isLiveCommunityMode)
        const WorkshopToolItem(
          id: 'ext_bitcoin_exchange',
          title: 'Bitcoin Exchange',
          subtitle: 'Peer-to-peer Bitcoin tools',
          iconId: 'bitcoin',
          kind: WorkshopToolKind.externalLink,
          url: 'https://peachbitcoin.com',
          allowedRoles: <String>[
            'tourist',
            'probation_member',
            'neighbor',
            'program_member',
            'verified_merchant',
            'shop_manager',
            'cashier_pos',
            'educator',
            'moderator',
            'board_admin',
            'owner',
          ],
          category: 'external',
        ),
    ];

    final WorkshopCommunityInfo communityInfo = _isLiveCommunityMode
        ? WorkshopCommunityInfo(
            communityName: loadActiveCommunity().name,
          )
        : WorkshopCommunityInfo(
            communityName: loadActiveCommunity().name,
            houseRules: const <String>[
              'Treat neighbors, merchants, and visitors with respect.',
              'Never share private community messages or member details outside the hub.',
              'Use coarse neighborhood areas only — never post exact home GPS coordinates.',
              'Verify payment addresses in person before sending large Bitcoin amounts.',
            ],
            marketDays: 'Saturdays 09:00–15:00 · Community Town Square',
            emergencyNote:
                'For urgent safety concerns, message a verified Community Steward below.',
            stewards: const <WorkshopStewardContact>[
              WorkshopStewardContact(
                pubkey: coachJohnPubkey,
                displayName: 'Coach John',
                role: 'board_admin',
              ),
              WorkshopStewardContact(
                pubkey: faithPubkey,
                displayName: 'Educator Faith',
                role: 'moderator',
              ),
            ],
          );

    return WorkshopSnapshot(
      aiEnabled: aiEnabled,
      tools: List<WorkshopToolItem>.unmodifiable(tools),
      communityInfo: communityInfo,
      activeRole: activeRole,
      canIssuePhysicalQr: canIssueQr,
    );
  }

  @override
  Future<PhysicalQrInviteResult> issuePhysicalQrInviteAsync() async =>
      issuePhysicalQrInvite();

  @override
  PhysicalQrInviteResult issuePhysicalQrInvite() {
    final String traceId = _nextTrace('pqr');
    if (isWebSurface) {
      return PhysicalQrInviteResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Issuing in-person neighbor invites requires the mobile app.',
        traceId: traceId,
      );
    }
    if (!_canIssuePhysicalQrForActiveRole()) {
      return PhysicalQrInviteResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message:
            'Only verified community neighbors can issue face-to-face invite QR codes.',
        traceId: traceId,
      );
    }
    final int seq = _physicalQrCounter++;
    final String hex32 = sha256Hex(
      Uint8List.fromList(utf8.encode('pqr:$nowUnix:$seq:${_personalProfile.pubkey}')),
    ).substring(0, 32);
    final String relay = _syncStatus.activeRelayUrl.isNotEmpty
        ? _syncStatus.activeRelayUrl
        : 'wss://relay.kijiji.example';
    final int expiresAtUnix = nowUnix + 90;
    final bool isLiveNonPlaceholder = _syncStatus.isLiveNetworkEnabled &&
        !AppRuntimeFacade.isPlaceholderRelayUrl(relay);
    final String relayHost = Uri.tryParse(relay)?.host.toLowerCase() ?? '';
    final String token = isLiveNonPlaceholder ? 'inv_$hex32' : 'pqr_$hex32';
    final String qrPayload = (isLiveNonPlaceholder && relayHost.isNotEmpty)
        ? 'nostr+community://$relayHost?invite=$token'
        : 'kijiji://invite?relay=${Uri.encodeComponent(relay)}&token=$token&exp=$expiresAtUnix';
    return PhysicalQrInviteResult(
      success: true,
      message: 'Face-to-face neighbor invite ready for 90 seconds.',
      qrPayload: qrPayload,
      tokenPreview: '${token.substring(0, 12)}…',
      issuedAtUnix: nowUnix,
      expiresAtUnix: expiresAtUnix,
      ttlSeconds: 90,
      activeCommunityName: loadActiveCommunity().name,
      traceId: traceId,
    );
  }

  static String _scrubAiPlainText(String raw) {
    return raw
        .replaceAll(RegExp(r'<[^>]*>'), '')
        .replaceAll(RegExp(r'(?:https?|javascript|lightning|nostr|data):[^\s]+', caseSensitive: false), '[link removed]')
        .trim();
  }

  @override
  LocalAiHelperResult askLocalAiHelper(String prompt) {
    final String traceId = _nextTrace('local-ai');
    if (_isLiveCommunityMode) {
      return LocalAiHelperResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        answerPlainText: 'Local AI Helper is disabled in this community.',
        traceId: traceId,
      );
    }
    final String clean = prompt.trim();
    if (clean.isEmpty) {
      return LocalAiHelperResult(
        success: false,
        errorCode: 'INVALID_INPUT',
        answerPlainText: 'Type a question to ask the local plain-text helper.',
        traceId: traceId,
      );
    }
    final String lower = clean.toLowerCase();
    String reply;
    if (lower.contains('sat') || lower.contains('bitcoin')) {
      reply =
          '100,000,000 sats equal 1 Bitcoin. In your local circular economy, everyday groceries and transport are priced in small sats amounts paid instantly.';
    } else if (lower.contains('backup') || lower.contains('word') || lower.contains('seed')) {
      reply =
          'Write your 12 recovery words on paper in ink, store them away from moisture, and never type them into a website or screenshot them.';
    } else if (lower.contains('market') || lower.contains('shop')) {
      reply =
          'Browse Tab 2 Market for verified local shops and neighbor listings. Always agree on a public pickup spot and verify the shop badge before paying.';
    } else {
      reply =
          'Offline guidance: Kijiji keeps your Bitcoin keys on your phone and isolates each local community privately. Ask about sats, backups, or Market tips.';
    }
    return LocalAiHelperResult(
      success: true,
      answerPlainText: _scrubAiPlainText(reply),
      disclaimer:
          'Plain-text helper · Never accesses your wallet, keys, or private messages.',
      traceId: traceId,
    );
  }

  @override
  SettingsPreferencesModel loadSettingsPreferences() => _settingsPreferences;

  @override
  SettingsPreferencesModel updateSettingsPreferences({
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
    bool? lockScreenQuickPayEnabled,
  }) {
    final int? validatedAutoLock = (autoLockSeconds == 60 ||
            autoLockSeconds == 300 ||
            autoLockSeconds == 900)
        ? autoLockSeconds
        : null;
    _settingsPreferences = _settingsPreferences.copyWith(
      notificationsEnabled: notificationsEnabled,
      notifyChats: notifyChats,
      notifyPayments: notifyPayments,
      notifyAnnouncements: notifyAnnouncements,
      notifyMarket: notifyMarket,
      notifyClassroom: notifyClassroom,
      hideLockscreenPreview: hideLockscreenPreview,
      quietHoursEnabled: quietHoursEnabled,
      quietStartHour: quietStartHour,
      quietEndHour: quietEndHour,
      autoLockSeconds: validatedAutoLock,
      languageCode: languageCode,
      showDockLabels: showDockLabels,
      readNotificationIds: readNotificationIds,
      lastActiveAtUnix:
          lastActiveAtUnix != null && lastActiveAtUnix > 0
              ? lastActiveAtUnix
              : null,
      lockScreenQuickPayEnabled: lockScreenQuickPayEnabled,
    );
    return _settingsPreferences;
  }

  @override
  Future<LockedQuickInvoiceResult> requestLockedLnurlInvoice({
    required String lud16,
    required int amountSats,
  }) async {
    final String? cleanLud16 = AppRuntimeFacade.validateLud16FormatStrict(lud16);
    if (cleanLud16 == null || amountSats <= 0) {
      return const LockedQuickInvoiceResult(
        success: false,
        errorCode: 'WALLET_INVALID_PAYMENT_TARGET',
        message: 'Invalid Lightning address or amount.',
      );
    }
    final String domain = cleanLud16.split('@').last;
    final String hrp = 'lnbc${amountSats * 10}n';
    final String bolt11 = encodeBech32(hrp, const <int>[
      1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ]);
    return LockedQuickInvoiceResult(
      success: true,
      bolt11: bolt11,
      verifyUrl: 'https://$domain/lnurlp/verify/${_nextTrace('quick')}',
      amountSats: amountSats,
    );
  }

  @override
  Future<bool> verifyLockedLnurlPayment({
    required String verifyUrl,
  }) async {
    return false;
  }

  bool _balanceDisplayInFiat = false;

  /// Optional test hook for deterministic offline LNURL-pay preview responses (`Sprint O`).
  Future<LnurlPayPreviewResult> Function(String target)?
      lnurlPayPreviewOverride;

  @override
  bool setBalanceDisplayInFiat(bool displayInFiat) {
    _balanceDisplayInFiat = displayInFiat;
    return _balanceDisplayInFiat;
  }

  @override
  Future<LnurlPayPreviewResult> resolveLnurlPayPreview(String target) async {
    final String trimmed = target.trim();
    if (trimmed.isEmpty) {
      return const LnurlPayPreviewResult(
        success: false,
        errorCode: 'WALLET_INVALID_PAYMENT_TARGET',
      );
    }
    if (lnurlPayPreviewOverride != null) {
      return lnurlPayPreviewOverride!(trimmed);
    }
    final String? canonicalLud16 = extractLud16FromLnurlTarget(trimmed);
    final String? decodedHttps = trimmed.toLowerCase().startsWith('lnurl1')
        ? decodeLnurlBech32ToHttpsUrl(trimmed)
        : (trimmed.toLowerCase().startsWith('https://') ? trimmed : null);
    if (canonicalLud16 == null && decodedHttps == null) {
      return const LnurlPayPreviewResult(
        success: false,
        errorCode: 'WALLET_INVALID_PAYMENT_TARGET',
      );
    }
    return LnurlPayPreviewResult(
      success: true,
      canonicalLud16: canonicalLud16,
      minSendableSats: 1,
      maxSendableSats: 10000000,
    );
  }

  @override
  SimpleActionResult changeSpendPin({
    required String currentPin,
    required String newPin,
    ProfileSlot slot = ProfileSlot.personal,
  }) {
    final String traceId = _nextTrace('change-pin');
    if (isWebSurface) {
      return SimpleActionResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Spend PIN changes require your phone app.',
        traceId: traceId,
      );
    }
    final String cleanCurrent = currentPin.trim();
    final String cleanNew = newPin.trim();
    final RegExp pinPattern = RegExp(r'^[0-9]{4,12}$');
    if (!pinPattern.hasMatch(cleanCurrent) || !pinPattern.hasMatch(cleanNew)) {
      return SimpleActionResult(
        success: false,
        errorCode: 'PIN_INVALID_FORMAT',
        message: 'Spend PIN must be 4 to 12 numeric digits.',
        traceId: traceId,
      );
    }
    if (cleanCurrent == cleanNew) {
      return SimpleActionResult(
        success: false,
        errorCode: 'PIN_SAME_AS_CURRENT',
        message: 'Choose a new Spend PIN different from your current PIN.',
        traceId: traceId,
      );
    }
    final bool isShop = slot == ProfileSlot.shop;
    final int attempts =
        isShop ? _failedShopPinAttempts : _failedPersonalPinAttempts;
    if (attempts >= 5) {
      return SimpleActionResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Too many incorrect PIN attempts. Wait before trying again.',
        traceId: traceId,
      );
    }
    final String expected = isShop
        ? (_configuredShopSpendPin ?? '369258')
        : (_configuredSpendPin ?? '123456');
    if (cleanCurrent != expected) {
      if (isShop) {
        _failedShopPinAttempts += 1;
      } else {
        _failedPersonalPinAttempts += 1;
      }
      return SimpleActionResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Current Spend PIN is incorrect.',
        traceId: traceId,
      );
    }
    if (isShop) {
      _configuredShopSpendPin = cleanNew;
      _failedShopPinAttempts = 0;
    } else {
      _configuredSpendPin = cleanNew;
      _failedPersonalPinAttempts = 0;
    }
    return SimpleActionResult(
      success: true,
      message: isShop
          ? 'Shop Spend PIN updated securely.'
          : 'Spend PIN updated securely.',
      traceId: traceId,
    );
  }

  @override
  SimpleActionResult leaveActiveCommunity() {
    final String traceId = _nextTrace('leave-comm');
    final String leavingId = _activeCommunityId;
    _communities.removeWhere((CommunitySummaryModel c) => c.id == leavingId);
    if (_communities.isNotEmpty) {
      final CommunitySummaryModel promoted = _communities.first;
      _activeCommunityId = promoted.id;
      communityName = promoted.name;
      communityShortName = promoted.shortName;
    } else {
      _activeCommunityId = '';
      communityName = 'No Community';
      communityShortName = 'No Community';
    }
    _communityFeed.clear();
    _townsquareReplies.clear();
    _chatGroups.clear();
    _groupChatMessages.clear();
    _privateDms.clear();
    _readChatMessageIds.clear();
    _savedTownsquarePostIds.clear();
    _rsvpEventPostIds.clear();
    _likedPostIds.clear();
    _repostedPostIds.clear();
    _hiddenPostIds.clear();
    _mutedPubkeys.clear();
    _products.clear();
    _classroomCourses.clear();
    _classroomCertificates.clear();
    _blossomImageCache.clearAndZeroize();
    _syncStatus = SyncStatusDto(
      connectivity: _communities.isNotEmpty
          ? SyncConnectivityState.online
          : SyncConnectivityState.offline,
      activeRelayUrl:
          _communities.isNotEmpty ? _communities.first.relayUrl : '',
      activeBlossomUrl: '',
      lastSyncUnix: nowUnix,
      pendingOutboxCount: 0,
      revokedOrClosed: false,
      isLiveNetworkEnabled: _syncStatus.isLiveNetworkEnabled,
    );
    return SimpleActionResult(
      success: true,
      message:
          'Left community cleanly. Your Bitcoin wallet and Permanent Kijiji Lightning Address remain yours.',
      traceId: traceId,
    );
  }

  @override
  SimpleActionResult resetDeviceToOnboarding({
    required bool confirmBackupAcknowledged,
    required String confirmWipePhrase,
    String? spendPin,
  }) {
    final String traceId = _nextTrace('reset-device');
    if (!confirmBackupAcknowledged ||
        confirmWipePhrase.trim().toUpperCase() != 'RESET') {
      return SimpleActionResult(
        success: false,
        errorCode: 'WALLET_BACKUP_REQUIRED',
        message:
            'Confirm your 12-word recovery backup and type RESET to wipe this device.',
        traceId: traceId,
      );
    }
    if (spendPin != null) {
      final String cleanPin = spendPin.trim();
      if (!isValidSpendPinFormat(cleanPin)) {
        return SimpleActionResult(
          success: false,
          errorCode: 'PIN_INVALID_FORMAT',
          message: 'Spend PIN must be 4 to 12 numeric digits.',
          traceId: traceId,
        );
      }
      if (_failedPersonalPinAttempts >= 5) {
        return SimpleActionResult(
          success: false,
          errorCode: 'PIN_LOCKED_COOLDOWN',
          message: 'Too many incorrect PIN attempts. Wait before trying again.',
          traceId: traceId,
        );
      }
      final String expected = _configuredSpendPin ?? '123456';
      if (cleanPin != expected) {
        _failedPersonalPinAttempts += 1;
        return SimpleActionResult(
          success: false,
          errorCode: 'PIN_LOCKED_COOLDOWN',
          message: 'Current Spend PIN is incorrect.',
          traceId: traceId,
        );
      }
    }
    lockAndWipeWebSession();
    balanceSats = 0;
    shopBalanceSats = 0;
    walletBackupState = WalletBackupState.lockedUnbacked;
    _hasShopVault = false;
    _accountProvisioned = false;
    _configuredSpendPin = null;
    _configuredShopSpendPin = null;
    _failedPersonalPinAttempts = 0;
    _failedShopPinAttempts = 0;
    _personalSpendPinUnlocked = false;
    _shopSpendPinUnlocked = false;
    _activities.clear();
    _shopActivities.clear();
    _acknowledgedIncomingPaymentIds.clear();
    _acknowledgedIncomingWatermarkUnix = 0;
    _communities.clear();
    _activeCommunityId = '';
    _communityFeed.clear();
    _internationalFeed.clear();
    _townsquareReplies.clear();
    _chatGroups.clear();
    _groupChatMessages.clear();
    _privateDms.clear();
    _readChatMessageIds.clear();
    _savedTownsquarePostIds.clear();
    _rsvpEventPostIds.clear();
    _likedPostIds.clear();
    _repostedPostIds.clear();
    _hiddenPostIds.clear();
    _mutedPubkeys.clear();
    _products.clear();
    _classroomCourses.clear();
    _classroomCertificates.clear();
    _blossomImageCache.clearAndZeroize();
    _settingsPreferences = SettingsPreferencesModel.defaults;
    return SimpleActionResult(
      success: true,
      message: 'Device keys and local data wiped cleanly.',
      traceId: traceId,
    );
  }

  static String scrubDiagnosticsR33(String raw) => _scrubDiagnosticsR33(raw);

  static String _scrubDiagnosticsR33(String raw) {
    return raw
        .replaceAll(
          RegExp(r'kijiji://invite\?[^\s]+', caseSensitive: false),
          '<REDACTED_R3_3>',
        )
        .replaceAll(
          RegExp(r'''nostr\+community://[^\s"'<>]+''', caseSensitive: false),
          '<REDACTED_R3_3>',
        )
        .replaceAll(
          RegExp(r'''kijiji-admin-login://[^\s"'<>]+''', caseSensitive: false),
          '<REDACTED_R3_3>',
        )
        .replaceAll(
          RegExp(r'(?:nsec|npub|ncryptsec)1[0-9a-z]{16,}', caseSensitive: false),
          '<REDACTED_R3_3>',
        )
        .replaceAll(
          RegExp(
            r'\b(?:pqr|pop|adm|inv|pos|qch|qps|mcl|srq|gsq|rsg)_[0-9a-zA-Z_\-]{4,}\b',
            caseSensitive: false,
          ),
          '<REDACTED_R3_3>',
        )
        .replaceAll(
          RegExp(
            r'"(steward_note|reporter_dedup_hash|qr_uri|invite_uri|biometric_pin|wallet_mnemonic|recovery_mnemonic)"\s*:\s*"(?:[^"\\]|\\.)*"',
            caseSensitive: false,
          ),
          '"<REDACTED_R3_3>":"<REDACTED_R3_3>"',
        )
        .replaceAll(
          RegExp(
            r'\b(?:steward_note|reporter_dedup_hash|qr_uri|invite_uri|biometric_pin|wallet_mnemonic|recovery_mnemonic)\s*[:=]\s*[^\r\n,;}]+',
            caseSensitive: false,
          ),
          '<REDACTED_R3_3>',
        )
        .replaceAll(
          RegExp(
            r'\b(?:reporter_dedup_hash|qr_uri|invite_uri|biometric_pin|wallet_mnemonic|recovery_mnemonic)\b',
            caseSensitive: false,
          ),
          '<REDACTED_R3_3>',
        )
        .replaceAll(
          RegExp(r'[0-9a-fA-F]{64,}'),
          '<REDACTED_R3_3>',
        )
        .replaceAll(
          RegExp(r'[^\s@]+@[^\s@]+\.[^\s@]+'),
          '<REDACTED_R3_3>',
        );
  }

  @override
  bool get canClaimMerchantShop {
    final Set<String> roles = _activeMemberRoles
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    if (roles.isEmpty) return false;
    if (roles.every((String r) => r == 'tourist')) return false;
    return !roles.any(
      (String r) =>
          r == 'verified_merchant' ||
          r == 'merchant_owner' ||
          r == 'shop_manager' ||
          r == 'cashier_pos',
    );
  }

  @override
  bool get canSignClassroomAdminRequests {
    final Set<String> roles = _activeMemberRoles
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    return roles.contains('owner') ||
        roles.contains('board_admin') ||
        roles.contains('educator');
  }

  @override
  bool get canSignGovernanceAdminRequests {
    final Set<String> roles = _activeMemberRoles
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    return roles.contains('owner') || roles.contains('board_admin');
  }

  static final RegExp _fakeRawHtmlPattern = RegExp(
    r'<\s*/?\s*(?:script|svg|iframe|object|embed|img|style|form|html|body|a\b)|javascript:|vbscript:|data:text/html|\bon[a-z]+\s*=',
    caseSensitive: false,
  );
  static final RegExp _fakeGpsPattern = RegExp(
    r'(?:^|[^0-9])-?\d{1,2}\.\d{3,}\s*,\s*-?\d{1,3}\.\d{3,}',
  );

  bool get _isClaimDeniedRole {
    final Set<String> roles = _activeMemberRoles
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    if (roles.isEmpty || roles.every((String r) => r == 'tourist')) {
      return true;
    }
    return roles.any((String r) => r == 'shop_manager' || r == 'cashier_pos');
  }

  bool get _isAlreadyVerifiedMerchantRole {
    return _activeMemberRoles.any((String r) {
      final String n = r.trim().toLowerCase();
      return n == 'verified_merchant' || n == 'merchant_owner';
    });
  }

  @override
  Future<MerchantClaimSubmitResult> submitMerchantClaim({
    int? osmNodeId,
    required String shopName,
    String? shopCategory,
    required String landmarkLabel,
    String? stewardNote,
  }) async {
    final String traceId = _nextTrace('merchant-claim-submit');
    if (_isClaimDeniedRole) {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Community membership is required to request shop verification.',
        traceId: traceId,
      );
    }
    if (_isAlreadyVerifiedMerchantRole) {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: 'MERCHANT_SHOP_ALREADY_CLAIMED',
        message: 'You already own a verified community shop.',
        traceId: traceId,
      );
    }
    if (_myMerchantClaim != null && _myMerchantClaim!.isPending) {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: 'MERCHANT_CLAIM_ALREADY_PENDING',
        message:
            'You already have a shop verification request waiting for steward review.',
        traceId: traceId,
      );
    }
    final int windowStart = nowUnix - (30 * 86400);
    final int recentCount = _merchantClaimSubmissionTimestamps
        .where((int ts) => ts >= windowStart)
        .length;
    if (recentCount >= 3) {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: 'MERCHANT_CLAIM_RATE_LIMITED',
        message:
            'You have reached the 30-day limit for shop verification requests. Please try again later.',
        traceId: traceId,
      );
    }
    if (osmNodeId != null) {
      if (osmNodeId <= 0) {
        return MerchantClaimSubmitResult(
          success: false,
          errorCode: 'PROFILE_METADATA_INVALID',
          message: 'Invalid OpenStreetMap shop reference.',
          traceId: traceId,
        );
      }
      if (_claimedOsmNodeIds.contains(osmNodeId)) {
        return MerchantClaimSubmitResult(
          success: false,
          errorCode: 'MERCHANT_SHOP_ALREADY_CLAIMED',
          message:
              'This OpenStreetMap shop is already verified to an active Kijiji merchant.',
          traceId: traceId,
        );
      }
    }
    final String cleanName = shopName.trim();
    final String cleanCat = (shopCategory ?? '').trim().isEmpty
        ? 'merchant'
        : shopCategory!.trim();
    final String cleanLandmark = landmarkLabel.trim();
    final String cleanNote = (stewardNote ?? '').trim();
    if (cleanName.isEmpty || cleanName.length > 64) {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: 'PROFILE_METADATA_INVALID',
        message: 'Enter a shop name (1–64 characters).',
        traceId: traceId,
      );
    }
    if (cleanLandmark.isEmpty || cleanLandmark.length > 96) {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: 'PROFILE_METADATA_INVALID',
        message: 'Enter a public street or landmark description (1–96 characters).',
        traceId: traceId,
      );
    }
    if (cleanNote.length > 280) {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: 'PROFILE_METADATA_INVALID',
        message: 'Steward note must be 280 characters or fewer.',
        traceId: traceId,
      );
    }
    if (_fakeRawHtmlPattern.hasMatch(cleanName) ||
        _fakeRawHtmlPattern.hasMatch(cleanCat) ||
        _fakeRawHtmlPattern.hasMatch(cleanLandmark) ||
        _fakeRawHtmlPattern.hasMatch(cleanNote)) {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: 'CLASSROOM_RAW_HTML_REJECTED',
        message: 'Plain text only — HTML or script tags are not permitted.',
        traceId: traceId,
      );
    }
    if (_fakeGpsPattern.hasMatch(cleanName) ||
        _fakeGpsPattern.hasMatch(cleanLandmark) ||
        _fakeGpsPattern.hasMatch(cleanNote)) {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: 'ZERO_GPS_VIOLATION',
        message: 'Do not include raw GPS coordinates; use a public street or landmark.',
        traceId: traceId,
      );
    }
    final String claimHex =
        (_merchantClaimCounter++).toRadixString(16).padLeft(24, '0');
    final MerchantVerificationClaimModel created =
        MerchantVerificationClaimModel(
      claimId: 'mcl_$claimHex',
      claimantPubkey: _personalProfile.pubkey,
      osmNodeId: osmNodeId,
      requestedShopName: cleanName,
      requestedCategory: cleanCat,
      requestedLandmark: cleanLandmark,
      stewardNote: cleanNote,
      status: 'pending',
      createdAtUnix: nowUnix,
      updatedAtUnix: nowUnix,
    );
    _myMerchantClaim = created;
    _merchantClaimSubmissionTimestamps.add(nowUnix);
    return MerchantClaimSubmitResult(
      success: true,
      claim: created,
      message:
          'Verification request submitted. A community steward will confirm your ownership in person.',
      traceId: traceId,
    );
  }

  @override
  Future<MerchantVerificationClaimModel?> loadMyMerchantClaim() async {
    if (_isClaimDeniedRole) {
      return null;
    }
    return _myMerchantClaim;
  }

  @override
  Future<MerchantClaimSubmitResult> withdrawMyMerchantClaim() async {
    final String traceId = _nextTrace('merchant-claim-withdraw');
    if (_isClaimDeniedRole) {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Community membership is required.',
        traceId: traceId,
      );
    }
    final MerchantVerificationClaimModel? current = _myMerchantClaim;
    if (current == null || !current.isPending) {
      return MerchantClaimSubmitResult(
        success: false,
        errorCode: 'ADMISSION_INVITE_INVALID',
        message: 'No pending verification request to withdraw.',
        traceId: traceId,
      );
    }
    final MerchantVerificationClaimModel withdrawn =
        MerchantVerificationClaimModel(
      claimId: current.claimId,
      claimantPubkey: current.claimantPubkey,
      osmNodeId: current.osmNodeId,
      requestedShopName: current.requestedShopName,
      requestedCategory: current.requestedCategory,
      requestedLandmark: current.requestedLandmark,
      requestedLatE5: current.requestedLatE5,
      requestedLonE5: current.requestedLonE5,
      stewardNote: current.stewardNote,
      status: 'withdrawn',
      reviewedByPubkey: current.reviewedByPubkey,
      reviewReason: current.reviewReason,
      createdAtUnix: current.createdAtUnix,
      updatedAtUnix: nowUnix,
    );
    _myMerchantClaim = withdrawn;
    return MerchantClaimSubmitResult(
      success: true,
      claim: withdrawn,
      message: 'Your shop verification request has been withdrawn.',
      traceId: traceId,
    );
  }

  @override
  Future<List<PendingAdminSignRequestModel>> loadPendingAdminSignRequests() async {
    if (!canSignClassroomAdminRequests) {
      return const <PendingAdminSignRequestModel>[];
    }
    return List<PendingAdminSignRequestModel>.unmodifiable(
      _pendingAdminSignRequests,
    );
  }

  @override
  Future<AdminSignCompleteResult> approveAndSignAdminRequest(
    PendingAdminSignRequestModel request,
  ) async {
    final String traceId = _nextTrace('admin-sign-complete');
    if (!canSignClassroomAdminRequests) {
      return AdminSignCompleteResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message:
            'Only community owners, board admins, or educators can sign Classroom items.',
        traceId: traceId,
      );
    }
    if (!RegExp(r'^srq_[0-9a-f]{24}$').hasMatch(request.reqId)) {
      return AdminSignCompleteResult(
        success: false,
        errorCode: 'ADMISSION_INVITE_MALFORMED',
        message: 'Invalid signing request identifier.',
        traceId: traceId,
      );
    }
    final bool hasProtected = request.tags.any(
      (List<String> t) => t.length == 1 && t[0] == '-',
    );
    if (!hasProtected ||
        (request.kind != 30004 &&
            request.kind != 30023 &&
            request.kind != 5)) {
      return AdminSignCompleteResult(
        success: false,
        errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
        message: 'Signing request failed Classroom protected scope checks.',
        traceId: traceId,
      );
    }
    if (_fakeRawHtmlPattern.hasMatch(request.content) ||
        _fakeRawHtmlPattern.hasMatch(request.summaryLabel)) {
      return AdminSignCompleteResult(
        success: false,
        errorCode: 'CLASSROOM_RAW_HTML_REJECTED',
        message: 'Raw HTML or script content is blocked in Classroom.',
        traceId: traceId,
      );
    }

    _pendingAdminSignRequests.removeWhere(
      (PendingAdminSignRequestModel r) => r.reqId == request.reqId,
    );

    if (request.isPermanentDelete) {
      final List<String> deletedCoords = <String>[];
      for (final List<String> t in request.tags) {
        if (t.length == 2 && t[0] == 'a') {
          deletedCoords.add(t[1]);
          final List<String> parts = t[1].split(':');
          if (parts.length == 3) {
            if (parts[0] == '30004') {
              _classroomCourses.removeWhere(
                (ClassroomCourseModel c) => c.id == parts[2],
              );
            } else if (parts[0] == '30023') {
              for (int i = 0; i < _classroomCourses.length; i++) {
                final ClassroomCourseModel c = _classroomCourses[i];
                final List<ClassroomLessonModel> remaining = c.lessons
                    .where((ClassroomLessonModel l) => l.id != parts[2])
                    .toList(growable: false);
                if (remaining.length != c.lessons.length) {
                  _classroomCourses[i] = c.copyWith(lessons: remaining);
                }
              }
            }
          }
        }
      }
      return AdminSignCompleteResult(
        success: true,
        reqId: request.reqId,
        status: 'completed',
        eventId: 'e' * 64,
        kind: 5,
        dSlug: request.dSlug,
        deletedCount: deletedCoords.length,
        deletedCoords: List<String>.unmodifiable(deletedCoords),
        deletedEventIds: List<String>.unmodifiable(
          List<String>.filled(deletedCoords.length, 'f' * 64),
        ),
        message: 'Permanently deleted from Classroom.',
        traceId: traceId,
      );
    }

    // Project newly signed kind:30004 course straight into local Classroom catalog!
    if (request.kind == 30004) {
      String title = request.summaryLabel;
      String description = request.content.trim();
      for (final List<String> t in request.tags) {
        if (t.length >= 2 && t[0] == 'title' && t[1].trim().isNotEmpty) {
          title = t[1].trim();
        } else if (t.length >= 2 &&
            t[0] == 'description' &&
            t[1].trim().isNotEmpty) {
          description = t[1].trim();
        }
      }
      final List<String> allowedRoles = request.rawRoleTags.isNotEmpty
          ? request.rawRoleTags
          : const <String>['neighbor'];
      final ClassroomCourseModel publishedCourse = ClassroomCourseModel(
        id: request.dSlug,
        title: title,
        description: description.isEmpty
            ? 'Community Classroom course signed on device.'
            : description,
        allowedRoles: allowedRoles,
        originCommunity: communityShortName,
        educatorPubkeys: <String>[_personalProfile.pubkey],
        lessons: <ClassroomLessonModel>[
          ClassroomLessonModel(
            id: '${request.dSlug}_intro',
            courseId: request.dSlug,
            title: title,
            summary: description.isEmpty ? title : description,
            durationLabel: '5 min',
            formatLabel: 'Guide',
            markdownBody: description.isEmpty ? title : description,
          ),
        ],
      );
      _classroomCourses.removeWhere(
        (ClassroomCourseModel c) => c.id == publishedCourse.id,
      );
      _classroomCourses.insert(0, publishedCourse);
    }

    final String syntheticEventId =
        '${request.reqId.substring(4)}${'0' * 40}';
    return AdminSignCompleteResult(
      success: true,
      reqId: request.reqId,
      status: 'completed',
      eventId: syntheticEventId,
      kind: request.kind,
      dSlug: request.dSlug,
      message: 'Signed & published to Classroom!',
      traceId: traceId,
    );
  }

  static const Set<String> _validReportSignalCategories = <String>{
    'spam',
    'scam',
    'harassment',
    'illegal',
    'off_topic',
  };

  @override
  Future<bool> submitTownsquareReportSignal({
    required String targetEventId,
    required String category,
  }) async {
    if (failTownsquareReportSignalForTest) {
      return false;
    }
    if (isActiveMemberTourist) {
      return false;
    }
    final String cleanTarget = targetEventId.trim();
    final String cleanCat = category.trim().toLowerCase();
    if (cleanTarget.isEmpty || !_validReportSignalCategories.contains(cleanCat)) {
      return false;
    }
    submittedTownsquareReportSignals.add(
      (targetEventId: cleanTarget, category: cleanCat),
    );
    return true;
  }

  @override
  Future<List<PendingAdminSignRequestModel>>
      loadPendingGovernanceSignRequests() async {
    if (!canSignGovernanceAdminRequests) {
      return const <PendingAdminSignRequestModel>[];
    }
    return List<PendingAdminSignRequestModel>.unmodifiable(
      _pendingGovernanceSignRequests,
    );
  }

  @override
  Future<AdminSignCompleteResult> approveAndSignGovernanceRequest(
    PendingAdminSignRequestModel request,
  ) async {
    final String traceId = _nextTrace('gov-sign-complete');
    if (!canSignGovernanceAdminRequests) {
      return AdminSignCompleteResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message:
            'Only community owners or board admins can sign governance items.',
        traceId: traceId,
      );
    }
    if (!RegExp(r'^gsq_[0-9a-f]{24}$').hasMatch(request.reqId)) {
      return AdminSignCompleteResult(
        success: false,
        errorCode: 'ADMISSION_INVITE_MALFORMED',
        message: 'Invalid governance signing request identifier.',
        traceId: traceId,
      );
    }
    final bool hasProtected = request.tags.any(
      (List<String> t) => t.length == 1 && t[0] == '-',
    );
    if (!hasProtected || (request.kind != 1 && request.kind != 30078)) {
      return AdminSignCompleteResult(
        success: false,
        errorCode: 'RELAY_SCOPE_LEAK_BLOCKED',
        message: 'Governance signing request failed protected scope checks.',
        traceId: traceId,
      );
    }
    if (_fakeRawHtmlPattern.hasMatch(request.content) ||
        _fakeRawHtmlPattern.hasMatch(request.summaryLabel)) {
      return AdminSignCompleteResult(
        success: false,
        errorCode: 'CLASSROOM_RAW_HTML_REJECTED',
        message: 'Raw HTML or script content is blocked.',
        traceId: traceId,
      );
    }
    if (_fakeGpsPattern.hasMatch(request.content)) {
      return AdminSignCompleteResult(
        success: false,
        errorCode: 'ZERO_GPS_VIOLATION',
        message: 'GPS coordinates are blocked.',
        traceId: traceId,
      );
    }
    if (request.kind == 1) {
      bool hasAnnH = false;
      bool hasAnnT = false;
      for (final List<String> t in request.tags) {
        if (t.isNotEmpty && t[0] == 'h') {
          if (t.length == 2 && t[1] == 'announcements') {
            hasAnnH = true;
          } else {
            return AdminSignCompleteResult(
              success: false,
              errorCode: 'RELAY_CHANNEL_ACL_DENIED',
              message: 'Announcements may only target #announcements.',
              traceId: traceId,
            );
          }
        } else if (t.length >= 2 && t[0] == 't' && t[1] == 'announcement') {
          hasAnnT = true;
        }
      }
      if (!hasAnnH || !hasAnnT || request.content.trim().isEmpty) {
        return AdminSignCompleteResult(
          success: false,
          errorCode: 'RELAY_CHANNEL_ACL_DENIED',
          message: 'Announcement missing required channel/topic tags or content.',
          traceId: traceId,
        );
      }
    } else if (request.kind == 30078) {
      final bool hasHTag = request.tags.any((List<String> t) => t.isNotEmpty && t[0] == 'h');
      final List<String> dTags = request.tags
          .where((List<String> t) => t.length == 2 && t[0] == 'd')
          .map((List<String> t) => t[1])
          .toList();
      if (hasHTag ||
          dTags.length != 1 ||
          !dTags.first.startsWith('kijiji/group/group-')) {
        return AdminSignCompleteResult(
          success: false,
          errorCode: 'RELAY_CHANNEL_ACL_DENIED',
          message: 'Official group metadata failed strict tag checks.',
          traceId: traceId,
        );
      }
      try {
        final Object? decoded = jsonDecode(request.content);
        if (decoded is! Map<Object?, Object?> ||
            (decoded['name'] ?? '').toString().trim().isEmpty) {
          return AdminSignCompleteResult(
            success: false,
            errorCode: 'PROFILE_METADATA_INVALID',
            message: 'Official group metadata JSON is invalid.',
            traceId: traceId,
          );
        }
      } on Object {
        return AdminSignCompleteResult(
          success: false,
          errorCode: 'PROFILE_METADATA_INVALID',
          message: 'Official group metadata JSON is invalid.',
          traceId: traceId,
        );
      }
    }

    _pendingGovernanceSignRequests.removeWhere(
      (PendingAdminSignRequestModel r) => r.reqId == request.reqId,
    );

    final String syntheticEventId =
        '${request.reqId.substring(4)}${'1' * 40}';
    return AdminSignCompleteResult(
      success: true,
      reqId: request.reqId,
      status: 'completed',
      eventId: syntheticEventId,
      kind: request.kind,
      dSlug: request.targetSlug,
      message: request.isAnnouncement
          ? 'Announcement signed & published!'
          : 'Community group signed & published!',
      traceId: traceId,
    );
  }

  @override
  Future<AdminQrLoginPreview> resolveAdminQrLogin(String input) async {
    final String traceId = _nextTrace('admin-qr-resolve');
    if (!_isAdminDashboardEligibleRole()) {
      return AdminQrLoginPreview(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message:
            'Only community owners, board admins, moderators, or educators can sign in to the Admin Dashboard.',
        traceId: traceId,
      );
    }
    final CommunitySummaryModel active = loadActiveCommunity();
    final String? activeOrigin =
        _canonicalHttpsOriginFromRelayUrl(active.relayUrl);
    if (!active.isJoined || activeOrigin == null) {
      return AdminQrLoginPreview(
        success: false,
        errorCode: 'RELAY_MEMBERSHIP_DENIED',
        message: 'Join a community before signing in to the Admin Dashboard.',
        traceId: traceId,
      );
    }
    final String trimmed = input.trim();
    if (trimmed.isEmpty ||
        trimmed.length > 512 ||
        trimmed.codeUnits.any((int c) => c < 0x20 || c == 0x7F)) {
      return AdminQrLoginPreview(
        success: false,
        errorCode: 'ADMISSION_INVITE_MALFORMED',
        message:
            'Enter a valid 8-character pairing code or kijiji-admin-login:// link.',
        traceId: traceId,
      );
    }
    if (trimmed.toLowerCase().startsWith('kijiji-admin-login://')) {
      final Uri? uri = Uri.tryParse(trimmed);
      if (uri == null ||
          uri.scheme.toLowerCase() != 'kijiji-admin-login' ||
          uri.host.toLowerCase() != 'v1' ||
          uri.hasAuthority && uri.userInfo.isNotEmpty ||
          (uri.path.isNotEmpty && uri.path != '/') ||
          uri.hasFragment) {
        return AdminQrLoginPreview(
          success: false,
          errorCode: 'ADMISSION_INVITE_MALFORMED',
          message: 'That Admin Dashboard login link is malformed.',
          traceId: traceId,
        );
      }
      const Set<String> allowedKeys = <String>{'relay', 'challenge', 'code'};
      if (uri.queryParameters.length != 3 ||
          !uri.queryParameters.keys.every(allowedKeys.contains)) {
        return AdminQrLoginPreview(
          success: false,
          errorCode: 'ADMISSION_INVITE_MALFORMED',
          message: 'Unexpected parameters in Admin Dashboard login link.',
          traceId: traceId,
        );
      }
      final String? relayParam = uri.queryParameters['relay'];
      final String? challengeParam = uri.queryParameters['challenge'];
      final String? codeParam = uri.queryParameters['code'];
      final Uri? parsedRelay =
          relayParam != null ? Uri.tryParse(relayParam.trim()) : null;
      final String? qrOrigin = (parsedRelay != null &&
              parsedRelay.scheme.toLowerCase() == 'https' &&
              parsedRelay.host.trim().isNotEmpty &&
              parsedRelay.userInfo.isEmpty &&
              (parsedRelay.path.isEmpty || parsedRelay.path == '/') &&
              !parsedRelay.hasQuery &&
              !parsedRelay.hasFragment)
          ? _canonicalHttpsOriginFromRelayUrl(relayParam!)
          : null;
      if (qrOrigin == null) {
        return AdminQrLoginPreview(
          success: false,
          errorCode: 'ADMISSION_INVITE_MALFORMED',
          message: 'The QR code does not contain a valid HTTPS relay URL.',
          traceId: traceId,
        );
      }
      if (qrOrigin != activeOrigin) {
        return AdminQrLoginPreview(
          success: false,
          errorCode: 'SIGNER_RELAY_URL_MISMATCH',
          message:
              'Security block: this QR code targets $qrOrigin, which does not match your active community ($activeOrigin).',
          traceId: traceId,
        );
      }
      if (challengeParam == null ||
          !RegExp(r'^[A-Za-z0-9_-]{8,128}$').hasMatch(challengeParam) ||
          codeParam == null ||
          !RegExp(r'^\d{4}$').hasMatch(codeParam)) {
        return AdminQrLoginPreview(
          success: false,
          errorCode: 'ADMISSION_INVITE_MALFORMED',
          message: 'Invalid challenge or 4-digit verification code in link.',
          traceId: traceId,
        );
      }
      return AdminQrLoginPreview(
        success: true,
        challengeId: challengeParam,
        sasCode: codeParam,
        relayOrigin: activeOrigin,
        expiresAtUnix: nowUnix + 120,
        message:
            'Confirm this 4-digit code matches your Admin Dashboard browser before approving.',
        traceId: traceId,
      );
    }

    final String compact = trimmed
        .replaceAll(RegExp(r'[\s\-]+'), '')
        .toUpperCase();
    if (!RegExp(r'^[A-Z0-9]{8}$').hasMatch(compact)) {
      return AdminQrLoginPreview(
        success: false,
        errorCode: 'ADMISSION_INVITE_MALFORMED',
        message:
            'Pairing code must be 8 characters (for example KJ48-AF1C) or a kijiji-admin-login:// link.',
        traceId: traceId,
      );
    }
    int checksum = 0;
    for (final int unit in compact.codeUnits) {
      checksum = (checksum * 31 + unit) % 10000;
    }
    final String sasCode = checksum.toString().padLeft(4, '0');
    return AdminQrLoginPreview(
      success: true,
      challengeId: 'adm_qr_${compact.toLowerCase()}',
      sasCode: sasCode,
      relayOrigin: activeOrigin,
      expiresAtUnix: nowUnix + 120,
      message:
          'Confirm this 4-digit code matches your Admin Dashboard browser before approving.',
      traceId: traceId,
    );
  }

  @override
  Future<AdminQrLoginResult> approveAdminQrLogin({
    required String challengeId,
    required String sasCode,
  }) async {
    final String traceId = _nextTrace('admin-qr-approve');
    if (!_isAdminDashboardEligibleRole()) {
      return AdminQrLoginResult(
        success: false,
        approved: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message:
            'Only community owners, board admins, moderators, or educators can approve Admin Dashboard sign-in.',
        traceId: traceId,
      );
    }
    final CommunitySummaryModel active = loadActiveCommunity();
    if (!active.isJoined ||
        _canonicalHttpsOriginFromRelayUrl(active.relayUrl) == null) {
      return AdminQrLoginResult(
        success: false,
        approved: false,
        errorCode: 'RELAY_MEMBERSHIP_DENIED',
        message: 'Join a community before approving Admin Dashboard sign-in.',
        traceId: traceId,
      );
    }
    final String cleanChallenge = challengeId.trim();
    final String cleanSas = sasCode.trim();
    if (!RegExp(r'^[A-Za-z0-9_-]{8,128}$').hasMatch(cleanChallenge) ||
        !RegExp(r'^\d{4}$').hasMatch(cleanSas)) {
      return AdminQrLoginResult(
        success: false,
        approved: false,
        errorCode: 'ADMISSION_INVITE_MALFORMED',
        message: 'Invalid challenge ID or 4-digit verification code.',
        traceId: traceId,
      );
    }
    return AdminQrLoginResult(
      success: true,
      approved: true,
      expiresAtUnix: nowUnix + 900,
      message: 'Admin Dashboard sign-in approved. Return to your browser.',
      traceId: traceId,
    );
  }

  @override
  SafeDiagnosticsResult buildSafeDiagnostics({
    String appVersion = '0.5.0-beta',
    String platform = 'client',
    String? lastTraceId,
  }) {
    final String traceId = _nextTrace('diag');
    final String safeVersion = _scrubDiagnosticsR33(
      appVersion.replaceAll(RegExp(r'[^a-zA-Z0-9._\-+]'), ''),
    );
    final String safePlatform = _scrubDiagnosticsR33(
      platform.replaceAll(RegExp(r'[^a-zA-Z0-9._\-]'), ''),
    );
    final String rawTrace = (lastTraceId ?? '').trim();
    final String scrubbedTrace = _scrubDiagnosticsR33(rawTrace);
    final String safeLastTrace = scrubbedTrace.isEmpty
        ? 'none'
        : (scrubbedTrace.contains('<REDACTED_R3_3>')
            ? '<REDACTED_R3_3>'
            : (RegExp(r'^[a-zA-Z0-9._\-:]{1,64}$').hasMatch(scrubbedTrace)
                ? scrubbedTrace
                : 'none'));
    final StringBuffer sb = StringBuffer()
      ..writeln('app_version=${safeVersion.isEmpty ? '0.5.0-beta' : safeVersion}')
      ..writeln('platform=${safePlatform.isEmpty ? 'client' : safePlatform}')
      ..writeln('bitcoin_network=$_bitcoinNetwork')
      ..writeln('live_network_enabled=${_syncStatus.isLiveNetworkEnabled}')
      ..writeln('active_community_connected=${_communities.isNotEmpty}')
      ..writeln('active_role=${_primaryActiveRoleSlug()}')
      ..writeln('outbox_pending_count=${_syncStatus.pendingOutboxCount}')
      ..writeln('last_trace_id=$safeLastTrace');
    return SafeDiagnosticsResult(
      success: true,
      diagnosticsText: _scrubDiagnosticsR33(sb.toString().trim()),
      redactionVerified: true,
      traceId: traceId,
    );
  }

  // ---- Sprint J Wave 1 Test-Double Implementations (`ADR-0006` §19) ----

  AppUpdateCheckResult? fakeAppUpdateResultOverride;
  final List<OutboxQueueItem> _fakeOutboxItems = <OutboxQueueItem>[];
  final Map<String, QuotedNotePreview> _fakeQuotedNotes =
      <String, QuotedNotePreview>{};
  final Map<String, TownsquareNoteEngagement> _fakeEngagementOverrides =
      <String, TownsquareNoteEngagement>{};

  void seedFakeOutboxItemsForTest(List<OutboxQueueItem> items) {
    _fakeOutboxItems
      ..clear()
      ..addAll(items);
  }

  void seedFakeQuotedNoteForTest(QuotedNotePreview preview) {
    _fakeQuotedNotes[preview.eventId.toLowerCase()] = preview;
  }

  void seedFakeEngagementForTest(
    String eventId,
    TownsquareNoteEngagement engagement,
  ) {
    _fakeEngagementOverrides[eventId.toLowerCase()] = engagement;
  }

  @override
  bool get canIssueAdminRemoteInvites {
    final Set<String> roles = _activeMemberRoles
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    return roles.contains('owner') ||
        roles.contains('board_admin') ||
        roles.contains('moderator');
  }

  @override
  List<String> get grantableAdminInviteRoles {
    final Set<String> roles = _activeMemberRoles
        .map((String r) => r.trim().toLowerCase())
        .where((String r) => r.isNotEmpty)
        .toSet();
    if (roles.contains('owner') || roles.contains('board_admin')) {
      return const <String>[
        'neighbor',
        'probation_member',
        'educator',
        'program_member',
        'verified_merchant',
      ];
    }
    if (roles.contains('moderator')) {
      return const <String>[
        'neighbor',
        'probation_member',
      ];
    }
    return const <String>[];
  }

  @override
  Future<AdminRemoteInviteResult> issueAdminRemoteInvite({
    required String targetRole,
    required int ttlSeconds,
    int maxUses = 1,
  }) async {
    final String traceId = _nextTrace('admin-inv');
    final String normRole = targetRole.trim().toLowerCase();
    if (!canIssueAdminRemoteInvites ||
        !grantableAdminInviteRoles.contains(normRole)) {
      return AdminRemoteInviteResult(
        success: false,
        errorCode: 'RELAY_CHANNEL_ACL_DENIED',
        message: 'Only community admins can generate remote invite codes for this role.',
        traceId: traceId,
      );
    }
    if (ttlSeconds < 300 || ttlSeconds > 604800 || maxUses < 1 || maxUses > 100) {
      return AdminRemoteInviteResult(
        success: false,
        errorCode: 'ADMISSION_INVITE_MALFORMED',
        message: 'Choose a valid invite duration and use count.',
        traceId: traceId,
      );
    }
    final int seq = _physicalQrCounter++;
    final String hex32 = sha256Hex(
      Uint8List.fromList(utf8.encode('admin-inv:$nowUnix:$seq:$normRole')),
    ).substring(0, 32);
    final String code = 'inv_$hex32';
    final CommunitySummaryModel active = loadActiveCommunity();
    final String host =
        (Uri.tryParse(active.relayUrl)?.host.toLowerCase() ?? '').isNotEmpty
            ? Uri.parse(active.relayUrl).host.toLowerCase()
            : platformLnurlDomain;
    return AdminRemoteInviteResult(
      success: true,
      inviteCode: code,
      inviteUri: 'nostr+community://$host?invite=$code',
      targetRole: normRole,
      expiresAtUnix: nowUnix + ttlSeconds,
      maxUses: maxUses,
      message: 'Admin invite code generated.',
      traceId: traceId,
    );
  }

  @override
  Future<CommunityMemberDirectoryResult> loadCommunityMemberDirectory() async {
    final String traceId = _nextTrace('member-dir');
    final String ownPk = _personalProfile.pubkey.trim().toLowerCase();
    final Set<String> muted = loadMutedPubkeys()
        .map((String s) => s.trim().toLowerCase())
        .toSet();
    final List<CommunityMemberEntry> entries = <CommunityMemberEntry>[];
    final Set<String> seen = <String>{};
    for (final UserProfileModel p in loadKnownProfiles()) {
      final String pk = p.pubkey.trim().toLowerCase();
      if (pk.isEmpty ||
          pk == ownPk ||
          muted.contains(pk) ||
          isInternationalProfile(pk) ||
          !seen.add(pk)) {
        continue;
      }
      final String npub =
          ExternalMediaLinkSanitizer.encodeHex64ToNip19Npub(pk) ?? p.shortNpub;
      entries.add(
        CommunityMemberEntry(
          pubkey: pk,
          npub: npub,
          displayName: p.displayName,
          handle: p.handle,
          pictureUrl: p.pictureUrl,
          lud16: p.lud16,
          isVerifiedMerchant: isAuthoritativeMerchantOnly(p),
          isCommunitySteward: p.isCommunitySteward,
        ),
      );
      if (entries.length >= 500) break;
    }
    return CommunityMemberDirectoryResult(
      success: true,
      communityName: loadActiveCommunity().name,
      members: List<CommunityMemberEntry>.unmodifiable(entries),
      traceId: traceId,
    );
  }

  @override
  Future<AppUpdateCheckResult> checkAppUpdate({
    required String currentVersion,
    required int currentBuildNumber,
    bool forceRefresh = false,
  }) async {
    if (fakeAppUpdateResultOverride != null) {
      return fakeAppUpdateResultOverride!;
    }
    return AppUpdateCheckResult(
      success: true,
      updateAvailable: false,
      latestVersion: currentVersion,
      latestBuildNumber: currentBuildNumber,
      checkedAtUnix: nowUnix,
      traceId: _nextTrace('update'),
    );
  }

  @override
  Future<WalletOnlyRestoreResult> restoreWalletOnlyFromMnemonic({
    required Uint8List mnemonicBytes,
    required Uint8List spendPinBytes,
  }) async {
    final String traceId = _nextTrace('wallet-only-restore');
    try {
      if (isWebSurface) {
        return WalletOnlyRestoreResult(
          success: false,
          errorCode: 'KEYSTORE_UNAVAILABLE',
          message: 'Wallet recovery is only supported on the mobile app.',
          traceId: traceId,
        );
      }
      if (_accountProvisioned) {
        return WalletOnlyRestoreResult(
          success: false,
          errorCode: 'KEYSTORE_UNAVAILABLE',
          message: 'An account already exists on this device.',
          traceId: traceId,
        );
      }
      final String pin = utf8.decode(spendPinBytes, allowMalformed: false).trim();
      if (!isValidSpendPinFormat(pin)) {
        return WalletOnlyRestoreResult(
          success: false,
          errorCode: 'PIN_LOCKED_COOLDOWN',
          message: 'Choose a Spend PIN between 4 and 12 digits.',
          traceId: traceId,
        );
      }
      final String phrase =
          utf8.decode(mnemonicBytes, allowMalformed: false).trim();
      final List<String> words = phrase
          .split(RegExp(r'\s+'))
          .where((String w) => w.isNotEmpty)
          .toList(growable: false);
      if (words.length != 12) {
        return WalletOnlyRestoreResult(
          success: false,
          errorCode: 'WALLET_BACKUP_REQUIRED',
          message: 'Enter all 12 recovery words separated by spaces.',
          traceId: traceId,
        );
      }
      _configuredSpendPin = pin;
      _accountProvisioned = true;
      walletBackupState = WalletBackupState.active;
      _personalProfile = _personalProfile.copyWith(
        syncProfileToPublicNostr: false,
      );
      final String npub =
          ExternalMediaLinkSanitizer.encodeHex64ToNip19Npub(
            _personalProfile.pubkey,
          ) ??
          _personalProfile.shortNpub;
      return WalletOnlyRestoreResult(
        success: true,
        message: 'Bitcoin wallet restored with a fresh Kijiji profile.',
        pubkeyHex: _personalProfile.pubkey,
        npub: npub,
        walletBackupState: 'active',
        nostrBackupConfirmed: false,
        hasPersonalVault: true,
        walletOnlyRestore: true,
        traceId: traceId,
      );
    } on Object {
      return WalletOnlyRestoreResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Could not restore wallet right now. Please try again.',
        traceId: traceId,
      );
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(mnemonicBytes);
      AppRuntimeFacade.zeroizeByteBuffer(spendPinBytes);
    }
  }

  @override
  Future<RecoveryMnemonicRevealResult> revealRecoveryMnemonic({
    ProfileSlot slot = ProfileSlot.personal,
    required Uint8List spendPinBytes,
  }) async {
    final String traceId = _nextTrace('reveal-mnemonic');
    try {
      if (isWebSurface) {
        return RecoveryMnemonicRevealResult(
          success: false,
          errorCode: 'KEYSTORE_UNAVAILABLE',
          message: 'Recovery words are stored only on your mobile device.',
          traceId: traceId,
        );
      }
      final String pin = utf8.decode(spendPinBytes, allowMalformed: false).trim();
      if (!isValidSpendPinFormat(pin) ||
          (_configuredSpendPin != null && pin != _configuredSpendPin)) {
        return RecoveryMnemonicRevealResult(
          success: false,
          errorCode: 'PIN_LOCKED_COOLDOWN',
          message: 'Incorrect Spend PIN. Please try again.',
          traceId: traceId,
        );
      }
      return RecoveryMnemonicRevealResult(
        success: true,
        message: 'Recovery words verified.',
        words: List<String>.of(_syntheticBackupWords),
        traceId: traceId,
      );
    } on Object {
      return RecoveryMnemonicRevealResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Could not verify Spend PIN.',
        traceId: traceId,
      );
    } finally {
      AppRuntimeFacade.zeroizeByteBuffer(spendPinBytes);
    }
  }

  @override
  Future<TownsquareEngagementHydrationResult> hydrateTownsquareEngagement({
    required TownsquareScope scope,
    required List<String> eventIds,
    List<String> quotedEventIds = const <String>[],
  }) async {
    final String traceId = _nextTrace('ts-hydrate');
    final String scopeWire = scope == TownsquareScope.international
        ? 'public_international'
        : 'local_community';
    final List<TownsquarePostItem> feed = loadTownsquareFeed(scope: scope);
    final Map<String, TownsquarePostItem> byId = <String, TownsquarePostItem>{
      for (final TownsquarePostItem p in feed) p.id.toLowerCase(): p,
    };
    final Map<String, TownsquareNoteEngagement> engagement =
        <String, TownsquareNoteEngagement>{};
    for (final String rawId in eventIds.take(40)) {
      final String key = rawId.trim().toLowerCase();
      if (key.isEmpty) continue;
      final TownsquareNoteEngagement? override = _fakeEngagementOverrides[key];
      if (override != null) {
        engagement[key] = override;
        continue;
      }
      final TownsquarePostItem? post = byId[key];
      if (post != null) {
        engagement[key] = TownsquareNoteEngagement(
          replyCount: post.repliesCount,
          repostCount: post.repostsCount,
          likeCount: post.likesCount,
          zapTotalSats: post.zapsSats,
        );
      }
    }
    final Map<String, QuotedNotePreview> quoted = <String, QuotedNotePreview>{};
    for (final String rawQ in quotedEventIds.take(20)) {
      final String key = rawQ.trim().toLowerCase();
      if (key.isEmpty) continue;
      final QuotedNotePreview? seeded = _fakeQuotedNotes[key];
      if (seeded != null) {
        quoted[key] = seeded;
        continue;
      }
      final TownsquarePostItem? localMatch = byId[key];
      if (localMatch != null) {
        quoted[key] = QuotedNotePreview(
          eventId: localMatch.id,
          pubkey: localMatch.authorPubkey ?? defaultPersonalPubkey,
          authorName: localMatch.authorName,
          authorPictureUrl: localMatch.authorPictureUrl,
          contentPreview: localMatch.body.length > 280
              ? '${localMatch.body.substring(0, 279)}…'
              : localMatch.body,
          createdAtUnix: localMatch.createdAtUnix,
        );
      }
    }
    return TownsquareEngagementHydrationResult(
      success: true,
      scope: scopeWire,
      engagement: Map<String, TownsquareNoteEngagement>.unmodifiable(engagement),
      quotedNotes: Map<String, QuotedNotePreview>.unmodifiable(quoted),
      traceId: traceId,
    );
  }

  @override
  Future<WalletOperationResult> executeSendPaymentAsync(
    String target,
    int amountSats, {
    String memo = '',
    String? merchantPubkey,
    int? relayPayoutTargetUpdatedAtUnix,
    String? confirmedTargetSha256,
    String? idempotencyKey,
    ProfileSlot slot = ProfileSlot.personal,
    bool confirmedShopWallet = false,
    int? maxFeeSats,
    bool confirmedDustExitWarning = false,
  }) =>
      Future<WalletOperationResult>.value(
        executeSendPayment(
          target,
          amountSats,
          memo: memo,
          merchantPubkey: merchantPubkey,
          relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
          confirmedTargetSha256: confirmedTargetSha256,
          idempotencyKey: idempotencyKey,
          slot: slot,
          confirmedShopWallet: confirmedShopWallet,
          maxFeeSats: maxFeeSats,
          confirmedDustExitWarning: confirmedDustExitWarning,
        ),
      );

  @override
  Future<WalletOperationResult> sendNip57ZapAsync({
    required String recipientPubkey,
    required String recipientLud16,
    required int amountSats,
    required String scope,
    String? originScope,
    String? targetEventId,
    String? targetAddress,
    String? channelScope,
    String comment = '',
    bool isShopSlot = false,
    int? relayPayoutTargetUpdatedAtUnix,
    String? confirmedTargetSha256,
    String? idempotencyKey,
    int? maxFeeSats,
  }) =>
      Future<WalletOperationResult>.value(
        sendNip57Zap(
          recipientPubkey: recipientPubkey,
          recipientLud16: recipientLud16,
          amountSats: amountSats,
          scope: scope,
          originScope: originScope,
          targetEventId: targetEventId,
          targetAddress: targetAddress,
          channelScope: channelScope,
          comment: comment,
          isShopSlot: isShopSlot,
          relayPayoutTargetUpdatedAtUnix: relayPayoutTargetUpdatedAtUnix,
          confirmedTargetSha256: confirmedTargetSha256,
          idempotencyKey: idempotencyKey,
          maxFeeSats: maxFeeSats,
        ),
      );

  @override
  Future<BitcoinRateHistoryResult> loadBitcoinRateHistory({
    required String currency,
    required String timeframe,
    bool forceRefresh = false,
  }) async {
    final String traceId = _nextTrace('rate-hist');
    final String cleanCur = currency.trim().toUpperCase();
    final String cleanTf = timeframe.trim().toLowerCase();
    if (fiatDisplaySuppressedByUser || cleanCur == 'SATS_ONLY') {
      return BitcoinRateHistoryResult(
        success: true,
        currency: 'SATS_ONLY',
        timeframe: cleanTf,
        points: const <RateHistoryPoint>[],
        suppressedSatsOnly: true,
        traceId: traceId,
      );
    }
    final int stepSeconds = switch (cleanTf) {
      '1y' => 15 * 86400,
      '1m' => 2 * 86400,
      '1d' => 3600,
      _ => 86400,
    };
    final int count = switch (cleanTf) {
      '1y' => 24,
      '1m' => 15,
      '1d' => 24,
      _ => 7,
    };
    final int base = satsPerFiatMajorX100 > 0 ? satsPerFiatMajorX100 : 880;
    final List<RateHistoryPoint> points = List<RateHistoryPoint>.generate(
      count,
      (int i) {
        final int offset = count - 1 - i;
        final int wave = ((i % 3) - 1) * 6;
        final int trend = (count - 1 - i) * 4;
        return RateHistoryPoint(
          timestampUnix: nowUnix - (offset * stepSeconds),
          satsPerFiatMajorX100: (base + trend + wave).clamp(10, 100000000),
        );
      },
    );
    final int deltaBps = switch (cleanTf) {
      '1y' => 1840,
      '1m' => 420,
      '1d' => 95,
      _ => 185,
    };
    return BitcoinRateHistoryResult(
      success: true,
      currency: cleanCur.isEmpty ? loadHomeSnapshot().fiatCurrency : cleanCur,
      timeframe: cleanTf,
      points: List<RateHistoryPoint>.unmodifiable(points),
      deltaBps: deltaBps,
      isOfflineFallback: !isLiveNetworkEnabled,
      traceId: traceId,
    );
  }

  @override
  WalletOperationResult provisionShopWallet(String initialShopPin) {
    final String traceId = _nextTrace('shop-prov');
    if (isWebSurface) {
      return WalletOperationResult(
        success: false,
        errorCode: 'KEYSTORE_UNAVAILABLE',
        message: 'Shop wallet setup requires the mobile app.',
        traceId: traceId,
      );
    }
    if (!isValidSpendPinFormat(initialShopPin)) {
      return WalletOperationResult(
        success: false,
        errorCode: 'PIN_LOCKED_COOLDOWN',
        message: 'Choose a Shop Spend PIN between 4 and 12 digits.',
        traceId: traceId,
      );
    }
    _hasShopVault = true;
    return WalletOperationResult(
      success: true,
      invoiceOrReceipt: activeShopPubkey,
      message: 'Shop Wallet created cleanly.',
      traceId: traceId,
    );
  }

  @override
  Future<OutboxInspectResult> inspectOutboxQueue() async {
    return OutboxInspectResult(
      success: true,
      items: List<OutboxQueueItem>.unmodifiable(_fakeOutboxItems),
      traceId: _nextTrace('outbox-inspect'),
    );
  }

  @override
  Future<SimpleActionResult> clearOutboxItem(String outboxId) async {
    final String traceId = _nextTrace('outbox-clear');
    final int before = _fakeOutboxItems.length;
    _fakeOutboxItems.removeWhere((OutboxQueueItem it) => it.outboxId == outboxId);
    final bool removed = _fakeOutboxItems.length < before;
    if (removed && _syncStatus.pendingOutboxCount > 0) {
      _syncStatus = _syncStatus.copyWith(
        pendingOutboxCount: _syncStatus.pendingOutboxCount - 1,
      );
    }
    return SimpleActionResult(
      success: removed,
      message: removed ? 'Queued item cleared.' : 'Queued item not found.',
      errorCode: removed ? null : 'SYNC_OUTBOX_NOT_FOUND',
      traceId: traceId,
    );
  }
}
