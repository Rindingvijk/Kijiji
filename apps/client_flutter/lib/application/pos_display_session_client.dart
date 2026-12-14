/// Tier-2 Read-Only 2nd-Screen POS Display Session Client (`ARCH-P4S6-001` §6.4, `SEC-P4S6-SPEC-05`).
///
/// Replaces URL-query invoice injection (`?inv=...`) with strict token-only read-only session
/// fetching (`GET /api/v1/pos-display/sessions/{token}`) using ZERO third-party pub packages.
///
/// Security invariants:
/// - Enforces strict `^pos_[0-9a-f]{32}$` token validation fail-closed BEFORE any fetch.
/// - Web implementation fetches strictly same-origin relative `'/api/v1/pos-display/sessions/$token'`
///   matching `web/index.html` `connect-src 'self' wss:` with zero query-param origin override.
/// - Native IO implementation uses `dart:io` `HttpClient` with `5s` timeout, `0` redirects,
///   `4 KiB` streaming body cap, and fail-closed offline default when unconfigured.
/// - `InMemoryPosDisplaySessionClient` provides deterministic offline test & local preview state.

import 'pos_display_session_client_stub.dart'
    if (dart.library.js_interop) 'pos_display_session_client_web.dart'
    if (dart.library.io) 'pos_display_session_client_io.dart'
    as platform_pos_client;

/// Strict 128-bit lowercase token pattern matching Relay Server `POST /api/v1/pos-display/sessions`.
final RegExp validPosDisplayTokenPattern = RegExp(r'^pos_[0-9a-f]{32}$');

/// Maximum HTTP response body size accepted from a POS display session endpoint (`4 KiB`,
/// matching `ARCH-P4S6-001` §6.4 & `relay-server` `DefaultBodyLimit::max(4096)`).
const int maxPosDisplayResponseBytes = 4 * 1024;

/// Maximum end-to-end fetch timeout for POS display session polls (`5s`).
const Duration posDisplayFetchTimeout = Duration(seconds: 5);

/// Returns `true` strictly when [token] matches `^pos_[0-9a-f]{32}$`.
bool isValidPosDisplayToken(String token) =>
    validPosDisplayTokenPattern.hasMatch(token);

/// Normalizes a server/client POS display session status string into canonical
/// `'active' | 'paid' | 'expired' | 'not_found'`.
String normalizePosDisplaySessionStatus(String? rawStatus) {
  switch ((rawStatus ?? '').trim().toLowerCase()) {
    case 'active':
    case 'pending':
      return 'active';
    case 'paid':
      return 'paid';
    case 'expired':
      return 'expired';
    case 'not_found':
    default:
      return 'not_found';
  }
}

/// Validates that an HTTP `Content-Type` header media type is strictly `application/json`.
bool isApplicationJsonContentType(String? rawContentType) {
  if (rawContentType == null) return false;
  final String mediaType = rawContentType.split(';').first.trim().toLowerCase();
  return mediaType == 'application/json';
}

/// Strictly read-only 2nd-screen POS Display session snapshot (ZERO keys, ZERO balance, ZERO pubkeys).
class PosDisplaySessionSnapshot {
  const PosDisplaySessionSnapshot({
    required this.token,
    required this.status,
    this.amountSats,
    this.fiatMajor,
    this.fiatCurrency = 'KES',
    this.shopName = 'Community Shop',
    this.invoice,
    this.expiresAtUnix,
    this.itemMemo,
  });

  /// Constructs a fail-closed `'not_found'` snapshot with zero invoice data.
  const PosDisplaySessionSnapshot.notFound(this.token)
      : status = 'not_found',
        amountSats = null,
        fiatMajor = null,
        fiatCurrency = 'KES',
        shopName = 'Community Shop',
        invoice = null,
        expiresAtUnix = null,
        itemMemo = null;

  /// Constructs a fail-closed `'expired'` snapshot with zero invoice data.
  const PosDisplaySessionSnapshot.expired(this.token)
      : status = 'expired',
        amountSats = null,
        fiatMajor = null,
        fiatCurrency = 'KES',
        shopName = 'Community Shop',
        invoice = null,
        expiresAtUnix = null,
        itemMemo = null;

  /// Parses a Relay Server `GET /api/v1/pos-display/sessions/{token}` JSON body fail-closed.
  factory PosDisplaySessionSnapshot.fromJson(
    String token,
    Map<String, dynamic> json,
  ) {
    final String normalizedStatus = normalizePosDisplaySessionStatus(
      json['status'] as String?,
    );
    final int? amountSats = _parseOptionalInt(json['amount_sats']);
    final int? fiatMajor = _parseOptionalInt(json['fiat_major']);
    final String rawCurrency = (json['fiat_currency'] as String? ?? 'KES').trim();
    final String rawShop = (json['shop_name'] as String? ?? 'Community Shop').trim();
    final String? rawInvoice = (json['invoice'] as String?)?.trim();
    final int? expiresAtUnix = _parseOptionalInt(json['expires_at_unix']);
    final String? rawMemo = (json['item_memo'] as String?)?.trim();

    return PosDisplaySessionSnapshot(
      token: token,
      status: normalizedStatus,
      amountSats: amountSats,
      fiatMajor: fiatMajor,
      fiatCurrency: rawCurrency.isEmpty ? 'KES' : rawCurrency,
      shopName: rawShop.isEmpty ? 'Community Shop' : rawShop,
      // Security invariant: never retain an invoice once paid/expired/not_found!
      invoice: (normalizedStatus == 'active' &&
              rawInvoice != null &&
              rawInvoice.isNotEmpty)
          ? rawInvoice
          : null,
      expiresAtUnix: expiresAtUnix,
      itemMemo: (rawMemo != null && rawMemo.isNotEmpty) ? rawMemo : null,
    );
  }

  final String token;

  /// Canonical session status: `'active' | 'paid' | 'expired' | 'not_found'`.
  final String status;
  final int? amountSats;
  final int? fiatMajor;
  final String fiatCurrency;
  final String shopName;
  final String? invoice;
  final int? expiresAtUnix;
  final String? itemMemo;

  bool get isActive => status == 'active' || status == 'pending';
  bool get isPaid => status == 'paid';
  bool get isExpired => status == 'expired';
  bool get isNotFound => status == 'not_found';

  PosDisplaySessionSnapshot copyWith({
    String? status,
    int? amountSats,
    bool clearAmountSats = false,
    int? fiatMajor,
    bool clearFiatMajor = false,
    String? fiatCurrency,
    String? shopName,
    String? invoice,
    bool clearInvoice = false,
    int? expiresAtUnix,
    String? itemMemo,
    bool clearItemMemo = false,
  }) {
    return PosDisplaySessionSnapshot(
      token: token,
      status: status ?? this.status,
      amountSats: clearAmountSats ? null : (amountSats ?? this.amountSats),
      fiatMajor: clearFiatMajor ? null : (fiatMajor ?? this.fiatMajor),
      fiatCurrency: fiatCurrency ?? this.fiatCurrency,
      shopName: shopName ?? this.shopName,
      invoice: clearInvoice ? null : (invoice ?? this.invoice),
      expiresAtUnix: expiresAtUnix ?? this.expiresAtUnix,
      itemMemo: clearItemMemo ? null : (itemMemo ?? this.itemMemo),
    );
  }

  static int? _parseOptionalInt(Object? raw) {
    if (raw is int) return raw;
    if (raw is num) return raw.toInt();
    return null;
  }
}

/// Abstract Tier-2 read-only client for fetching 2nd-screen Customer POS Display sessions.
abstract class PosDisplaySessionClient {
  /// Fetches the current read-only snapshot for [token] (`^pos_[0-9a-f]{32}$`),
  /// returning `null` fail-closed on invalid token, `404`, expiry, or transport error.
  Future<PosDisplaySessionSnapshot?> fetchSession(String token);

  void dispose() {}
}

/// Deterministic offline in-memory [PosDisplaySessionClient] for tests and local preview.
class InMemoryPosDisplaySessionClient implements PosDisplaySessionClient {
  InMemoryPosDisplaySessionClient({
    Map<String, PosDisplaySessionSnapshot>? initialSessions,
    this.clockNowUnix,
  }) {
    if (initialSessions != null) {
      for (final PosDisplaySessionSnapshot snap in initialSessions.values) {
        putSession(snap);
      }
    }
  }

  final Map<String, PosDisplaySessionSnapshot> _sessions =
      <String, PosDisplaySessionSnapshot>{};

  /// Optional deterministic virtual clock returning current Unix timestamp in seconds.
  int Function()? clockNowUnix;

  int _fetchCount = 0;

  /// Number of valid-token fetch calls executed (malformed tokens are rejected before fetch).
  int get fetchCount => _fetchCount;

  /// Inserts or replaces a session snapshot (strictly requires `^pos_[0-9a-f]{32}$` token).
  void putSession(PosDisplaySessionSnapshot snapshot) {
    if (!isValidPosDisplayToken(snapshot.token)) {
      throw ArgumentError.value(
        snapshot.token,
        'snapshot.token',
        'POS display token must match ^pos_[0-9a-f]{32}\$',
      );
    }
    final String normalizedStatus =
        normalizePosDisplaySessionStatus(snapshot.status);
    _sessions[snapshot.token] = snapshot.copyWith(
      status: normalizedStatus,
      clearInvoice: normalizedStatus != 'active',
    );
  }

  /// Marks an existing session as `'paid'` and immediately clears its invoice payload.
  void markPaid(String token) {
    final PosDisplaySessionSnapshot? existing = _sessions[token];
    if (existing == null) return;
    _sessions[token] = existing.copyWith(
      status: 'paid',
      clearInvoice: true,
    );
  }

  /// Marks an existing session as `'expired'` and immediately clears its invoice payload.
  void markExpired(String token) {
    final PosDisplaySessionSnapshot? existing = _sessions[token];
    if (existing == null) return;
    _sessions[token] = existing.copyWith(
      status: 'expired',
      clearInvoice: true,
    );
  }

  /// Removes a session completely so subsequent fetches return `null` (`404` / not found).
  void removeSession(String token) {
    _sessions.remove(token);
  }

  void clear() {
    _sessions.clear();
  }

  @override
  Future<PosDisplaySessionSnapshot?> fetchSession(String token) async {
    final String clean = token.trim();
    if (!isValidPosDisplayToken(clean)) {
      return null;
    }
    _fetchCount++;
    final PosDisplaySessionSnapshot? snap = _sessions[clean];
    if (snap == null) {
      return null;
    }
    final int? now = clockNowUnix?.call();
    if (now != null &&
        snap.expiresAtUnix != null &&
        now >= snap.expiresAtUnix!) {
      _sessions.remove(clean);
      return PosDisplaySessionSnapshot.expired(clean);
    }
    if (snap.isPaid) {
      return snap.copyWith(clearInvoice: true);
    }
    return snap;
  }

  @override
  void dispose() {
    _sessions.clear();
  }
}

/// Conditional platform factory returning the default read-only [PosDisplaySessionClient]:
/// - Web (`dart.library.js_interop`): same-origin relative `fetch('/api/v1/pos-display/sessions/$token')`
/// - Native IO (`dart.library.io`): `dart:io` `HttpClient` (fail-closed offline until origin configured)
/// - Fallback stub: fail-closed `null`
PosDisplaySessionClient createDefaultPosDisplaySessionClient() =>
    platform_pos_client.createPlatformPosDisplaySessionClient();
