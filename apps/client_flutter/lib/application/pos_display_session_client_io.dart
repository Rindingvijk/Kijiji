/// Tier-2 Native `dart:io` Implementation of [PosDisplaySessionClient] (`0` pub packages!).
///
/// Enforces:
/// - Strict `^pos_[0-9a-f]{32}$` token validation BEFORE any socket or URI allocation.
/// - Fail-closed offline default (`baseOrigin == null` returns `null` with ZERO network I/O).
/// - `https://` required for all non-loopback hosts (`http://` allowed ONLY for loopback test servers).
/// - `5s` end-to-end timeout, `0` redirects (`followRedirects = false`), strict HTTP `200 OK`,
///   strict `Content-Type: application/json`, and `4 KiB` streaming body cap.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data' show BytesBuilder;

import 'pos_display_session_client.dart'
    show
        PosDisplaySessionClient,
        PosDisplaySessionSnapshot,
        isApplicationJsonContentType,
        isValidPosDisplayToken,
        maxPosDisplayResponseBytes,
        posDisplayFetchTimeout;

class IoPosDisplaySessionClient implements PosDisplaySessionClient {
  const IoPosDisplaySessionClient({
    this.baseOrigin,
    this.timeout = posDisplayFetchTimeout,
    this.maxBodyBytes = maxPosDisplayResponseBytes,
  });

  /// Explicit trusted origin (e.g. `https://relay.kijiji.example`). When `null`,
  /// fails closed without attempting any outbound network connection.
  final Uri? baseOrigin;
  final Duration timeout;
  final int maxBodyBytes;

  static bool _isLoopbackHost(String host) {
    final String lower = host.trim().toLowerCase();
    return lower == '127.0.0.1' || lower == '::1' || lower == 'localhost';
  }

  static bool _isAllowedOrigin(Uri origin) {
    if (origin.host.isEmpty || origin.userInfo.isNotEmpty) {
      return false;
    }
    final String scheme = origin.scheme.toLowerCase();
    if (scheme == 'https') return true;
    if (scheme == 'http' && _isLoopbackHost(origin.host)) return true;
    return false;
  }

  @override
  Future<PosDisplaySessionSnapshot?> fetchSession(String token) async {
    final String cleanToken = token.trim();
    if (!isValidPosDisplayToken(cleanToken)) {
      return null;
    }
    final Uri? origin = baseOrigin;
    if (origin == null || !_isAllowedOrigin(origin)) {
      return null;
    }

    final Uri targetUri = Uri(
      scheme: origin.scheme.toLowerCase(),
      host: origin.host,
      port: origin.hasPort ? origin.port : null,
      path: '/api/v1/pos-display/sessions/$cleanToken',
    );

    final HttpClient client = HttpClient()..connectionTimeout = timeout;
    try {
      return await _executeGet(client, targetUri, cleanToken).timeout(timeout);
    } on Object {
      return null;
    } finally {
      client.close(force: true);
    }
  }

  Future<PosDisplaySessionSnapshot?> _executeGet(
    HttpClient client,
    Uri targetUri,
    String cleanToken,
  ) async {
    final HttpClientRequest request = await client.getUrl(targetUri);
    request.followRedirects = false;
    request.maxRedirects = 0;
    request.headers.set(HttpHeaders.acceptHeader, 'application/json');
    request.headers.set(HttpHeaders.cacheControlHeader, 'no-store');

    final HttpClientResponse response = await request.close();
    if (response.statusCode != HttpStatus.ok) {
      return null;
    }
    final String? contentType =
        response.headers.value(HttpHeaders.contentTypeHeader);
    if (!isApplicationJsonContentType(contentType)) {
      return null;
    }
    if (response.contentLength > maxBodyBytes) {
      return null;
    }

    final BytesBuilder builder = BytesBuilder(copy: false);
    await for (final List<int> chunk in response) {
      if (builder.length + chunk.length > maxBodyBytes) {
        return null;
      }
      builder.add(chunk);
    }

    final List<int> bodyBytes = builder.takeBytes();
    if (bodyBytes.isEmpty || bodyBytes.length > maxBodyBytes) {
      return null;
    }
    final dynamic decoded = jsonDecode(utf8.decode(bodyBytes));
    if (decoded is! Map<dynamic, dynamic>) {
      return null;
    }
    return PosDisplaySessionSnapshot.fromJson(
      cleanToken,
      Map<String, dynamic>.from(decoded),
    );
  }

  @override
  void dispose() {}
}

PosDisplaySessionClient createPlatformPosDisplaySessionClient() =>
    const IoPosDisplaySessionClient();
