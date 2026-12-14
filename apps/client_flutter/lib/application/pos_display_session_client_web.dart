/// Tier-2 Web `dart:js_interop` Implementation of [PosDisplaySessionClient] (`0` pub packages!).
///
/// Security invariants (`SEC-P4S6-SPEC-05`):
/// - Enforces strict `^pos_[0-9a-f]{32}$` token regex fail-closed BEFORE calling `fetch`.
/// - Fetches STRICTLY relative same-origin `'/api/v1/pos-display/sessions/$token'`
///   aligned with `web/index.html` `connect-src 'self' wss:` — ZERO query-param origin override!
/// - Enforces `cache: 'no-store'`, `credentials: 'omit'`, `redirect: 'error'`, `5s` AbortController
///   timeout, HTTP `200 OK`, `Content-Type: application/json`, and `4 KiB` body cap.

import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

import 'pos_display_session_client.dart'
    show
        PosDisplaySessionClient,
        PosDisplaySessionSnapshot,
        isApplicationJsonContentType,
        isValidPosDisplayToken,
        maxPosDisplayResponseBytes,
        posDisplayFetchTimeout;

@JS('fetch')
external JSPromise<JSObject> _jsFetch(JSString input, JSObject init);

@JS('AbortController')
extension type _JsAbortController._(JSObject _) implements JSObject {
  external factory _JsAbortController();
  external JSObject get signal;
  external void abort();
}

class WebPosDisplaySessionClient implements PosDisplaySessionClient {
  const WebPosDisplaySessionClient({
    this.timeout = posDisplayFetchTimeout,
    this.maxBodyBytes = maxPosDisplayResponseBytes,
  });

  final Duration timeout;
  final int maxBodyBytes;

  @override
  Future<PosDisplaySessionSnapshot?> fetchSession(String token) async {
    final String cleanToken = token.trim();
    if (!isValidPosDisplayToken(cleanToken)) {
      return null;
    }

    // Strictly relative same-origin path (aligned with `web/index.html` `connect-src 'self' wss:`).
    final String relativeUrl = '/api/v1/pos-display/sessions/$cleanToken';
    final _JsAbortController controller = _JsAbortController();
    final Timer abortTimer = Timer(timeout, () {
      try {
        controller.abort();
      } on Object {
        // Ignore already-settled abort calls.
      }
    });
    bool completed = false;

    try {
      final JSObject headers = JSObject();
      headers.setProperty('Accept'.toJS, 'application/json'.toJS);

      final JSObject init = JSObject();
      init.setProperty('method'.toJS, 'GET'.toJS);
      init.setProperty('cache'.toJS, 'no-store'.toJS);
      init.setProperty('credentials'.toJS, 'omit'.toJS);
      init.setProperty('redirect'.toJS, 'error'.toJS);
      init.setProperty('headers'.toJS, headers);
      init.setProperty('signal'.toJS, controller.signal);

      final JSObject response =
          await _jsFetch(relativeUrl.toJS, init).toDart.timeout(timeout);

      final int? status =
          response.getProperty<JSNumber?>('status'.toJS)?.toDartInt;
      if (status != 200) {
        return null;
      }

      final JSObject? respHeaders =
          response.getProperty<JSObject?>('headers'.toJS);
      final String? contentType = respHeaders
          ?.callMethod<JSString?>('get'.toJS, 'content-type'.toJS)
          ?.toDart;
      if (!isApplicationJsonContentType(contentType)) {
        return null;
      }

      final String? contentLengthRaw = respHeaders
          ?.callMethod<JSString?>('get'.toJS, 'content-length'.toJS)
          ?.toDart;
      if (contentLengthRaw != null) {
        final int? parsedLen = int.tryParse(contentLengthRaw.trim());
        if (parsedLen != null && parsedLen > maxBodyBytes) {
          return null;
        }
      }

      final JSArrayBuffer rawBuf = await response
          .callMethod<JSPromise<JSArrayBuffer>>('arrayBuffer'.toJS)
          .toDart
          .timeout(timeout);
      completed = true;
      final Uint8List bytes = rawBuf.toDart.asUint8List();
      if (bytes.isEmpty || bytes.length > maxBodyBytes) {
        return null;
      }

      final dynamic decoded = jsonDecode(utf8.decode(bytes));
      if (decoded is! Map<dynamic, dynamic>) {
        return null;
      }
      return PosDisplaySessionSnapshot.fromJson(
        cleanToken,
        Map<String, dynamic>.from(decoded),
      );
    } on Object {
      return null;
    } finally {
      abortTimer.cancel();
      if (!completed) {
        try {
          controller.abort();
        } on Object {
          // Ignore secondary abort errors during cleanup.
        }
      }
    }
  }

  @override
  void dispose() {}
}

PosDisplaySessionClient createPlatformPosDisplaySessionClient() =>
    const WebPosDisplaySessionClient();
