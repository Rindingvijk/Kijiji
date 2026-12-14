/// Tier-2 Fallback Stub for [PosDisplaySessionClient] when neither `dart:io` nor `dart:js_interop` is available.

import 'pos_display_session_client.dart'
    show
        PosDisplaySessionClient,
        PosDisplaySessionSnapshot,
        isValidPosDisplayToken;

class _StubPosDisplaySessionClient implements PosDisplaySessionClient {
  const _StubPosDisplaySessionClient();

  @override
  Future<PosDisplaySessionSnapshot?> fetchSession(String token) async {
    if (!isValidPosDisplayToken(token.trim())) {
      return null;
    }
    return null;
  }

  @override
  void dispose() {}
}

PosDisplaySessionClient createPlatformPosDisplaySessionClient() =>
    const _StubPosDisplaySessionClient();
