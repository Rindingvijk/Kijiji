/// Tier-1 Client Security Guards (`apps/client_flutter/lib/core/security/security_guards.dart`).
///
/// Enforces:
/// - Decision A2 Hard Wallet-Activation Backup Gate (`WALLET_BACKUP_REQUIRED`)
/// - `OQ-EXP-04` / `SEC-EXP-04` Fail-Closed Web Companion Guard (`0` browser `IndexedDB`/`localStorage` seeds)
/// - `SEC-EXP-05` `> 24h` Stale-Rate Sats-Only Suppression & 4-char Chunked L1 Address Formatter

enum WalletBackupState { lockedUnbacked, active }

enum WebAuthMode { unauthenticatedGate, nip46MobileCompanion, nip07BrowserExtension }

enum RateFreshnessBand { fresh, staleAmberWarn, suppressedSatsOnly24h }

/// Hard Decision A2 Wallet-Activation Gate: blocks BOTH Receive and Send until `active`.
class WalletActivationGuard {
  const WalletActivationGuard._();

  static bool canReceiveOrSend(WalletBackupState state) =>
      state == WalletBackupState.active;

  static String? blockReasonCode(WalletBackupState state) =>
      state == WalletBackupState.active ? null : 'WALLET_BACKUP_REQUIRED';
}

/// Fail-Closed `OQ-EXP-04` Web Companion Session Boundary (`0` `IndexedDB` / `localStorage` seeds).
class WebCompanionSecurityGuard {
  WebCompanionSecurityGuard({required this.isWebSurface});

  final bool isWebSurface;
  WebAuthMode _authMode = WebAuthMode.unauthenticatedGate;
  final Map<String, String> _ephemeralRamCache = <String, String>{};
  int _forbiddenBrowserStorageWriteAttempts = 0;

  WebAuthMode get authMode => _authMode;
  int get ephemeralRamEntries => _ephemeralRamCache.length;
  int get forbiddenBrowserStorageWriteAttempts => _forbiddenBrowserStorageWriteAttempts;

  /// On Web (`isWebSurface == true`), local seed generation is unconditionally forbidden (`OQ-008`).
  bool canCreateLocalWalletSeed() => !isWebSurface;

  /// Fails closed if any code path attempts to persist secrets to browser storage.
  void assertNoBrowserSeedPersistence() {
    if (isWebSurface) {
      _forbiddenBrowserStorageWriteAttempts++;
      throw StateError('KEYSTORE_UNAVAILABLE: browser IndexedDB/localStorage seed custody is forbidden');
    }
  }

  /// Pair via `NIP-46` (`NIP-44` only; rejects `NIP-04` fail-closed).
  void pairViaNip46({required String encryptionScheme}) {
    if (encryptionScheme.toLowerCase() != 'nip44' &&
        encryptionScheme.toLowerCase() != 'nip44_v2') {
      throw StateError('RELAY_NIP04_FORBIDDEN: NIP-46 pairing requires NIP-44');
    }
    _authMode = WebAuthMode.nip46MobileCompanion;
  }

  /// Connect existing `NIP-07` extension without fallback seed generation.
  void connectNip07({required bool extensionPresent}) {
    if (!extensionPresent) {
      _authMode = WebAuthMode.unauthenticatedGate;
      return;
    }
    _authMode = WebAuthMode.nip07BrowserExtension;
  }

  /// Stores sensitive DM/cohort/homework view data strictly in volatile RAM (never disk/IndexedDB).
  void putVolatileSessionData(String key, String value) {
    if (_authMode == WebAuthMode.unauthenticatedGate && isWebSurface) {
      throw StateError('RELAY_MEMBERSHIP_DENIED');
    }
    _ephemeralRamCache[key] = value;
  }

  /// Triggered on `Lock & Wipe Web Session`, 300s inactivity auto-lock, sign-out, or tab unload.
  void lockAndWipeWebSession() {
    _ephemeralRamCache.clear();
    _authMode = WebAuthMode.unauthenticatedGate;
  }
}

/// Evaluates fiat exchange-rate freshness bands matching `crates/core-protocol-engine`.
RateFreshnessBand classifyRateFreshness({
  required int fetchedAtUnix,
  required int nowUnix,
}) {
  final int age = nowUnix - fetchedAtUnix;
  if (age <= 3600) return RateFreshnessBand.fresh;
  if (age <= 86400) return RateFreshnessBand.staleAmberWarn;
  return RateFreshnessBand.suppressedSatsOnly24h;
}

/// Non-truncated 4-character LTR chunk formatter for Bitcoin L1 addresses (`SEC-EXP-05`).
String formatChunkedL1Address(String address) {
  final String trimmed = address.trim();
  final StringBuffer out = StringBuffer();
  for (int i = 0; i < trimmed.length; i += 4) {
    if (i > 0) out.write(' ');
    final int end = (i + 4 < trimmed.length) ? i + 4 : trimmed.length;
    out.write(trimmed.substring(i, end));
  }
  return out.toString();
}
