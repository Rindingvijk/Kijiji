/// Tier-2 Safe External HTTPS Link Launcher (`org.kijiji.community/external_links`).
///
/// Enforces strict fail-closed `https://` public-FQDN validation in pure Dart
/// (parity with Android `ExternalLinkBridge.kt`) before invoking the native
/// MethodChannel, with an optional deterministic [testLauncherOverride] seam.
///
/// Strictly Tier-2: zero `dart:ffi`, zero `dart:io`, zero third-party packages.

import 'package:flutter/services.dart'
    show MethodChannel, MissingPluginException, PlatformException;

import 'app_runtime_facade.dart' show AppRuntimeFacade;

/// Signature for deterministic offline test overrides of [ExternalLinkLauncher.openHttpsUrl].
typedef ExternalHttpsUrlLauncherOverride = Future<bool> Function(
  String sanitizedUrl,
);

/// Fail-closed external HTTPS URL validator and native Android browser bridge.
class ExternalLinkLauncher {
  const ExternalLinkLauncher._();

  static const MethodChannel _channel =
      MethodChannel('org.kijiji.community/external_links');

  static const int maxUrlLength = 2048;

  static final RegExp _forbiddenChars = RegExp(
    r'''[\s\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\u061C\uFEFF<>\\"']''',
  );

  static final RegExp _ipv4Pattern = RegExp(r'^[0-9]{1,3}(\.[0-9]{1,3}){3}$');

  static const Set<String> _extraPrivateSuffixes = <String>{
    '.localdomain',
    '.i2p',
  };

  /// Optional test hook invoked ONLY with an already-validated `https://` URL.
  static ExternalHttpsUrlLauncherOverride? testLauncherOverride;

  /// Fail-closed validator accepting ONLY `https://` URLs with a valid public FQDN.
  ///
  /// Rejects `http://`, `file://`, `content://`, `intent:`, `javascript:`, `tel:`,
  /// `sms:`, `data:`, `blob:`, `vbscript:`, userinfo (`@`), explicit ports other
  /// than `443`, IPv4/IPv6 literals, `localhost`/private suffixes, punycode,
  /// control/whitespace/BiDi characters, backslashes, quotes, and URLs `> 2048` chars.
  static String? sanitizeExternalHttpsUrl(
    String? raw, {
    Set<String> blockedHosts = const <String>{},
  }) {
    if (raw == null) return null;
    final String trimmed = raw.trim();
    if (trimmed.isEmpty || trimmed.length > maxUrlLength) {
      return null;
    }
    if (_forbiddenChars.hasMatch(trimmed)) {
      return null;
    }
    final String lower = trimmed.toLowerCase();
    if (!lower.startsWith('https://')) {
      return null;
    }

    final String afterScheme = trimmed.substring('https://'.length);
    final int pathSep = afterScheme.indexOf(RegExp(r'[/?#]'));
    final String rawAuthority =
        pathSep >= 0 ? afterScheme.substring(0, pathSep) : afterScheme;
    if (rawAuthority.isEmpty ||
        rawAuthority.contains('@') ||
        rawAuthority.contains('[') ||
        rawAuthority.contains(']') ||
        rawAuthority.contains('%')) {
      return null;
    }

    final Uri? uri = Uri.tryParse(trimmed);
    if (uri == null ||
        uri.scheme.toLowerCase() != 'https' ||
        !uri.hasAuthority ||
        uri.userInfo.isNotEmpty ||
        (uri.hasPort && uri.port != 443)) {
      return null;
    }

    final String host = uri.host.toLowerCase();
    if (host.isEmpty ||
        _ipv4Pattern.hasMatch(host) ||
        host.contains(':') ||
        !AppRuntimeFacade.isValidPublicFqdn(host)) {
      return null;
    }
    for (final String suffix in _extraPrivateSuffixes) {
      if (host.endsWith(suffix)) {
        return null;
      }
    }
    if (blockedHosts.isNotEmpty) {
      for (final String blocked in blockedHosts) {
        if (blocked.trim().toLowerCase() == host) {
          return null;
        }
      }
    }

    final String rawAuthorityLower = rawAuthority.toLowerCase();
    if (rawAuthorityLower != host && rawAuthorityLower != '$host:443') {
      return null;
    }

    final String suffix = pathSep >= 0 ? afterScheme.substring(pathSep) : '';
    return 'https://$host$suffix';
  }

  /// Validates [rawUrl] fail-closed and launches it via the native external-link bridge.
  ///
  /// Returns `true` if handed off to a browser/viewer, or `false` if rejected or unavailable.
  static Future<bool> openHttpsUrl(
    String rawUrl, {
    Set<String> blockedHosts = const <String>{},
  }) async {
    final String? sanitized = sanitizeExternalHttpsUrl(
      rawUrl,
      blockedHosts: blockedHosts,
    );
    if (sanitized == null) {
      return false;
    }
    final ExternalHttpsUrlLauncherOverride? override = testLauncherOverride;
    if (override != null) {
      return override(sanitized);
    }
    try {
      final bool? opened = await _channel.invokeMethod<bool>(
        'openHttpsUrl',
        <String, Object>{'url': sanitized},
      );
      return opened == true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    } catch (_) {
      return false;
    }
  }
}
