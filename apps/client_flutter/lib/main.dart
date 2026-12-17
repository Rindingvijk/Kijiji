import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:material_ui/material_ui.dart';

import 'application/app_runtime_facade.dart';
import 'presentation/app_shell.dart';
import 'presentation/screens/customer_pos_display_screen.dart';
import 'presentation/theme.dart';

/// Builds either the strictly read-only 2nd-screen Customer POS Display (when
/// launched on Web with `?pos_display=pos_<32hex>`) or the main [SovereignCommunityApp].
///
/// Security invariant (`SEC-P4S6-SPEC-05`): parses ONLY `pos_display` token and
/// unconditionally ignores legacy `inv`, `sats`, `fiat`, `currency`, `shop`, or `memo`
/// URL query parameters so crafted links can never inject an invoice or amount.
Widget buildRootAppForUri(
  Uri baseUri, {
  required bool isWeb,
  PosDisplaySessionClient? posSessionClient,
}) {
  if (isWeb && baseUri.queryParameters.containsKey('pos_display')) {
    final String posDisplayToken =
        (baseUri.queryParameters['pos_display'] ?? '').trim();

    return MaterialApp(
      title: 'Kijiji',
      debugShowCheckedModeBanner: false,
      theme: buildKijijiTheme(),
      home: CustomerPosDisplayScreen.readOnlyFromToken(
        displayToken: posDisplayToken,
        sessionClient: posSessionClient,
      ),
    );
  }

  return SovereignCommunityApp(
    facade: FakeAppRuntimeFacade(isWebSurface: isWeb),
  );
}

void main() {
  runApp(buildRootAppForUri(Uri.base, isWeb: kIsWeb));
}
