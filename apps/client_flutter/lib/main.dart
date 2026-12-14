import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:material_ui/material_ui.dart';

import 'application/app_runtime_facade.dart';
import 'presentation/app_shell.dart';
import 'presentation/screens/customer_pos_display_screen.dart';
import 'presentation/theme.dart';

/// Builds either the strictly read-only 2nd-screen Customer POS Display (when
/// launched on Web with `?pos_display=<token>`) or the main [SovereignCommunityApp].
Widget buildRootAppForUri(Uri baseUri, {required bool isWeb}) {
  if (isWeb && baseUri.queryParameters.containsKey('pos_display')) {
    final String posDisplayToken =
        (baseUri.queryParameters['pos_display'] ?? '').trim();
    final String? rawShop = baseUri.queryParameters['shop']?.trim();
    final String shopName =
        (rawShop != null && rawShop.isNotEmpty) ? rawShop : 'Community Shop';
    final int? initialSats =
        int.tryParse(baseUri.queryParameters['sats']?.trim() ?? '');
    final int? initialFiat =
        int.tryParse(baseUri.queryParameters['fiat']?.trim() ?? '');
    final String? rawCurrency = baseUri.queryParameters['currency']?.trim();
    final String currency =
        (rawCurrency != null && rawCurrency.isNotEmpty) ? rawCurrency : 'KES';
    final String? rawInv = baseUri.queryParameters['inv']?.trim();
    final String? initialInvoice =
        (rawInv != null && rawInv.isNotEmpty) ? rawInv : null;

    return MaterialApp(
      debugShowCheckedModeBanner: false,
      theme: buildBitcoinBabiesTheme(),
      home: CustomerPosDisplayScreen.readOnlyFromToken(
        displayToken: posDisplayToken,
        shopName: shopName,
        initialAmountSats: initialSats,
        initialFiatMajor: initialFiat,
        fiatCurrency: currency,
        initialInvoice: initialInvoice,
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
