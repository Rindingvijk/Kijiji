/// Tier-3 Semantic Design Tokens mapped directly from Google Stitch Batch 1
/// (`Sovereign Circular Economy Design System`, assets/2893029641586697352, WCAG 2.1 AA).

import 'package:material_ui/material_ui.dart';

class SovereignTokens {
  const SovereignTokens._();

  // Core Dark-Warm Canvas & Elevated Surfaces
  static const Color canvasDark = Color(0xFF1A120A);
  static const Color surfaceCard = Color(0xFF261C12);
  static const Color surfaceHigh = Color(0xFF322820);
  static const Color borderWarm = Color(0xFF554335);

  // High-Contrast Accents (WCAG 2.1 AA verified)
  static const Color bitcoinOrange = Color(0xFFF7931A);
  static const Color onBitcoinOrange = Color(0xFF1A120A);
  static const Color trustTeal = Color(0xFF2DD4BF);
  static const Color onTrustTeal = Color(0xFF00201C);
  static const Color amberCaution = Color(0xFFFBBF24);
  static const Color dangerRed = Color(0xFFFFB4AB);
  static const Color textPrimary = Color(0xFFF1DFD2);
  static const Color textSecondary = Color(0xFFDBC2AE);

  // surface.qrQuietZone: ALWAYS high-contrast dark modules on solid light background (even Dark Mode)
  static const Color qrQuietZoneBackground = Color(0xFFFFFFFF);
  static const Color qrQuietZoneModules = Color(0xFF140D06);
}

ThemeData buildSovereignDarkTheme() {
  return ThemeData(
    useMaterial3: true,
    brightness: Brightness.dark,
    scaffoldBackgroundColor: SovereignTokens.canvasDark,
    colorScheme: const ColorScheme.dark(
      surface: SovereignTokens.surfaceCard,
      primary: SovereignTokens.bitcoinOrange,
      onPrimary: SovereignTokens.onBitcoinOrange,
      secondary: SovereignTokens.trustTeal,
      onSecondary: SovereignTokens.onTrustTeal,
      error: SovereignTokens.dangerRed,
      onSurface: SovereignTokens.textPrimary,
    ),
    cardTheme: CardThemeData(
      color: SovereignTokens.surfaceCard,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: const BorderSide(color: SovereignTokens.borderWarm),
      ),
    ),
  );
}
