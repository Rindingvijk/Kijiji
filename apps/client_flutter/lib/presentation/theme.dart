/// Tier-3 Canonical Master-Shell v2 Design System (`docs/design/DESIGN.md`).
///
/// Bitcoin Babies · Kimbo, Ruiru — Borderless Surface Grammar (Option A):
/// ZERO hard black borders on cards, tiles, or floating dock.
/// Preserves backward-compatible `SovereignTokens` aliases for Slice 0 references.

import 'package:material_ui/material_ui.dart';

class BitcoinBabiesTokens {
  const BitcoinBabiesTokens._();

  // Master-Shell v2 Canonical Surface & Ink Palette
  static const Color surfaceEspresso = Color(0xFF1E1512);
  static const Color surfaceEspressoElevated = Color(0xFF33251F);
  static const Color surfacePaper = Color(0xFFF7F1E8);
  static const Color surfaceCardWhite = Color(0xFFFFFFFF);
  static const Color surfaceSunGold = Color(0xFFF9C53D);
  static const Color surfaceEditorialTint = Color(0xFFFDFBF7);
  static const Color surfaceCappuccino = Color(0xFFE2D2BE);
  static const Color accentBitcoin = Color(0xFFF7931A);
  static const Color statusPositive = Color(0xFF0F9F8F);
  static const Color statusPositiveTint = Color(0xFFEEFBF9);
  static const Color statusDanger = Color(0xFFC62828);
  static const Color statusDangerTint = Color(0xFFFDECEC);
  static const Color statusCaution = Color(0xFFB45309);
  static const Color statusCautionTint = Color(0xFFFFF6E5);
  static const Color statusPaidCelebration = Color(0xFF15803D);
  static const Color statusPaidCelebrationSub = Color(0xFFDCFCE7);
  static const Color hairlineWarm = Color(0xFFEDE4D7);

  // Typography & Icon Inks (WCAG 2.1 AA high-contrast pairs)
  static const Color inkPrimary = Color(0xFF1E1512);
  static const Color inkSecondary = Color(0xFF5D4B43);
  static const Color inkMuted = Color(0xFF7D6B62);
  static const Color inkOnEspresso = Color(0xFFF7F1E8);
  static const Color inkOnEspressoMuted = Color(0xFFCBBBAE);
  static const Color dockIconInactive = Color(0xFF261A16);

  // surface.qrQuietZone: ALWAYS high-contrast dark modules on solid light background
  static const Color qrQuietZoneBackground = Color(0xFFFFFFFF);
  static const Color qrQuietZoneModules = Color(0xFF1E1512);

  // Geometry & Borderless Warm Elevation
  static const double cardRadius = 22.0;
  static const double sheetTopRadius = 28.0;

  static const List<BoxShadow> cardShadow = <BoxShadow>[
    BoxShadow(
      color: Color(0x0D1E1512),
      blurRadius: 10,
      offset: Offset(0, 2),
    ),
  ];

  static const List<BoxShadow> dockShadow = <BoxShadow>[
    BoxShadow(
      color: Color(0x241E1512),
      blurRadius: 24,
      offset: Offset(0, 8),
    ),
  ];

  static const List<BoxShadow> medallionShadow = <BoxShadow>[
    BoxShadow(
      color: Color(0x361E1512),
      blurRadius: 12,
      offset: Offset(0, 4),
    ),
  ];

  static const List<FontFeature> tabularFigures = <FontFeature>[
    FontFeature.tabularFigures(),
  ];
}

/// Backward-compatible alias table retained from Slice 0 Walking Skeleton.
class SovereignTokens {
  const SovereignTokens._();

  static const Color canvasDark = BitcoinBabiesTokens.surfaceEspresso;
  static const Color surfaceCard = BitcoinBabiesTokens.surfaceCardWhite;
  static const Color surfaceHigh = BitcoinBabiesTokens.surfaceEspressoElevated;
  static const Color borderWarm = BitcoinBabiesTokens.surfaceCappuccino;

  static const Color bitcoinOrange = BitcoinBabiesTokens.accentBitcoin;
  static const Color onBitcoinOrange = BitcoinBabiesTokens.surfaceEspresso;
  static const Color trustTeal = BitcoinBabiesTokens.statusPositive;
  static const Color onTrustTeal = Color(0xFFFFFFFF);
  static const Color amberCaution = BitcoinBabiesTokens.statusCaution;
  static const Color dangerRed = BitcoinBabiesTokens.statusDanger;
  static const Color textPrimary = BitcoinBabiesTokens.inkPrimary;
  static const Color textSecondary = BitcoinBabiesTokens.inkSecondary;

  static const Color qrQuietZoneBackground =
      BitcoinBabiesTokens.qrQuietZoneBackground;
  static const Color qrQuietZoneModules =
      BitcoinBabiesTokens.qrQuietZoneModules;
}

ThemeData buildBitcoinBabiesTheme() {
  return ThemeData(
    useMaterial3: true,
    brightness: Brightness.light,
    scaffoldBackgroundColor: BitcoinBabiesTokens.surfacePaper,
    colorScheme: const ColorScheme.light(
      primary: BitcoinBabiesTokens.accentBitcoin,
      onPrimary: BitcoinBabiesTokens.surfaceEspresso,
      secondary: BitcoinBabiesTokens.statusPositive,
      onSecondary: Color(0xFFFFFFFF),
      surface: BitcoinBabiesTokens.surfaceCardWhite,
      onSurface: BitcoinBabiesTokens.inkPrimary,
      error: BitcoinBabiesTokens.statusDanger,
      onError: Color(0xFFFFFFFF),
    ),
    cardTheme: CardThemeData(
      color: BitcoinBabiesTokens.surfaceCardWhite,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(BitcoinBabiesTokens.cardRadius),
      ),
    ),
    dividerTheme: const DividerThemeData(
      color: BitcoinBabiesTokens.hairlineWarm,
      thickness: 1,
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        backgroundColor: BitcoinBabiesTokens.surfaceEspresso,
        foregroundColor: const Color(0xFFFFFFFF),
        shape: const StadiumBorder(),
        minimumSize: const Size(44, 44),
        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 10),
        textStyle: const TextStyle(
          fontWeight: FontWeight.w700,
          fontSize: 13,
        ),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: BitcoinBabiesTokens.surfaceEspresso,
        side: const BorderSide(color: BitcoinBabiesTokens.surfaceCappuccino),
        shape: const StadiumBorder(),
        minimumSize: const Size(44, 44),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
        textStyle: const TextStyle(
          fontWeight: FontWeight.w700,
          fontSize: 13,
        ),
      ),
    ),
  );
}

/// Backward-compatible theme entrypoint mapped to Master-Shell v2 light-warm theme.
ThemeData buildSovereignDarkTheme() => buildBitcoinBabiesTheme();
