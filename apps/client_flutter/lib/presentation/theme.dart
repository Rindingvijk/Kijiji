/// Tier-3 Canonical Master-Shell v2 Design System (`docs/design/DESIGN.md`).
///
/// Kijiji — Borderless Surface Grammar (Option A):
/// ZERO hard black borders on cards, tiles, or floating dock.
/// Preserves backward-compatible `SovereignTokens` aliases for Slice 0 references.

import 'package:flutter/services.dart' show SystemUiOverlayStyle;
import 'package:material_ui/material_ui.dart';

class KijijiTokens {
  const KijijiTokens._();

  // Master-Shell v2 Canonical Surface & Ink Palette
  static const Color surfaceEspresso = Color(0xFF1E1512);
  static const Color surfaceEspressoElevated = Color(0xFF33251F);
  static const Color surfacePaper = Color(0xFFF7F1E8);
  static const Color surfaceCardWhite = Color(0xFFFFFFFF);
  static const Color brandMustard = Color(0xFFE5B22D);
  static const Color surfaceSunGold = Color(0xFFF9C53D);
  static const Color surfaceEditorialTint = Color(0xFFFDFBF7);
  static const Color surfaceCappuccino = Color(0xFFE2D2BE);
  static const Color accentBitcoin = Color(0xFFF7931A);
  static const Color accentBitcoinInk = Color(0xFFB45309);
  static const Color statusPositive = Color(0xFF0F9F8F);
  static const Color statusPositiveInk = Color(0xFF0A6E63);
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

  // Android 15 Edge-to-Edge System Bars (`statusBarIconBrightness` + Warm Paper nav bar)
  static const SystemUiOverlayStyle darkHeaderOverlayStyle =
      SystemUiOverlayStyle(
    statusBarColor: Colors.transparent,
    statusBarIconBrightness: Brightness.light,
    statusBarBrightness: Brightness.dark,
    systemNavigationBarColor: surfacePaper,
    systemNavigationBarIconBrightness: Brightness.dark,
    systemNavigationBarContrastEnforced: false,
  );

  static const SystemUiOverlayStyle lightSurfaceOverlayStyle =
      SystemUiOverlayStyle(
    statusBarColor: Colors.transparent,
    statusBarIconBrightness: Brightness.dark,
    statusBarBrightness: Brightness.light,
    systemNavigationBarColor: surfacePaper,
    systemNavigationBarIconBrightness: Brightness.dark,
    systemNavigationBarContrastEnforced: false,
  );
}

/// Backward-compatible alias table retained from Slice 0 Walking Skeleton.
class SovereignTokens {
  const SovereignTokens._();

  static const Color canvasDark = KijijiTokens.surfaceEspresso;
  static const Color surfaceCard = KijijiTokens.surfaceCardWhite;
  static const Color surfaceHigh = KijijiTokens.surfaceEspressoElevated;
  static const Color borderWarm = KijijiTokens.surfaceCappuccino;

  static const Color bitcoinOrange = KijijiTokens.accentBitcoin;
  static const Color onBitcoinOrange = KijijiTokens.surfaceEspresso;
  static const Color trustTeal = KijijiTokens.statusPositive;
  static const Color onTrustTeal = Color(0xFFFFFFFF);
  static const Color amberCaution = KijijiTokens.statusCaution;
  static const Color dangerRed = KijijiTokens.statusDanger;
  static const Color textPrimary = KijijiTokens.inkPrimary;
  static const Color textSecondary = KijijiTokens.inkSecondary;

  static const Color qrQuietZoneBackground =
      KijijiTokens.qrQuietZoneBackground;
  static const Color qrQuietZoneModules =
      KijijiTokens.qrQuietZoneModules;
}

ThemeData buildKijijiTheme() {
  return ThemeData(
    useMaterial3: true,
    brightness: Brightness.light,
    scaffoldBackgroundColor: KijijiTokens.surfacePaper,
    appBarTheme: const AppBarTheme(
      systemOverlayStyle: KijijiTokens.darkHeaderOverlayStyle,
    ),
    colorScheme: const ColorScheme.light(
      primary: KijijiTokens.accentBitcoin,
      onPrimary: KijijiTokens.surfaceEspresso,
      secondary: KijijiTokens.statusPositive,
      onSecondary: Color(0xFFFFFFFF),
      surface: KijijiTokens.surfaceCardWhite,
      onSurface: KijijiTokens.inkPrimary,
      error: KijijiTokens.statusDanger,
      onError: Color(0xFFFFFFFF),
    ),
    textTheme: const TextTheme(
      headlineMedium: TextStyle(
        fontSize: 22,
        fontWeight: FontWeight.w800,
        height: 1.25,
        letterSpacing: -0.2,
        color: KijijiTokens.inkPrimary,
      ),
      titleLarge: TextStyle(
        fontSize: 18,
        fontWeight: FontWeight.w800,
        height: 1.25,
        color: KijijiTokens.inkPrimary,
      ),
      titleMedium: TextStyle(
        fontSize: 15,
        fontWeight: FontWeight.w800,
        height: 1.3,
        color: KijijiTokens.inkPrimary,
      ),
      bodyLarge: TextStyle(
        fontSize: 15,
        fontWeight: FontWeight.w500,
        height: 1.45,
        color: KijijiTokens.inkPrimary,
      ),
      bodyMedium: TextStyle(
        fontSize: 13.5,
        fontWeight: FontWeight.w500,
        height: 1.42,
        color: KijijiTokens.inkSecondary,
      ),
      bodySmall: TextStyle(
        fontSize: 12,
        fontWeight: FontWeight.w500,
        height: 1.35,
        color: KijijiTokens.inkMuted,
      ),
      labelLarge: TextStyle(
        fontSize: 13.5,
        fontWeight: FontWeight.w700,
        height: 1.25,
        color: KijijiTokens.inkPrimary,
      ),
      labelSmall: TextStyle(
        fontSize: 11,
        fontWeight: FontWeight.w700,
        height: 1.25,
        letterSpacing: 0.4,
        color: KijijiTokens.inkMuted,
      ),
    ),
    cardTheme: CardThemeData(
      color: KijijiTokens.surfaceCardWhite,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
      ),
    ),
    dividerTheme: const DividerThemeData(
      color: KijijiTokens.hairlineWarm,
      thickness: 1,
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        backgroundColor: KijijiTokens.surfaceEspresso,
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
        foregroundColor: KijijiTokens.surfaceEspresso,
        side: const BorderSide(color: KijijiTokens.surfaceCappuccino),
        shape: const StadiumBorder(),
        minimumSize: const Size(44, 44),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
        textStyle: const TextStyle(
          fontWeight: FontWeight.w700,
          fontSize: 13,
        ),
      ),
    ),
    chipTheme: const ChipThemeData(
      selectedColor: KijijiTokens.surfaceSunGold,
      backgroundColor: KijijiTokens.surfacePaper,
      disabledColor: KijijiTokens.surfaceCappuccino,
      checkmarkColor: KijijiTokens.surfaceEspresso,
      deleteIconColor: KijijiTokens.inkPrimary,
      side: BorderSide.none,
      shape: StadiumBorder(),
      labelStyle: TextStyle(
        color: KijijiTokens.inkPrimary,
        fontWeight: FontWeight.w600,
        fontSize: 12.5,
      ),
      secondaryLabelStyle: TextStyle(
        color: KijijiTokens.inkPrimary,
        fontWeight: FontWeight.w700,
        fontSize: 12.5,
      ),
    ),
    switchTheme: SwitchThemeData(
      trackOutlineColor: const WidgetStatePropertyAll<Color>(Colors.transparent),
      trackOutlineWidth: const WidgetStatePropertyAll<double>(0),
      trackColor: WidgetStateProperty.resolveWith<Color>(
        (Set<WidgetState> states) => states.contains(WidgetState.selected)
            ? KijijiTokens.accentBitcoin
            : KijijiTokens.surfaceCappuccino,
      ),
      thumbColor: const WidgetStatePropertyAll<Color>(
        KijijiTokens.surfaceCardWhite,
      ),
    ),
  );
}

/// Backward-compatible theme entrypoint mapped to Master-Shell v2 light-warm theme.
ThemeData buildSovereignDarkTheme() => buildKijijiTheme();
