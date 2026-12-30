/// Shared 3-State Non-Color-Dependent Wallet Network Badge (`ADR-0006` §18.3 #4, `DC-FC3-01`).
///
/// Renders unmistakable icon + contrast-verified surface + non-truncating text
/// (`maxLines: 2, softWrap: true`) across `WalletTabBody` AND all Send/Receive/Zap sheets:
/// - `offline_pilot_preview`: `StiftIconId.cloudOff` on `surfaceCappuccino` (`#E2D2BE`) + `inkPrimary` (`#1E1512`)
/// - `live_spark_regtest`: `StiftIconId.warning` on `surfaceSunGold` (`#F9C53D`) + `surfaceEspresso` (`#1E1512`)
/// - `live_spark_mainnet`: `StiftIconId.verified` on `statusPositiveTint` (`#EEFBF9`) + `statusPositiveInk` (`#0A6E63`, 5.79:1 AA)
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `lib/core/security/`, or `Icons.*`.

import 'package:material_ui/material_ui.dart';

import '../../l10n/app_strings.dart';
import '../theme.dart';
import 'stift_icon.dart';

class SparkNetworkBadge extends StatelessWidget {
  const SparkNetworkBadge({
    super.key,
    required this.walletBackendMode,
    required this.language,
    this.compact = false,
  });

  final String walletBackendMode;
  final AppLanguage language;
  final bool compact;

  /// Returns `true` strictly for non-mainnet modes (`live_spark_regtest` and
  /// `offline_pilot_preview`), keeping Mainnet UI uncluttered while preserving
  /// unmistakable regtest/offline safety warnings (`Sprint M` M3 / `A-P0-7`).
  static bool shouldDisplay(String walletBackendMode) =>
      walletBackendMode.trim().toLowerCase() != 'live_spark_mainnet';

  static ({
    StiftIconId icon,
    Color background,
    Color foreground,
    String labelKey,
    String semanticsKey,
  }) resolveSpec(String walletBackendMode) {
    switch (walletBackendMode.trim().toLowerCase()) {
      case 'live_spark_mainnet':
        return (
          icon: StiftIconId.verified,
          background: KijijiTokens.statusPositiveTint,
          foreground: KijijiTokens.statusPositiveInk,
          labelKey: 'mainnet_wallet_badge',
          semanticsKey: 'mainnet_wallet_badge_semantics',
        );
      case 'live_spark_regtest':
        return (
          icon: StiftIconId.warning,
          background: KijijiTokens.surfaceSunGold,
          foreground: KijijiTokens.surfaceEspresso,
          labelKey: 'testnet_wallet_badge',
          semanticsKey: 'testnet_wallet_badge_semantics',
        );
      case 'offline_pilot_preview':
      default:
        return (
          icon: StiftIconId.cloudOff,
          background: KijijiTokens.surfaceCappuccino,
          foreground: KijijiTokens.inkPrimary,
          labelKey: 'preview_wallet_badge',
          semanticsKey: 'preview_wallet_badge_semantics',
        );
    }
  }

  @override
  Widget build(BuildContext context) {
    final ({
      StiftIconId icon,
      Color background,
      Color foreground,
      String labelKey,
      String semanticsKey,
    }) spec = resolveSpec(walletBackendMode);
    final String label = AppStrings.t(language, spec.labelKey);
    final String semanticLabel = AppStrings.t(language, spec.semanticsKey);

    return Semantics(
      container: true,
      label: semanticLabel,
      child: Container(
        padding: EdgeInsets.symmetric(
          horizontal: compact ? 10 : 12,
          vertical: compact ? 5 : 7,
        ),
        decoration: BoxDecoration(
          color: spec.background,
          borderRadius: BorderRadius.circular(18),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.center,
          children: <Widget>[
            KijijiStiftIcon(
              spec.icon,
              size: compact ? 13 : 15,
              color: spec.foreground,
            ),
            const SizedBox(width: 6),
            Flexible(
              child: Text(
                label,
                maxLines: 2,
                softWrap: true,
                style: TextStyle(
                  fontSize: compact ? 11.5 : 12,
                  height: 1.25,
                  fontWeight: FontWeight.w800,
                  color: spec.foreground,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
