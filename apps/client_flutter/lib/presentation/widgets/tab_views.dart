/// Backward-compatible barrel re-exporting all 7 modular Master-Shell v2 tab bodies
/// (`lib/presentation/tabs/**`) and `EspressoActionPill` (`CR-P4S3-09`).
///
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.

export '../tabs/classroom_tab.dart';
export '../tabs/home_tab.dart';
export '../tabs/market_tab.dart';
export '../tabs/settings_tab.dart';
export '../tabs/townsquare_tab.dart';
export '../tabs/wallet_tab.dart';
export '../tabs/workshop_tab.dart';
export 'master_chrome.dart' show EspressoActionPill;
