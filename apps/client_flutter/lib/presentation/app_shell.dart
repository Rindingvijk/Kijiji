/// Tier-3 Master-Shell v2 App Shell (`docs/design/DESIGN.md` v2):
/// Uniform Adaptive Deep Espresso Header (`#1E1512`) curving into Warm Paper (`#F7F1E8`),
/// 7-Tab Outlined Floating Cappuccino Dock (`#E2D2BE`), Desktop Sidebar, Notifications Screen,
/// & `OQ-EXP-04` Fail-Closed Web Companion Gate.
///
/// Strictly Tier 3 (`CR-S0-02` / `DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.
/// Routes 100% of domain, wallet, backup, and Web Companion operations through `AppRuntimeFacade`.

import 'package:cupertino_ui/cupertino_ui.dart'
    show GlobalCupertinoLocalizations;
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:material_ui/material_ui.dart';

import '../application/app_runtime_facade.dart';
import '../l10n/app_strings.dart';
import 'screens/classroom_lesson_sheet.dart';
import 'screens/communities_relays_sheet.dart';
import 'screens/compose_sheets.dart';
import 'screens/merchant_pos_sheet.dart';
import 'screens/notifications_screen.dart';
import 'screens/private_dms_sheet.dart';
import 'screens/profiles_settings_sheet.dart';
import 'screens/public_profile_sheet.dart';
import 'screens/report_content_sheet.dart';
import 'screens/sovereign_backup_sheet.dart';
import 'screens/wallet_contacts_sheet.dart';
import 'theme.dart';
import 'widgets/empty_state_sticker.dart';
import 'widgets/master_chrome.dart';
import 'widgets/tab_views.dart';

class SovereignCommunityApp extends StatefulWidget {
  const SovereignCommunityApp({
    super.key,
    required this.facade,
    this.initialLanguage = AppLanguage.en,
    this.initialViewState = ViewState.normal,
    this.initialConnectivity = ConnectivityState.online,
  });

  final AppRuntimeFacade facade;
  final AppLanguage initialLanguage;
  final ViewState initialViewState;
  final ConnectivityState initialConnectivity;

  @override
  State<SovereignCommunityApp> createState() => _SovereignCommunityAppState();
}

class _SovereignCommunityAppState extends State<SovereignCommunityApp> {
  late AppLanguage _language = widget.initialLanguage;
  AppTab _activeTab = AppTab.home;
  TownsquareScope _townsquareScope = TownsquareScope.community;
  TownsquareFilter _townsquareFilter = TownsquareFilter.all;
  MarketSection _marketSection = MarketSection.products;
  String _marketQuery = '';
  bool _hideBalance = false;
  bool _showDockLabels = false;
  String? _workshopPlainTextAnswer;
  WalletOperationResult? _lastWalletOperation;
  final Set<String> _savedPostIds = <String>{};
  final Set<String> _rsvpEventIds = <String>{};
  final TextEditingController _marketSearchController = TextEditingController();

  @override
  void dispose() {
    _marketSearchController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      theme: buildBitcoinBabiesTheme(),
      locale: _language.locale,
      supportedLocales: AppLanguage.values
          .map((AppLanguage l) => l.locale)
          .toList(),
      localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      home: Builder(
        builder: (BuildContext innerContext) {
          return Directionality(
            key: const Key('app_root_directionality'),
            textDirection: _language.textDirection,
            child: _buildRootShell(innerContext),
          );
        },
      ),
    );
  }

  Widget _buildRootShell(BuildContext context) {
    // OQ-EXP-04: First-time unauthenticated Web users land on fail-closed Web Companion Gate
    if (widget.facade.isWebSurface &&
        widget.facade.webAuthMode == WebAuthMode.unauthenticatedGate) {
      return _buildWebOnboardingGate();
    }

    final HomeSnapshot snapshot = widget.facade.loadHomeSnapshot();

    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final bool isDesktop = constraints.maxWidth >= 900;
        final bool showFab = widget.initialViewState == ViewState.normal &&
            (_activeTab == AppTab.market || _activeTab == AppTab.townsquare);

        final Widget mainColumn = ColoredBox(
          color: BitcoinBabiesTokens.surfaceEspresso,
          child: Column(
            children: <Widget>[
              EspressoMasterHeader(
                activeTab: _activeTab,
                snapshot: snapshot,
                language: _language,
                isWebSurface: widget.facade.isWebSurface,
                onLanguageSelected: (AppLanguage lang) =>
                    setState(() => _language = lang),
                onNotificationsPressed: () =>
                    _openNotificationsScreen(context, snapshot),
                onLockAndWipeWebSession: widget.facade.isWebSurface
                    ? () {
                        setState(() {
                          widget.facade.lockAndWipeWebSession();
                        });
                      }
                    : null,
                adaptiveContent: _buildAdaptiveHeaderContent(context, snapshot),
              ),
              Expanded(
                child: ClipRRect(
                  borderRadius: const BorderRadius.vertical(
                    top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius),
                  ),
                  child: ColoredBox(
                    color: BitcoinBabiesTokens.surfacePaper,
                    child: _buildBodyContent(context, snapshot),
                  ),
                ),
              ),
            ],
          ),
        );

        return Scaffold(
          backgroundColor: BitcoinBabiesTokens.surfacePaper,
          extendBody: !isDesktop,
          body: isDesktop
              ? Row(
                  children: <Widget>[
                    DesktopMasterSidebar(
                      activeTab: _activeTab,
                      language: _language,
                      communityShortName: snapshot.communityShortName,
                      onSelectTab: (AppTab tab) =>
                          setState(() => _activeTab = tab),
                    ),
                    Expanded(child: mainColumn),
                  ],
                )
              : mainColumn,
          floatingActionButton: showFab
              ? FloatingActionButton(
                  key: const Key('primary_add_fab'),
                  backgroundColor: BitcoinBabiesTokens.accentBitcoin,
                  foregroundColor: BitcoinBabiesTokens.surfaceEspresso,
                  elevation: 4,
                  shape: const CircleBorder(),
                  tooltip: _activeTab == AppTab.market
                      ? 'Add Product or Discount'
                      : 'New Note',
                  onPressed: () {
                    if (_activeTab == AppTab.market) {
                      _openMarketAddProductSheet(context);
                    } else if (_activeTab == AppTab.townsquare) {
                      _openTownsquareComposeSheet(context, snapshot);
                    }
                  },
                  child: const Icon(Icons.add, size: 26),
                )
              : null,
          bottomNavigationBar: isDesktop
              ? null
              : FloatingCappuccinoDock(
                  activeTab: _activeTab,
                  language: _language,
                  showLabels: _showDockLabels,
                  onSelectTab: (AppTab tab) => setState(() => _activeTab = tab),
                ),
        );
      },
    );
  }

  void _openNotificationsScreen(BuildContext context, HomeSnapshot snapshot) {
    final Future<void> navFuture = Navigator.of(context).push<void>(
      MaterialPageRoute<void>(
        builder: (BuildContext routeContext) => NotificationsScreen(
          language: _language,
          communityShortName: snapshot.communityShortName,
          onExploreTownsquare: () {
            setState(() {
              _activeTab = AppTab.townsquare;
            });
          },
        ),
      ),
    );
    navFuture.ignore();
  }

  /// Builds the exact adaptive Deep Espresso (`#1E1512`) header body per tab (`DESIGN.md` v2 §1.A).
  Widget? _buildAdaptiveHeaderContent(
    BuildContext context,
    HomeSnapshot snapshot,
  ) {
    switch (_activeTab) {
      case AppTab.home:
        return _buildHomeHeaderContent(context, snapshot);
      case AppTab.market:
        return _buildMarketHeaderContent();
      case AppTab.classroom:
        return _buildClassroomHeaderContent(snapshot);
      case AppTab.townsquare:
        return _buildTownsquareHeaderContent(snapshot);
      case AppTab.workshop:
        return _buildWorkshopHeaderContent();
      case AppTab.wallet:
        return _buildWalletHeaderContent(context, snapshot);
      case AppTab.settings:
        return _buildSettingsHeaderContent(snapshot);
    }
  }

  Widget _buildHomeHeaderContent(BuildContext context, HomeSnapshot snapshot) {
    final bool locked = !snapshot.isWalletUnlocked;
    final int? balanceFiat = snapshot.balanceFiatMajor;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Row(
          crossAxisAlignment: CrossAxisAlignment.center,
          children: <Widget>[
            Expanded(
              child: locked
                  ? Material(
                      color: BitcoinBabiesTokens.surfaceEspressoElevated,
                      borderRadius: BorderRadius.circular(14),
                      child: InkWell(
                        key: const Key('wallet_locked_a2_banner'),
                        onTap: () => _openSovereignBackupSheet(context, snapshot),
                        borderRadius: BorderRadius.circular(14),
                        child: Padding(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 10,
                          ),
                          child: Row(
                            children: <Widget>[
                              const Icon(
                                Icons.lock_outline,
                                size: 18,
                                color: BitcoinBabiesTokens.accentBitcoin,
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  AppStrings.tabLabel(_language, 'wallet_locked'),
                                  style: const TextStyle(
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w700,
                                    color: BitcoinBabiesTokens.inkOnEspresso,
                                  ),
                                ),
                              ),
                              const Icon(
                                Icons.chevron_right,
                                size: 18,
                                color: BitcoinBabiesTokens.inkOnEspressoMuted,
                              ),
                            ],
                          ),
                        ),
                      ),
                    )
                  : Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Directionality(
                          textDirection: TextDirection.ltr,
                          child: Text(
                            _hideBalance
                                ? '•••••• sats'
                                : '${formatGroupedInt(snapshot.balanceSats)} sats',
                            key: const Key('wallet_balance_ltr'),
                            style: const TextStyle(
                              fontSize: 26,
                              fontWeight: FontWeight.w800,
                              color: Color(0xFFFFFFFF),
                              letterSpacing: -0.4,
                              fontFeatures: BitcoinBabiesTokens.tabularFigures,
                            ),
                          ),
                        ),
                        if (balanceFiat != null)
                          Directionality(
                            textDirection: TextDirection.ltr,
                            child: Text(
                              _hideBalance
                                  ? '≈ ••••• ${snapshot.fiatCurrency}'
                                  : '≈ ${formatGroupedInt(balanceFiat)} ${snapshot.fiatCurrency}',
                              style: const TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w600,
                                color: BitcoinBabiesTokens.inkOnEspressoMuted,
                                fontFeatures:
                                    BitcoinBabiesTokens.tabularFigures,
                              ),
                            ),
                          ),
                      ],
                    ),
            ),
            IconButton(
              key: const Key('hide_balance_toggle'),
              tooltip: 'Toggle Hide Balance',
              icon: Icon(
                _hideBalance
                    ? Icons.visibility_off_outlined
                    : Icons.visibility_outlined,
                color: BitcoinBabiesTokens.inkOnEspresso,
                size: 21,
              ),
              onPressed: () => setState(() => _hideBalance = !_hideBalance),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Row(
          children: <Widget>[
            Expanded(
              child: EspressoActionPill(
                key: const Key('home_header_send_btn'),
                icon: Icons.arrow_upward,
                label: 'Send',
                isPrimary: true,
                onPressed: () {
                  setState(() => _activeTab = AppTab.wallet);
                  _openSendSheet(context);
                },
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: EspressoActionPill(
                key: const Key('home_header_receive_btn'),
                icon: Icons.arrow_downward,
                label: 'Receive',
                onPressed: () {
                  setState(() => _activeTab = AppTab.wallet);
                  _openReceiveSheet(context);
                },
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildMarketHeaderContent() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Container(
          height: 42,
          padding: const EdgeInsets.symmetric(horizontal: 14),
          decoration: BoxDecoration(
            color: BitcoinBabiesTokens.surfaceEspressoElevated,
            borderRadius: BorderRadius.circular(999),
          ),
          child: Row(
            children: <Widget>[
              const Icon(
                Icons.search,
                size: 18,
                color: BitcoinBabiesTokens.inkOnEspressoMuted,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: TextField(
                  key: const Key('market_search_field'),
                  controller: _marketSearchController,
                  onChanged: (String v) => setState(() => _marketQuery = v),
                  style: const TextStyle(
                    fontSize: 13.5,
                    color: Color(0xFFFFFFFF),
                  ),
                  decoration: const InputDecoration(
                    hintText: 'Search Kimbo products & stalls…',
                    hintStyle: TextStyle(
                      fontSize: 13,
                      color: BitcoinBabiesTokens.inkOnEspressoMuted,
                    ),
                    border: InputBorder.none,
                    isDense: true,
                    contentPadding: EdgeInsets.zero,
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 10),
        Container(
          padding: const EdgeInsets.all(3),
          decoration: BoxDecoration(
            color: BitcoinBabiesTokens.surfaceEspressoElevated,
            borderRadius: BorderRadius.circular(999),
          ),
          child: Row(
            children: <Widget>[
              _buildDarkSegmentPill(
                key: const Key('market_section_products'),
                label: 'Products',
                selected: _marketSection == MarketSection.products,
                onTap: () =>
                    setState(() => _marketSection = MarketSection.products),
              ),
              _buildDarkSegmentPill(
                key: const Key('market_section_merchants'),
                label: 'Merchants',
                selected: _marketSection == MarketSection.merchants,
                onTap: () =>
                    setState(() => _marketSection = MarketSection.merchants),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildClassroomHeaderContent(HomeSnapshot snapshot) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          '${snapshot.communityShortName} · Nostr Lessons',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: const TextStyle(
            fontSize: 12.5,
            fontWeight: FontWeight.w600,
            color: BitcoinBabiesTokens.inkOnEspressoMuted,
          ),
        ),
        const SizedBox(height: 4),
        Text(
          '${snapshot.completedLessons} of ${snapshot.totalLessons} lessons completed · ${snapshot.classroomProgressPercent}%',
          key: const Key('classroom_progress_label'),
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: const TextStyle(
            fontSize: 12,
            fontWeight: FontWeight.w800,
            color: BitcoinBabiesTokens.accentBitcoin,
            fontFeatures: BitcoinBabiesTokens.tabularFigures,
          ),
        ),
        const SizedBox(height: 8),
        ClipRRect(
          borderRadius: BorderRadius.circular(999),
          child: LinearProgressIndicator(
            key: const Key('classroom_progress_bar'),
            minHeight: 8,
            value: snapshot.classroomProgress,
            backgroundColor: BitcoinBabiesTokens.surfaceEspressoElevated,
            valueColor: const AlwaysStoppedAnimation<Color>(
              BitcoinBabiesTokens.accentBitcoin,
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildTownsquareHeaderContent(HomeSnapshot snapshot) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Container(
          key: const Key('townsquare_scope_switcher'),
          padding: const EdgeInsets.all(3),
          decoration: BoxDecoration(
            color: BitcoinBabiesTokens.surfaceEspressoElevated,
            borderRadius: BorderRadius.circular(999),
          ),
          child: Row(
            children: <Widget>[
              _buildDarkSegmentPill(
                label: 'Community',
                selected: _townsquareScope == TownsquareScope.community,
                onTap: () => setState(
                  () => _townsquareScope = TownsquareScope.community,
                ),
              ),
              _buildDarkSegmentPill(
                label: 'International',
                selected: _townsquareScope == TownsquareScope.international,
                onTap: () => setState(
                  () => _townsquareScope = TownsquareScope.international,
                ),
              ),
              _buildDarkSegmentPill(
                label: 'DMs',
                selected: _townsquareScope == TownsquareScope.dms,
                onTap: () =>
                    setState(() => _townsquareScope = TownsquareScope.dms),
              ),
            ],
          ),
        ),
        const SizedBox(height: 10),
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: Row(
            children: TownsquareFilter.values.map((TownsquareFilter f) {
              final bool selected = _townsquareFilter == f;
              final String label = switch (f) {
                TownsquareFilter.all => 'All',
                TownsquareFilter.discounts => 'Discounts',
                TownsquareFilter.photos => 'Photos',
                TownsquareFilter.events => 'Events',
              };
              return Padding(
                padding: const EdgeInsetsDirectional.only(end: 8),
                child: Material(
                  color: selected
                      ? BitcoinBabiesTokens.accentBitcoin
                      : BitcoinBabiesTokens.surfaceEspressoElevated,
                  borderRadius: BorderRadius.circular(999),
                  child: InkWell(
                    key: Key('townsquare_filter_${f.name}'),
                    onTap: () => setState(() => _townsquareFilter = f),
                    borderRadius: BorderRadius.circular(999),
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 6,
                      ),
                      child: Text(
                        label,
                        maxLines: 1,
                        softWrap: false,
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w800,
                          color: selected
                              ? BitcoinBabiesTokens.surfaceEspresso
                              : BitcoinBabiesTokens.inkOnEspresso,
                        ),
                      ),
                    ),
                  ),
                ),
              );
            }).toList(),
          ),
        ),
      ],
    );
  }

  Widget _buildWorkshopHeaderContent() {
    const List<({String label, String answer})> quickPrompts =
        <({String label, String answer})>[
      (
        label: 'How do sats work?',
        answer:
            '100,000,000 sats equal 1 Bitcoin. In Kimbo, everyday groceries and bus fares are priced in small sats amounts paid instantly over Spark.',
      ),
      (
        label: 'Backup checklist',
        answer:
            'Write your 12 recovery words on paper in ink, store them away from moisture, and never type them into a website or screenshot them.',
      ),
      (
        label: 'Saturday market hours',
        answer:
            'Saturday Market meets at Kimbo Center starting at 10:00 with verified produce stalls, merchant onboarding, and offline audio sync.',
      ),
    ];

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Container(
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          decoration: BoxDecoration(
            color: BitcoinBabiesTokens.surfaceEspressoElevated,
            borderRadius: BorderRadius.circular(999),
          ),
          child: const Row(
            children: <Widget>[
              Icon(
                Icons.auto_awesome_outlined,
                size: 16,
                color: BitcoinBabiesTokens.accentBitcoin,
              ),
              SizedBox(width: 8),
              Expanded(
                child: Text(
                  'Community AI Helper · Plain-text answers only',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 12.5,
                    color: BitcoinBabiesTokens.inkOnEspressoMuted,
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 10),
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: Row(
            children: quickPrompts.map((prompt) {
              return Padding(
                padding: const EdgeInsetsDirectional.only(end: 8),
                child: Material(
                  color: BitcoinBabiesTokens.surfaceEspressoElevated,
                  borderRadius: BorderRadius.circular(999),
                  child: InkWell(
                    key: Key('workshop_prompt_${prompt.label}'),
                    onTap: () => setState(
                      () => _workshopPlainTextAnswer = prompt.answer,
                    ),
                    borderRadius: BorderRadius.circular(999),
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 6,
                      ),
                      child: Text(
                        prompt.label,
                        maxLines: 1,
                        softWrap: false,
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w700,
                          color: BitcoinBabiesTokens.inkOnEspresso,
                        ),
                      ),
                    ),
                  ),
                ),
              );
            }).toList(),
          ),
        ),
      ],
    );
  }

  Widget _buildWalletHeaderContent(
    BuildContext context,
    HomeSnapshot snapshot,
  ) {
    final int? balanceFiat = snapshot.balanceFiatMajor;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: <Widget>[
            Flexible(
              child: Container(
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 5,
                ),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.surfaceEspressoElevated,
                  borderRadius: BorderRadius.circular(999),
                ),
                child: const Row(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    Icon(
                      Icons.bolt_outlined,
                      size: 14,
                      color: BitcoinBabiesTokens.accentBitcoin,
                    ),
                    SizedBox(width: 4),
                    Flexible(
                      child: Text(
                        'Spark · Self-Custody',
                        maxLines: 1,
                        softWrap: false,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 11.5,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkOnEspresso,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(width: 8),
            IconButton(
              tooltip: 'Toggle Hide Balance',
              constraints: const BoxConstraints(minWidth: 36, minHeight: 36),
              padding: EdgeInsets.zero,
              icon: Icon(
                _hideBalance
                    ? Icons.visibility_off_outlined
                    : Icons.visibility_outlined,
                color: BitcoinBabiesTokens.inkOnEspresso,
                size: 20,
              ),
              onPressed: () => setState(() => _hideBalance = !_hideBalance),
            ),
          ],
        ),
        const SizedBox(height: 6),
        Directionality(
          textDirection: TextDirection.ltr,
          child: Text(
            _hideBalance
                ? '•••••• sats'
                : '${formatGroupedInt(snapshot.balanceSats)} sats',
            key: const Key('wallet_tab_balance_ltr'),
            style: const TextStyle(
              fontSize: 26,
              fontWeight: FontWeight.w800,
              color: Color(0xFFFFFFFF),
              letterSpacing: -0.4,
              fontFeatures: BitcoinBabiesTokens.tabularFigures,
            ),
          ),
        ),
        if (balanceFiat != null)
          Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              _hideBalance
                  ? '≈ ••••• ${snapshot.fiatCurrency}'
                  : '≈ ${formatGroupedInt(balanceFiat)} ${snapshot.fiatCurrency}',
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: BitcoinBabiesTokens.inkOnEspressoMuted,
                fontFeatures: BitcoinBabiesTokens.tabularFigures,
              ),
            ),
          ),
        const SizedBox(height: 12),
        Row(
          children: <Widget>[
            Expanded(
              child: EspressoActionPill(
                key: const Key('wallet_action_send_btn'),
                icon: Icons.arrow_upward,
                label: 'Send',
                isPrimary: true,
                onPressed: () => _openSendSheet(context),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: EspressoActionPill(
                key: const Key('wallet_action_receive_btn'),
                icon: Icons.arrow_downward,
                label: 'Receive',
                onPressed: () => _openReceiveSheet(context),
              ),
            ),
            const SizedBox(width: 8),
            EspressoActionPill(
              key: const Key('wallet_action_qr_btn'),
              icon: Icons.qr_code_2_outlined,
              label: 'QR',
              onPressed: () => _openQrSheet(context),
            ),
          ],
        ),
      ],
    );
  }

  static String _initialsForName(String displayName) {
    final List<String> parts = displayName
        .trim()
        .split(RegExp(r'\s+'))
        .where((String p) => p.isNotEmpty)
        .toList();
    if (parts.isEmpty) return 'CM';
    if (parts.length == 1) {
      final String word = parts.first;
      return word.length >= 2
          ? word.substring(0, 2).toUpperCase()
          : word.toUpperCase();
    }
    return '${parts.first[0]}${parts[1][0]}'.toUpperCase();
  }

  Widget _buildSettingsHeaderContent(HomeSnapshot snapshot) {
    final UserProfileModel ownPersonal =
        widget.facade.loadOwnProfile(isShop: false);
    final String displayName = ownPersonal.displayName.trim().isNotEmpty
        ? ownPersonal.displayName
        : snapshot.memberDisplayName;
    final String initials = _initialsForName(displayName);
    return Row(
      children: <Widget>[
        CircleAvatar(
          key: const Key('settings_header_avatar'),
          radius: 20,
          backgroundColor: BitcoinBabiesTokens.surfaceSunGold,
          child: Text(
            initials,
            key: const Key('settings_header_initials'),
            style: const TextStyle(
              fontSize: 13,
              fontWeight: FontWeight.w800,
              color: BitcoinBabiesTokens.surfaceEspresso,
            ),
          ),
        ),
        const SizedBox(width: 10),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                displayName,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontSize: 14.5,
                  fontWeight: FontWeight.w800,
                  color: Color(0xFFFFFFFF),
                ),
              ),
              Directionality(
                textDirection: TextDirection.ltr,
                child: Text(
                  snapshot.memberNpubShort,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 12,
                    fontFamily: 'monospace',
                    color: BitcoinBabiesTokens.inkOnEspressoMuted,
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(width: 6),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
          decoration: BoxDecoration(
            color: BitcoinBabiesTokens.surfaceEspressoElevated,
            borderRadius: BorderRadius.circular(999),
          ),
          child: Text(
            snapshot.communityShortName,
            maxLines: 1,
            softWrap: false,
            style: const TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w700,
              color: BitcoinBabiesTokens.accentBitcoin,
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildDarkSegmentPill({
    Key? key,
    required String label,
    required bool selected,
    required VoidCallback onTap,
  }) {
    return Expanded(
      child: Material(
        color: selected ? BitcoinBabiesTokens.accentBitcoin : Colors.transparent,
        borderRadius: BorderRadius.circular(999),
        child: InkWell(
          key: key,
          onTap: onTap,
          borderRadius: BorderRadius.circular(999),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 7),
            child: Text(
              label,
              textAlign: TextAlign.center,
              maxLines: 1,
              softWrap: false,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w800,
                color: selected
                    ? BitcoinBabiesTokens.surfaceEspresso
                    : BitcoinBabiesTokens.inkOnEspresso,
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildBodyContent(BuildContext context, HomeSnapshot snapshot) {
    switch (widget.initialViewState) {
      case ViewState.loading:
        return const Center(
          key: Key('view_state_loading'),
          child: CircularProgressIndicator(
            color: BitcoinBabiesTokens.accentBitcoin,
          ),
        );
      case ViewState.empty:
        return Center(
          key: const Key('view_state_empty'),
          child: SingleChildScrollView(
            padding: const EdgeInsets.only(bottom: 96),
            child: EmptyStateStickerView(
              assetPath: 'assets/stickers/townsquare_empty.png',
              title: 'Nothing here yet.',
              subtitle:
                  'Your Kimbo, Ruiru feed is quiet right now — check back shortly or share an update.',
              ctaLabel: 'Refresh Relay',
              onCtaPressed: () => setState(() {}),
            ),
          ),
        );
      case ViewState.error:
        return Center(
          key: const Key('view_state_error'),
          child: SingleChildScrollView(
            padding: const EdgeInsets.only(bottom: 96),
            child: EmptyStateStickerView(
              assetPath: 'assets/stickers/nostr_relay_sync.png',
              title: 'Relay sync interrupted',
              subtitle:
                  'Something went wrong — please retry (trace_id attached).',
              ctaLabel: 'Retry Sync',
              onCtaPressed: () => setState(() {}),
            ),
          ),
        );
      case ViewState.permissionDenied:
        return const Center(
          key: Key('view_state_permission_denied'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Text(
              'Sign in or join this community to view this space.',
              textAlign: TextAlign.center,
            ),
          ),
        );
      case ViewState.rateLimited:
        return const Center(
          key: Key('view_state_rate_limited'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Text(
              'Too many requests — please wait a moment. Your draft is safe.',
              textAlign: TextAlign.center,
            ),
          ),
        );
      case ViewState.pendingVerification:
        return const Center(
          key: Key('view_state_pending_verification'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Text(
              'Payment pending verification — do not pay again until reconciled.',
              textAlign: TextAlign.center,
            ),
          ),
        );
      case ViewState.normal:
        break;
    }

    switch (_activeTab) {
      case AppTab.home:
        return HomeTabBody(
          snapshot: snapshot,
          language: _language,
          connectivity: widget.initialConnectivity,
          onOpenPos: () => _openMerchantPosSheet(context, snapshot),
          onOpenClassroom: () {
            final List<ClassroomTrackItem> tracks =
                widget.facade.loadClassroomTracks();
            final ClassroomTrackItem target = tracks.firstWhere(
              (ClassroomTrackItem t) => t.id == 'lesson_4',
              orElse: () => tracks.first,
            );
            _openClassroomLessonSheet(context, target);
          },
          onOpenTownsquare: () =>
              setState(() => _activeTab = AppTab.townsquare),
        );
      case AppTab.market:
        return MarketTabBody(
          section: _marketSection,
          searchQuery: _marketQuery,
          snapshot: snapshot,
          products: widget.facade.loadMarketProducts(),
          merchants: widget.facade.loadMarketMerchants(),
          onPayProduct: (MarketProductItem item) {
            setState(() => _activeTab = AppTab.wallet);
            _openSendSheet(
              context,
              initialTarget: item.merchantName,
              initialSats: item.priceSats,
            );
          },
          onClearSearch: () {
            _marketSearchController.clear();
            setState(() => _marketQuery = '');
          },
          onOpenProfile: (String pubkey) =>
              _openPublicProfileSheet(context, pubkey),
        );
      case AppTab.classroom:
        return ClassroomTabBody(
          tracks: widget.facade.loadClassroomTracks(),
          onOpenTrack: (ClassroomTrackItem lesson) =>
              _openClassroomLessonSheet(context, lesson),
        );
      case AppTab.townsquare:
        return TownsquareTabBody(
          scope: _townsquareScope,
          filter: _townsquareFilter,
          language: _language,
          posts: widget.facade.loadTownsquareFeed(scope: _townsquareScope),
          savedPostIds: _savedPostIds,
          rsvpEventIds: _rsvpEventIds,
          privateDms: _townsquareScope == TownsquareScope.dms
              ? widget.facade.loadPrivateDms()
              : const <PrivateDmMessage>[],
          onZapPost: (String postId) {
            setState(() {
              widget.facade.zapTownsquarePost(postId, 21);
            });
          },
          onToggleSave: (String postId) {
            setState(() {
              if (!_savedPostIds.add(postId)) {
                _savedPostIds.remove(postId);
              }
            });
          },
          onToggleRsvp: (String postId) {
            setState(() {
              if (!_rsvpEventIds.add(postId)) {
                _rsvpEventIds.remove(postId);
              }
            });
          },
          onClaimDeal: (TownsquarePostItem post) {
            setState(() => _activeTab = AppTab.wallet);
            _openSendSheet(
              context,
              initialTarget: post.authorName,
              initialSats: 2100,
            );
          },
          onBackToCommunity: () {
            setState(() {
              _townsquareScope = TownsquareScope.community;
              _townsquareFilter = TownsquareFilter.all;
            });
          },
          onOpenProfile: (String pubkey) =>
              _openPublicProfileSheet(context, pubkey),
          onReportPost: (TownsquarePostItem post) => _openReportContentSheet(
            context,
            targetRef: post.id,
            targetLabel: '${post.authorName}: ${post.body}',
          ),
          onOpenPrivateDm: (String? peerPubkey) =>
              _openPrivateDmsSheet(context, initialPeerPubkey: peerPubkey),
        );
      case AppTab.workshop:
        return WorkshopTabBody(
          plainTextAiAnswer: _workshopPlainTextAnswer,
        );
      case AppTab.wallet:
        final String? lockCode = widget.facade.tryRequestReceiveInvoice(1000);
        final String sampleL1 = widget.facade.formatL1AddressChunks(
          'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
        );
        return WalletTabBody(
          snapshot: snapshot,
          language: _language,
          lockCode: lockCode,
          chunkedL1Address: sampleL1,
          activities: widget.facade.loadWalletActivities(),
          lastOperation: _lastWalletOperation,
          personalProfile: widget.facade.loadOwnProfile(isShop: false),
          onGoToBackupKit: () => _openSovereignBackupSheet(context, snapshot),
          onOpenReceive: () => _openReceiveSheet(context),
          onOpenContacts: () => _openWalletContactsSheet(context),
          onOpenProfiles: () => _openProfilesSettingsSheet(context),
        );
      case AppTab.settings:
        return SettingsTabBody(
          snapshot: snapshot,
          showDockLabels: _showDockLabels,
          language: _language,
          activeCommunity: widget.facade.loadActiveCommunity(),
          onToggleDockLabels: (bool v) => setState(() => _showDockLabels = v),
          onOpenBackupQuiz: () => _openSovereignBackupSheet(context, snapshot),
          onOpenMerchantPos: () => _openMerchantPosSheet(context, snapshot),
          onOpenProfiles: () => _openProfilesSettingsSheet(context),
          onOpenCommunitiesRelays: () => _openCommunitiesRelaysSheet(context),
          onCompleteBackupUnlock: () {
            if (widget.facade.supportsDemoBackupUnlock) {
              setState(() {
                widget.facade.completeDemoBackupUnlock();
                _lastWalletOperation = null;
              });
              return;
            }
            ScaffoldMessenger.maybeOf(context)
              ?..hideCurrentSnackBar()
              ..showSnackBar(
                const SnackBar(
                  key: Key('settings_backup_quiz_required_snackbar'),
                  content: Text(
                    'Complete your 3-word Sovereign Backup Quiz to unlock Spark Wallet (WALLET_BACKUP_REQUIRED).',
                  ),
                ),
              );
          },
          onSelectLanguage: (AppLanguage lang) =>
              setState(() => _language = lang),
        );
    }
  }

  void _openProfilesSettingsSheet(
    BuildContext context, {
    bool initialShopTab = false,
  }) {
    showProfilesSettingsSheet(
      context: context,
      facade: widget.facade,
      initialShopTab: initialShopTab,
      onStateChanged: () => setState(() {}),
    ).ignore();
  }

  void _openPublicProfileSheet(BuildContext context, String pubkey) {
    showPublicProfileSheet(
      context: context,
      facade: widget.facade,
      initialPubkey: pubkey,
      onMessageProfile: (UserProfileModel profile) {
        _openPrivateDmsSheet(context, initialPeerPubkey: profile.pubkey);
      },
      onPayProfile: (UserProfileModel profile) {
        setState(() => _activeTab = AppTab.wallet);
        _openSendSheet(
          context,
          initialTarget: profile.lud16 ?? profile.displayName,
          initialSats: 1500,
        );
      },
      onReportProfile: (UserProfileModel profile) {
        _openReportContentSheet(
          context,
          targetRef: profile.pubkey,
          targetLabel: 'Profile · ${profile.displayName}',
        );
      },
      onFollowChanged: () => setState(() {}),
    ).ignore();
  }

  void _openCommunitiesRelaysSheet(BuildContext context) {
    showCommunitiesRelaysSheet(
      context: context,
      facade: widget.facade,
      onCommunityChanged: () => setState(() {}),
    ).ignore();
  }

  void _openPrivateDmsSheet(
    BuildContext context, {
    String? initialPeerPubkey,
  }) {
    showPrivateDmsSheet(
      context: context,
      facade: widget.facade,
      initialPeerPubkey: initialPeerPubkey,
      onMessageSent: () => setState(() {}),
    ).ignore();
  }

  void _openWalletContactsSheet(BuildContext context) {
    showWalletContactsSheet(
      context: context,
      facade: widget.facade,
      onPayContact: (WalletContactItem contact) {
        setState(() => _activeTab = AppTab.wallet);
        _openSendSheet(
          context,
          initialTarget: contact.lud16,
          initialSats: 1500,
        );
      },
      onOpenProfile: (String pubkey) =>
          _openPublicProfileSheet(context, pubkey),
      onContactsChanged: () => setState(() {}),
    ).ignore();
  }

  void _openReportContentSheet(
    BuildContext context, {
    required String targetRef,
    required String targetLabel,
  }) {
    showReportContentSheet(
      context: context,
      facade: widget.facade,
      targetRef: targetRef,
      targetLabel: targetLabel,
    ).ignore();
  }

  void _openSovereignBackupSheet(BuildContext context, HomeSnapshot snapshot) {
    showSovereignBackupSheet(
      context: context,
      facade: widget.facade,
      initiallyUnlocked: snapshot.isWalletUnlocked,
      onWalletUnlocked: () {
        setState(() {
          _lastWalletOperation = null;
        });
      },
    ).ignore();
  }

  void _openMerchantPosSheet(BuildContext context, HomeSnapshot snapshot) {
    showMerchantPosSheet(
      context: context,
      facade: widget.facade,
      snapshot: snapshot,
      onStateChanged: () => setState(() {}),
    ).ignore();
  }

  void _openTownsquareComposeSheet(
    BuildContext context,
    HomeSnapshot snapshot,
  ) {
    final TownsquareScope targetScope = _townsquareScope == TownsquareScope.dms
        ? TownsquareScope.community
        : _townsquareScope;
    showTownsquareComposeSheet(
      context: context,
      scope: targetScope,
      communityShortName: snapshot.communityShortName,
      onPublish: ({required String content, int? discountPercent}) {
        final TownsquarePublishResult res = widget.facade.publishTownsquarePost(
          scope: targetScope,
          originScope: targetScope,
          content: content,
          discountPercent: discountPercent,
        );
        if (res.success) {
          setState(() {
            _townsquareScope = targetScope;
            _townsquareFilter = TownsquareFilter.all;
          });
        }
        return res;
      },
    ).ignore();
  }

  void _openMarketAddProductSheet(BuildContext context) {
    showMarketAddProductSheet(
      context: context,
      onAddProduct: ({
        required String name,
        required int priceSats,
        required String category,
        required bool hasTenPercentDeal,
      }) {
        setState(() {
          widget.facade.addMarketProduct(
            name: name,
            priceSats: priceSats,
            category: category,
            hasTenPercentDeal: hasTenPercentDeal,
          );
          _marketSection = MarketSection.products;
          _marketQuery = '';
          _marketSearchController.clear();
        });
      },
    ).ignore();
  }

  void _openClassroomLessonSheet(
    BuildContext context,
    ClassroomTrackItem lesson,
  ) {
    showClassroomLessonSheet(
      context: context,
      lesson: lesson,
      onLessonCompleted: (String lessonId) {
        setState(() {
          widget.facade.markClassroomLessonCompleted(lessonId);
        });
      },
    ).ignore();
  }

  void _openReceiveSheet(BuildContext context) {
    final String? lockCode = widget.facade.tryRequestReceiveInvoice(1000);
    if (lockCode != null) {
      setState(() {
        _lastWalletOperation = widget.facade.createReceiveInvoice(2500);
      });
      return;
    }

    final Future<void> sheetFuture = showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: BitcoinBabiesTokens.surfaceCardWhite,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(
          top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius),
        ),
      ),
      builder: (BuildContext sheetContext) {
        return _WalletReceiveSheet(
          onSubmit: (int sats, String memo) {
            final WalletOperationResult res =
                widget.facade.createReceiveInvoice(sats, memo: memo);
            Navigator.of(sheetContext).pop();
            setState(() => _lastWalletOperation = res);
          },
        );
      },
    );
    sheetFuture.ignore();
  }

  void _openSendSheet(
    BuildContext context, {
    String initialTarget = 'Mama Grace',
    int initialSats = 1500,
  }) {
    final String? lockCode =
        widget.facade.tryRequestSendPayment(initialTarget, initialSats);
    if (lockCode != null) {
      setState(() {
        _lastWalletOperation =
            widget.facade.executeSendPayment(initialTarget, initialSats);
      });
      return;
    }

    final Future<void> sheetFuture = showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: BitcoinBabiesTokens.surfaceCardWhite,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(
          top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius),
        ),
      ),
      builder: (BuildContext sheetContext) {
        return _WalletSendSheet(
          initialTarget: initialTarget,
          initialSats: initialSats,
          onSubmit: (String target, int sats) {
            final WalletOperationResult res =
                widget.facade.executeSendPayment(target, sats);
            Navigator.of(sheetContext).pop();
            setState(() => _lastWalletOperation = res);
          },
        );
      },
    );
    sheetFuture.ignore();
  }

  void _openQrSheet(BuildContext context) {
    final String? blockCode = widget.facade.tryRequestReceiveInvoice(1000);
    if (blockCode != null) {
      final String lockedMsg =
          'Complete Sovereign Backup Kit before viewing deposit QR ($blockCode).';
      setState(() {
        _lastWalletOperation = WalletOperationResult(
          success: false,
          errorCode: blockCode,
          message: lockedMsg,
        );
      });
      ScaffoldMessenger.maybeOf(context)
        ?..hideCurrentSnackBar()
        ..showSnackBar(
          SnackBar(
            key: const Key('wallet_qr_locked_snackbar'),
            content: Text(lockedMsg),
          ),
        );
      return;
    }

    final String chunked = widget.facade.formatL1AddressChunks(
      'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    );
    final Future<void> sheetFuture = showModalBottomSheet<void>(
      context: context,
      backgroundColor: BitcoinBabiesTokens.qrQuietZoneBackground,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(
          top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius),
        ),
      ),
      builder: (BuildContext sheetContext) {
        return Padding(
          key: const Key('wallet_qr_deposit_sheet'),
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              const Icon(
                Icons.qr_code_2,
                size: 120,
                color: BitcoinBabiesTokens.qrQuietZoneModules,
              ),
              const SizedBox(height: 12),
              Directionality(
                textDirection: TextDirection.ltr,
                child: Text(
                  chunked,
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 13,
                    fontWeight: FontWeight.w700,
                    color: BitcoinBabiesTokens.qrQuietZoneModules,
                  ),
                ),
              ),
              const SizedBox(height: 16),
              FilledButton(
                onPressed: () => Navigator.of(sheetContext).pop(),
                child: const Text('Close'),
              ),
            ],
          ),
        );
      },
    );
    sheetFuture.ignore();
  }

  Widget _buildWebOnboardingGate() {
    final List<DirectoryCard7Fields> cards =
        widget.facade.loadPublicDirectory();
    return Scaffold(
      key: const Key('web_oq_exp_04_gate'),
      backgroundColor: BitcoinBabiesTokens.surfaceEspresso,
      body: Column(
        children: <Widget>[
          SafeArea(
            bottom: false,
            child: Padding(
              padding: const EdgeInsets.fromLTRB(16, 12, 12, 16),
              child: Row(
                children: <Widget>[
                  const Icon(
                    Icons.shield_outlined,
                    size: 20,
                    color: BitcoinBabiesTokens.accentBitcoin,
                  ),
                  const SizedBox(width: 8),
                  const Expanded(
                    child: Text(
                      'Sovereign Web Companion',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w800,
                        color: Color(0xFFFFFFFF),
                      ),
                    ),
                  ),
                  PopupMenuButton<AppLanguage>(
                    key: const Key('language_switcher'),
                    tooltip: 'Language',
                    onSelected: (AppLanguage lang) =>
                        setState(() => _language = lang),
                    itemBuilder: (BuildContext context) => AppLanguage.values
                        .map(
                          (AppLanguage lang) => PopupMenuItem<AppLanguage>(
                            value: lang,
                            child: Text(lang.code.toUpperCase()),
                          ),
                        )
                        .toList(),
                    child: Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 6,
                      ),
                      decoration: BoxDecoration(
                        color: BitcoinBabiesTokens.surfaceEspressoElevated,
                        borderRadius: BorderRadius.circular(999),
                      ),
                      child: Text(
                        _language.code.toUpperCase(),
                        style: const TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.accentBitcoin,
                        ),
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
          Expanded(
            child: ClipRRect(
              borderRadius: const BorderRadius.vertical(
                top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius),
              ),
              child: ColoredBox(
                color: BitcoinBabiesTokens.surfacePaper,
                child: ListView(
                  padding: const EdgeInsets.all(16),
                  children: <Widget>[
                    const Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: <Widget>[
                        Chip(
                          backgroundColor: BitcoinBabiesTokens.surfaceCardWhite,
                          side: BorderSide.none,
                          avatar: Icon(Icons.location_off_outlined, size: 16),
                          label: Text('Zero GPS · Location Never Tracked'),
                        ),
                        Chip(
                          backgroundColor: BitcoinBabiesTokens.surfaceCardWhite,
                          side: BorderSide.none,
                          avatar: Icon(Icons.shield_outlined, size: 16),
                          label: Text('Zero Browser Wallet Seeds'),
                        ),
                      ],
                    ),
                    const SizedBox(height: 12),
                    BorderlessCard(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          const Text(
                            'Install Sovereign Mobile App (Recommended)',
                            style: TextStyle(
                              fontSize: 16,
                              fontWeight: FontWeight.w800,
                              color: BitcoinBabiesTokens.inkPrimary,
                            ),
                          ),
                          const SizedBox(height: 8),
                          const Text(
                            'Your Bitcoin & ID stay inside your phone hardware chip — never in browser IndexedDB.',
                            style: TextStyle(
                              fontSize: 13.5,
                              color: BitcoinBabiesTokens.inkSecondary,
                            ),
                          ),
                          const SizedBox(height: 14),
                          Wrap(
                            spacing: 12,
                            runSpacing: 8,
                            children: <Widget>[
                              FilledButton(
                                key: const Key('web_pair_nip46_btn'),
                                onPressed: () {
                                  setState(() {
                                    widget.facade.pairWebViaNip46(
                                      encryptionScheme: 'nip44_v2',
                                    );
                                  });
                                },
                                child: const Text('Pair Mobile App (NIP-46 QR)'),
                              ),
                              OutlinedButton(
                                key: const Key('web_connect_nip07_btn'),
                                onPressed: () {
                                  setState(() {
                                    widget.facade.connectWebNip07(
                                      extensionPresent: false,
                                    );
                                  });
                                },
                                child: const Text(
                                  'Connect Browser Signer (NIP-07)',
                                ),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 12),
                    ...cards.map(
                      (DirectoryCard7Fields c) => Padding(
                        padding: const EdgeInsets.only(bottom: 10),
                        child: BorderlessCard(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Text(
                                c.name,
                                style: const TextStyle(
                                  fontSize: 15,
                                  fontWeight: FontWeight.w800,
                                  color: BitcoinBabiesTokens.inkPrimary,
                                ),
                              ),
                              const SizedBox(height: 4),
                              Text(
                                '${c.welcomeSummary} · ~${c.approxMemberCount} members · ${c.verifiedMerchantCount} verified merchants · ${c.localCurrency}',
                                style: const TextStyle(
                                  fontSize: 12.5,
                                  color: BitcoinBabiesTokens.inkSecondary,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _WalletReceiveSheet extends StatefulWidget {
  const _WalletReceiveSheet({required this.onSubmit});

  final void Function(int amountSats, String memo) onSubmit;

  @override
  State<_WalletReceiveSheet> createState() => _WalletReceiveSheetState();
}

class _WalletReceiveSheetState extends State<_WalletReceiveSheet> {
  final TextEditingController _amountCtrl = TextEditingController(text: '2500');
  final TextEditingController _memoCtrl =
      TextEditingController(text: 'Kimbo Produce');

  @override
  void dispose() {
    _amountCtrl.dispose();
    _memoCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: EdgeInsets.fromLTRB(
        20,
        20,
        20,
        MediaQuery.of(context).viewInsets.bottom + 24,
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Text(
            'Receive Spark Sats',
            style: TextStyle(
              fontSize: 18,
              fontWeight: FontWeight.w800,
              color: BitcoinBabiesTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 12),
          TextField(
            key: const Key('wallet_receive_amount_input'),
            controller: _amountCtrl,
            keyboardType: TextInputType.number,
            decoration: const InputDecoration(
              labelText: 'Amount (sats)',
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _memoCtrl,
            decoration: const InputDecoration(
              labelText: 'Memo (optional)',
            ),
          ),
          const SizedBox(height: 16),
          SizedBox(
            width: double.infinity,
            child: FilledButton(
              key: const Key('wallet_confirm_receive_btn'),
              onPressed: () {
                final int sats = int.tryParse(_amountCtrl.text.trim()) ?? 0;
                widget.onSubmit(sats, _memoCtrl.text.trim());
              },
              child: const Text('Generate Spark Invoice'),
            ),
          ),
        ],
      ),
    );
  }
}

class _WalletSendSheet extends StatefulWidget {
  const _WalletSendSheet({
    required this.initialTarget,
    required this.initialSats,
    required this.onSubmit,
  });

  final String initialTarget;
  final int initialSats;
  final void Function(String target, int amountSats) onSubmit;

  @override
  State<_WalletSendSheet> createState() => _WalletSendSheetState();
}

class _WalletSendSheetState extends State<_WalletSendSheet> {
  late final TextEditingController _targetCtrl =
      TextEditingController(text: widget.initialTarget);
  late final TextEditingController _amountCtrl =
      TextEditingController(text: '${widget.initialSats}');

  @override
  void dispose() {
    _targetCtrl.dispose();
    _amountCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: EdgeInsets.fromLTRB(
        20,
        20,
        20,
        MediaQuery.of(context).viewInsets.bottom + 24,
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Text(
            'Send Spark Sats',
            style: TextStyle(
              fontSize: 18,
              fontWeight: FontWeight.w800,
              color: BitcoinBabiesTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 12),
          TextField(
            key: const Key('wallet_send_target_input'),
            controller: _targetCtrl,
            decoration: const InputDecoration(
              labelText: 'Neighbor or Merchant',
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            key: const Key('wallet_send_amount_input'),
            controller: _amountCtrl,
            keyboardType: TextInputType.number,
            decoration: const InputDecoration(
              labelText: 'Amount (sats)',
            ),
          ),
          const SizedBox(height: 16),
          SizedBox(
            width: double.infinity,
            child: FilledButton(
              key: const Key('wallet_confirm_send_btn'),
              onPressed: () {
                final int sats = int.tryParse(_amountCtrl.text.trim()) ?? 0;
                widget.onSubmit(_targetCtrl.text.trim(), sats);
              },
              child: const Text('Confirm Send'),
            ),
          ),
        ],
      ),
    );
  }
}
