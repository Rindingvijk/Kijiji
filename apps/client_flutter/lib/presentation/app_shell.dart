/// Tier-3 6-Tab Pubky-Style Mobile Bottom Dock, Desktop Sidebar, Home 6-Card Grid,
/// Townsquare Dual-Scope Switcher & `OQ-EXP-04` Fail-Closed Web Onboarding Shell.
///
/// Strictly Tier 3 (`CR-S0-02` / `DAG-03`): ZERO imports of `lib/core/security/`.
/// Routes 100% of domain & Web Companion security operations through `AppRuntimeFacade`.

import 'package:cupertino_ui/cupertino_ui.dart'
    show GlobalCupertinoLocalizations;
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:material_ui/material_ui.dart';

import '../application/app_runtime_facade.dart';
import '../l10n/app_strings.dart';
import 'theme.dart';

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
  bool _hideBalance = false;
  bool _showDockLabels = false;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      theme: buildSovereignDarkTheme(),
      locale: _language.locale,
      supportedLocales: AppLanguage.values
          .map((AppLanguage l) => l.locale)
          .toList(),
      localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      home: Directionality(
        key: const Key('app_root_directionality'),
        textDirection: _language.textDirection,
        child: _buildRootShell(context),
      ),
    );
  }

  Widget _buildRootShell(BuildContext context) {
    // OQ-EXP-04: First-time unauthenticated Web users land on fail-closed Web Companion Gate
    if (widget.facade.isWebSurface &&
        widget.facade.webAuthMode == WebAuthMode.unauthenticatedGate) {
      return _buildWebOnboardingGate();
    }

    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final bool isDesktop = constraints.maxWidth >= 900;
        final bool showFab =
            _activeTab == AppTab.market || _activeTab == AppTab.townsquare;

        return Scaffold(
          appBar: AppBar(
            backgroundColor: SovereignTokens.canvasDark,
            title: Text(
              widget.facade.loadHomeSnapshot().communityName,
              overflow: TextOverflow.ellipsis,
            ),
            actions: <Widget>[
              _buildLanguageToggle(),
              if (widget.facade.isWebSurface)
                IconButton(
                  key: const Key('lock_and_wipe_web_session'),
                  tooltip: 'Lock & Wipe Web Session',
                  icon: const Icon(Icons.lock_outline),
                  onPressed: () {
                    setState(() {
                      widget.facade.lockAndWipeWebSession();
                    });
                  },
                ),
            ],
          ),
          body: Row(
            children: <Widget>[
              if (isDesktop) _buildDesktopSidebar(),
              Expanded(child: _buildBodyContent()),
            ],
          ),
          floatingActionButton: showFab
              ? FloatingActionButton(
                  key: const Key('primary_add_fab'),
                  backgroundColor: SovereignTokens.bitcoinOrange,
                  foregroundColor: SovereignTokens.onBitcoinOrange,
                  tooltip: _activeTab == AppTab.market
                      ? 'Add Product or Discount'
                      : 'New Note',
                  onPressed: () {},
                  child: const Icon(Icons.add),
                )
              : null,
          bottomNavigationBar: isDesktop ? null : _buildPubkyMobileDock(),
        );
      },
    );
  }

  Widget _buildLanguageToggle() {
    return PopupMenuButton<AppLanguage>(
      key: const Key('language_switcher'),
      tooltip: 'Language',
      onSelected: (AppLanguage lang) => setState(() => _language = lang),
      itemBuilder: (BuildContext context) => AppLanguage.values
          .map(
            (AppLanguage lang) => PopupMenuItem<AppLanguage>(
              value: lang,
              child: Text(lang.code.toUpperCase()),
            ),
          )
          .toList(),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
        child: Text(
          _language.code.toUpperCase(),
          style: const TextStyle(
            fontWeight: FontWeight.w700,
            color: SovereignTokens.bitcoinOrange,
          ),
        ),
      ),
    );
  }

  /// Exact 320px-safe 6-icon Pubky bottom dock (`AI_ASSISTED_DESIGN_AND_STITCH_WORKFLOW.md` §1.4 #2):
  /// 320px - 8px padding = 312px / 6 = 52.0px (>= 44px minimum!) x >= 48px tall!
  Widget _buildPubkyMobileDock() {
    final List<({AppTab tab, IconData icon, String key})> items =
        <({AppTab tab, IconData icon, String key})>[
      (tab: AppTab.home, icon: Icons.home_rounded, key: 'home'),
      (tab: AppTab.market, icon: Icons.storefront_rounded, key: 'market'),
      (tab: AppTab.classroom, icon: Icons.school_rounded, key: 'classroom'),
      (tab: AppTab.townsquare, icon: Icons.forum_rounded, key: 'townsquare'),
      (
        tab: AppTab.wallet,
        icon: Icons.account_balance_wallet_rounded,
        key: 'wallet',
      ),
      (tab: AppTab.settings, icon: Icons.settings_rounded, key: 'settings'),
    ];

    return SafeArea(
      top: false,
      child: Container(
        key: const Key('pubky_mobile_dock'),
        color: SovereignTokens.surfaceCard,
        padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 4),
        child: Row(
          children: items.map((item) {
            final bool selected = _activeTab == item.tab;
            final String label = AppStrings.tabLabel(_language, item.key);
            return Expanded(
              child: Semantics(
                button: true,
                selected: selected,
                label: label,
                child: InkWell(
                  key: Key('dock_tab_${item.key}'),
                  onTap: () => setState(() => _activeTab = item.tab),
                  borderRadius: BorderRadius.circular(14),
                  child: ConstrainedBox(
                    constraints: BoxConstraints(
                      minWidth: 44,
                      minHeight: _showDockLabels ? 56 : 48,
                    ),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: <Widget>[
                        Container(
                          width: 44,
                          height: 32,
                          decoration: BoxDecoration(
                            color: selected
                                ? SovereignTokens.bitcoinOrange
                                : Colors.transparent,
                            borderRadius: BorderRadius.circular(16),
                          ),
                          child: Icon(
                            item.icon,
                            size: 22,
                            color: selected
                                ? SovereignTokens.onBitcoinOrange
                                : SovereignTokens.textSecondary,
                          ),
                        ),
                        if (_showDockLabels)
                          Padding(
                            padding: const EdgeInsets.only(top: 2),
                            child: Text(
                              label,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(fontSize: 11),
                            ),
                          ),
                      ],
                    ),
                  ),
                ),
              ),
            );
          }).toList(),
        ),
      ),
    );
  }

  Widget _buildDesktopSidebar() {
    return SizedBox(
      key: const Key('desktop_sidebar'),
      width: 220,
      child: Material(
        color: SovereignTokens.surfaceCard,
        child: Column(
          children: <Widget>[
            Expanded(
              child: ListView(
                children: AppTab.values.map((AppTab tab) {
                  final bool selected = _activeTab == tab;
                  return ListTile(
                    selected: selected,
                    selectedTileColor:
                        SovereignTokens.bitcoinOrange.withValues(alpha: 0.16),
                    title: Text(AppStrings.tabLabel(_language, tab.name)),
                    onTap: () => setState(() => _activeTab = tab),
                  );
                }).toList(),
              ),
            ),
            const Divider(height: 1),
            const ListTile(
              key: Key('desktop_workshop_reserved_slot'),
              enabled: false,
              leading: Icon(Icons.build_outlined),
              title: Text('Workshop · Coming Soon'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent() {
    switch (widget.initialViewState) {
      case ViewState.loading:
        return const Center(
          key: Key('view_state_loading'),
          child: CircularProgressIndicator(),
        );
      case ViewState.empty:
        return const Center(
          key: Key('view_state_empty'),
          child: Text('Nothing here yet.'),
        );
      case ViewState.error:
        return const Center(
          key: Key('view_state_error'),
          child: Text('Something went wrong — please retry (trace_id attached).'),
        );
      case ViewState.permissionDenied:
        return const Center(
          key: Key('view_state_permission_denied'),
          child: Text('Sign in or join this community to view this space.'),
        );
      case ViewState.rateLimited:
        return const Center(
          key: Key('view_state_rate_limited'),
          child: Text('Too many requests — please wait a moment. Your draft is safe.'),
        );
      case ViewState.pendingVerification:
        return const Center(
          key: Key('view_state_pending_verification'),
          child: Text('Payment pending verification — do not pay again until reconciled.'),
        );
      case ViewState.normal:
        break;
    }

    switch (_activeTab) {
      case AppTab.home:
        return _buildHomeTab();
      case AppTab.townsquare:
        return _buildTownsquareTab();
      case AppTab.market:
        return _buildScrollablePlaceholder(
          'Market — Deals · Products · Merchants',
        );
      case AppTab.classroom:
        return _buildScrollablePlaceholder(
          'Classroom — Offline Audio · PDF · Quiz · Homework',
        );
      case AppTab.wallet:
        return _buildWalletTab();
      case AppTab.settings:
        return _buildSettingsTab();
    }
  }

  Widget _buildHomeTab() {
    final HomeSnapshot snap = widget.facade.loadHomeSnapshot();
    final bool locked = !snap.isWalletUnlocked;
    final int? fiatFor1000 = snap.fiatMajorFor1000Sats;

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 96),
      children: <Widget>[
        if (widget.initialConnectivity != ConnectivityState.online)
          Container(
            key: const Key('connectivity_banner'),
            margin: const EdgeInsets.only(bottom: 12),
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: SovereignTokens.surfaceHigh,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: SovereignTokens.amberCaution),
            ),
            child: Text(
              widget.initialConnectivity == ConnectivityState.offline
                  ? 'Offline · Showing cached community data'
                  : 'Degraded connection · Sync paused',
            ),
          ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: <Widget>[
                    Text(
                      AppStrings.tabLabel(_language, 'wallet'),
                      style: const TextStyle(fontWeight: FontWeight.w700),
                    ),
                    IconButton(
                      key: const Key('hide_balance_toggle'),
                      tooltip: 'Toggle Hide Balance',
                      icon: Icon(
                        _hideBalance ? Icons.visibility_off : Icons.visibility,
                      ),
                      onPressed: () =>
                          setState(() => _hideBalance = !_hideBalance),
                    ),
                  ],
                ),
                if (locked)
                  Container(
                    key: const Key('wallet_locked_a2_banner'),
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: SovereignTokens.surfaceHigh,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: SovereignTokens.bitcoinOrange),
                    ),
                    child: Text(
                      AppStrings.tabLabel(_language, 'wallet_locked'),
                    ),
                  )
                else
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      _hideBalance ? '•••••• sats' : '${snap.balanceSats} sats',
                      key: const Key('wallet_balance_ltr'),
                      style: const TextStyle(
                        fontSize: 24,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 10),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Text(
                  'Bitcoin Price',
                  style: TextStyle(fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 6),
                if (snap.rateFreshness ==
                    RateFreshnessBand.suppressedSatsOnly24h)
                  Text(
                    AppStrings.tabLabel(_language, 'sats_only_24h'),
                    key: const Key('price_sats_only_24h_banner'),
                    style: const TextStyle(color: SovereignTokens.amberCaution),
                  )
                else ...<Widget>[
                  if (snap.rateFreshness == RateFreshnessBand.staleAmberWarn)
                    const Padding(
                      padding: EdgeInsets.only(bottom: 4),
                      child: Text(
                        'Cached rate (> 60m old) · Confirm exact sats',
                        key: Key('price_stale_amber_banner'),
                        style: TextStyle(color: SovereignTokens.amberCaution),
                      ),
                    ),
                  Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      '1,000 sats ≈ ${fiatFor1000 ?? 0} ${snap.fiatCurrency}',
                      key: const Key('price_fiat_ltr'),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 10),
        if (snap.isMerchantOrStaff)
          Card(
            child: ListTile(
              leading: const Icon(
                Icons.verified_user_outlined,
                color: SovereignTokens.trustTeal,
              ),
              title: Text(
                snap.shopName,
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
              ),
              subtitle: const Text('Verified Merchant · Quick POS Ready'),
            ),
          ),
        Card(
          child: ListTile(
            leading: const Icon(Icons.event_outlined),
            title: Text(snap.nextEventTitle),
            subtitle: const Text('NIP-52 Community Agenda · Zero GPS'),
          ),
        ),
        Card(
          child: ListTile(
            leading: const Icon(Icons.newspaper_outlined),
            title: Text(snap.latestNewsTitle),
            subtitle: const Text('NIP-23 Verified Educator News'),
          ),
        ),
      ],
    );
  }

  Widget _buildTownsquareTab() {
    return Column(
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.all(12),
          child: SegmentedButton<TownsquareScope>(
            key: const Key('townsquare_scope_switcher'),
            segments: const <ButtonSegment<TownsquareScope>>[
              ButtonSegment<TownsquareScope>(
                value: TownsquareScope.community,
                label: Text('Community'),
              ),
              ButtonSegment<TownsquareScope>(
                value: TownsquareScope.international,
                label: Text('International'),
              ),
              ButtonSegment<TownsquareScope>(
                value: TownsquareScope.dms,
                label: Text('DMs'),
              ),
            ],
            selected: <TownsquareScope>{_townsquareScope},
            onSelectionChanged: (Set<TownsquareScope> s) =>
                setState(() => _townsquareScope = s.first),
          ),
        ),
        if (_townsquareScope == TownsquareScope.international)
          Container(
            key: const Key('international_public_warning_banner'),
            width: double.infinity,
            color: SovereignTokens.amberCaution.withValues(alpha: 0.18),
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
            child: Text(
              AppStrings.tabLabel(_language, 'international_banner'),
              style: const TextStyle(
                color: SovereignTokens.amberCaution,
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
        Expanded(
          child: ListView(
            padding: const EdgeInsets.fromLTRB(16, 8, 16, 96),
            children: const <Widget>[
              Card(
                child: ListTile(
                  title: Text('#general · Kibera Community Feed'),
                  subtitle: Text('Protected by NIP-70 anti-leak firewall'),
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildWalletTab() {
    final HomeSnapshot snap = widget.facade.loadHomeSnapshot();
    final String? lockCode = widget.facade.tryRequestReceiveInvoice(1000);
    final String sampleL1 = widget.facade.formatL1AddressChunks(
      'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    );
    return ListView(
      padding: const EdgeInsets.all(16),
      children: <Widget>[
        if (lockCode != null)
          Card(
            key: const Key('wallet_tab_a2_lock'),
            child: ListTile(
              leading: const Icon(
                Icons.lock,
                color: SovereignTokens.bitcoinOrange,
              ),
              title: Text(AppStrings.tabLabel(_language, 'wallet_locked')),
              subtitle: Text('Blocked Receive & Send ($lockCode)'),
            ),
          ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Text('Chunked L1 Address Preview (LTR Isolated)'),
                const SizedBox(height: 6),
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    sampleL1,
                    key: const Key('chunked_l1_address_ltr'),
                    style: const TextStyle(fontFamily: 'monospace'),
                  ),
                ),
                const SizedBox(height: 8),
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    'Balance: ${snap.balanceSats} sats',
                    key: const Key('wallet_tab_balance_ltr'),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildSettingsTab() {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: <Widget>[
        SwitchListTile(
          key: const Key('toggle_dock_labels'),
          title: const Text('Show Dock Labels'),
          value: _showDockLabels,
          onChanged: (bool v) => setState(() => _showDockLabels = v),
        ),
      ],
    );
  }

  Widget _buildScrollablePlaceholder(String title) {
    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 96),
      children: <Widget>[
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Text(title),
          ),
        ),
      ],
    );
  }

  Widget _buildWebOnboardingGate() {
    final List<DirectoryCard7Fields> cards =
        widget.facade.loadPublicDirectory();
    return Scaffold(
      key: const Key('web_oq_exp_04_gate'),
      appBar: AppBar(
        backgroundColor: SovereignTokens.canvasDark,
        title: const Text('Sovereign Web Companion'),
        actions: <Widget>[_buildLanguageToggle()],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: <Widget>[
          const Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              Chip(
                avatar: Icon(Icons.location_off, size: 16),
                label: Text('Zero GPS · Location Never Tracked'),
              ),
              Chip(
                avatar: Icon(Icons.shield_outlined, size: 16),
                label: Text('Zero Browser Wallet Seeds'),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  const Text(
                    'Install Sovereign Mobile App (Recommended)',
                    style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 8),
                  const Text(
                    'Your Bitcoin & ID stay inside your phone hardware chip — never in browser IndexedDB.',
                  ),
                  const SizedBox(height: 12),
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
                        child: const Text('Connect Browser Signer (NIP-07)'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          ...cards.map(
            (DirectoryCard7Fields c) => Card(
              child: ListTile(
                title: Text(c.name),
                subtitle: Text(
                  '${c.welcomeSummary} · ~${c.approxMemberCount} members · ${c.verifiedMerchantCount} verified merchants · ${c.localCurrency}',
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
