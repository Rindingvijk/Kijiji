/// Anti-Hijack Member Shop Verification Claim Sheet (`ADR-0007` §10.3).
///
/// Allows eligible non-`Tourist` community members who do not yet own a verified
/// community shop to:
/// - Claim an existing OpenStreetMap Bitcoin shop (authoritatively bound to its
///   `osm_node_id`, pre-filled read-only shop metadata, steward in-person check), OR
/// - Request verification for a new local shop not yet on OpenStreetMap (name,
///   category selector, Zero-GPS public street/landmark).
///
/// Both modes support an optional private "Note for Community Stewards" (`<= 280`
/// chars) that is strictly private to community stewards and the claimant.
/// Also displays active pending/approved/rejected claim status with one-tap
/// "Withdraw Request" while `pending`.
///
/// Strictly Tier 3 (`DAG-03`): zero `dart:ffi`, zero `lib/core/security/`,
/// zero Material/Cupertino icons (`KijijiStiftIcon` only), zero `"BTCMap"` copy.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

/// Opens the expandable Member Shop Verification Claim sheet.
Future<void> showMerchantClaimSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  MarketMerchantItem? osmMerchant,
  VoidCallback? onClaimChanged,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext _) => MerchantClaimSheet(
      facade: facade,
      osmMerchant: osmMerchant,
      onClaimChanged: onClaimChanged,
    ),
  );
}

class MerchantClaimSheet extends StatefulWidget {
  const MerchantClaimSheet({
    super.key,
    required this.facade,
    this.osmMerchant,
    this.onClaimChanged,
  });

  final AppRuntimeFacade facade;
  final MarketMerchantItem? osmMerchant;
  final VoidCallback? onClaimChanged;

  @override
  State<MerchantClaimSheet> createState() => _MerchantClaimSheetState();
}

class _MerchantClaimSheetState extends State<MerchantClaimSheet> {
  static const double _kInitialExtent = 0.85;
  static const double _kMaxExtent = 1.0;

  static const List<({String id, String label})> _kCategories =
      <({String id, String label})>[
    (id: 'cafe', label: 'Cafe & Food'),
    (id: 'groceries', label: 'Groceries'),
    (id: 'retail', label: 'Retail'),
    (id: 'services', label: 'Services'),
    (id: 'crafts', label: 'Crafts'),
    (id: 'merchant', label: 'Other'),
  ];

  final TextEditingController _shopNameController = TextEditingController();
  final TextEditingController _landmarkController = TextEditingController();
  final TextEditingController _stewardNoteController = TextEditingController();
  final ValueNotifier<double> _sheetExtentNotifier =
      ValueNotifier<double>(_kInitialExtent);

  String _selectedCategory = 'merchant';
  bool _isLoadingExisting = true;
  bool _isSubmitting = false;
  bool _isWithdrawing = false;
  MerchantVerificationClaimModel? _currentClaim;
  String? _errorMessage;
  String? _infoMessage;

  bool get _isOsmClaim => widget.osmMerchant != null;

  @override
  void initState() {
    super.initState();
    final MarketMerchantItem? osm = widget.osmMerchant;
    if (osm != null) {
      _shopNameController.text = osm.name;
      _landmarkController.text = osm.neighborhood;
      final String lowerCat = osm.specialty.trim().toLowerCase();
      if (lowerCat.contains('cafe') ||
          lowerCat.contains('coffee') ||
          lowerCat.contains('food') ||
          lowerCat.contains('bakery')) {
        _selectedCategory = 'cafe';
      } else if (lowerCat.contains('grocer') || lowerCat.contains('produce')) {
        _selectedCategory = 'groceries';
      } else if (lowerCat.contains('service') || lowerCat.contains('repair')) {
        _selectedCategory = 'services';
      } else if (lowerCat.contains('craft') || lowerCat.contains('tailor')) {
        _selectedCategory = 'crafts';
      } else if (lowerCat.contains('retail') || lowerCat.contains('shop')) {
        _selectedCategory = 'retail';
      }
    }
    _loadExistingClaim().ignore();
  }

  @override
  void dispose() {
    _shopNameController.dispose();
    _landmarkController.dispose();
    _stewardNoteController.dispose();
    _sheetExtentNotifier.dispose();
    super.dispose();
  }

  Future<void> _loadExistingClaim() async {
    try {
      final MerchantVerificationClaimModel? existing =
          await widget.facade.loadMyMerchantClaim();
      if (!mounted) return;
      setState(() {
        _currentClaim = existing;
        _isLoadingExisting = false;
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _isLoadingExisting = false;
      });
    }
  }

  Future<void> _submitClaim() async {
    if (_isSubmitting || _isWithdrawing) return;
    final MarketMerchantItem? osm = widget.osmMerchant;
    final String shopName = osm != null
        ? osm.name.trim()
        : _shopNameController.text.trim();
    final String landmark = osm != null
        ? osm.neighborhood.trim()
        : _landmarkController.text.trim();
    final String category = osm != null
        ? (osm.specialty.trim().isNotEmpty && osm.specialty.trim().length <= 32
            ? osm.specialty.trim()
            : _selectedCategory)
        : _selectedCategory;
    final String note = _stewardNoteController.text.trim();

    if (!_isOsmClaim && shopName.isEmpty) {
      setState(() {
        _errorMessage = 'Please enter your shop name.';
        _infoMessage = null;
      });
      return;
    }
    if (!_isOsmClaim && landmark.isEmpty) {
      setState(() {
        _errorMessage =
            'Please enter a public street or landmark so stewards can find your shop.';
        _infoMessage = null;
      });
      return;
    }
    if (note.length > 280) {
      setState(() {
        _errorMessage = 'Steward note must be 280 characters or fewer.';
        _infoMessage = null;
      });
      return;
    }

    setState(() {
      _isSubmitting = true;
      _errorMessage = null;
      _infoMessage = null;
    });

    try {
      final MerchantClaimSubmitResult res =
          await widget.facade.submitMerchantClaim(
        osmNodeId: osm?.osmNodeId,
        shopName: shopName,
        shopCategory: category,
        landmarkLabel: landmark,
        stewardNote: note.isEmpty ? null : note,
      );
      if (!mounted) return;
      if (res.success && res.claim != null) {
        _stewardNoteController.clear();
        setState(() {
          _isSubmitting = false;
          _currentClaim = res.claim;
          _errorMessage = null;
          _infoMessage = res.message;
        });
        widget.onClaimChanged?.call();
      } else {
        setState(() {
          _isSubmitting = false;
          _errorMessage = res.message;
          _infoMessage = null;
        });
      }
    } on Object {
      if (!mounted) return;
      setState(() {
        _isSubmitting = false;
        _errorMessage =
            'Could not reach your community server to submit this request.';
      });
    }
  }

  Future<void> _withdrawClaim() async {
    if (_isSubmitting || _isWithdrawing) return;
    setState(() {
      _isWithdrawing = true;
      _errorMessage = null;
      _infoMessage = null;
    });
    try {
      final MerchantClaimSubmitResult res =
          await widget.facade.withdrawMyMerchantClaim();
      if (!mounted) return;
      if (res.success) {
        setState(() {
          _isWithdrawing = false;
          _currentClaim = res.claim;
          _infoMessage = res.message;
          _errorMessage = null;
        });
        widget.onClaimChanged?.call();
      } else {
        setState(() {
          _isWithdrawing = false;
          _errorMessage = res.message;
        });
      }
    } on Object {
      if (!mounted) return;
      setState(() {
        _isWithdrawing = false;
        _errorMessage =
            'Could not reach your community server to withdraw your request.';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final double topSafe = MediaQuery.paddingOf(context).top;
    final double bottomSafe = effectiveBottomSafeInset(context);
    final double keyboardInset = MediaQuery.viewInsetsOf(context).bottom;

    return NotificationListener<DraggableScrollableNotification>(
      onNotification: (DraggableScrollableNotification n) {
        _sheetExtentNotifier.value = n.extent;
        return false;
      },
      child: DraggableScrollableSheet(
        initialChildSize: _kInitialExtent,
        minChildSize: 0.60,
        maxChildSize: _kMaxExtent,
        snap: true,
        snapSizes: const <double>[_kInitialExtent, _kMaxExtent],
        expand: false,
        builder: (BuildContext sheetContext, ScrollController scrollController) {
          return ValueListenableBuilder<double>(
            valueListenable: _sheetExtentNotifier,
            builder: (BuildContext ctx, double extent, Widget? child) {
              final double expandProgress = ((extent - _kInitialExtent) /
                      (_kMaxExtent - _kInitialExtent))
                  .clamp(0.0, 1.0);
              final double topRadius =
                  KijijiTokens.sheetTopRadius * (1.0 - expandProgress);
              final double headerTopInset = topSafe * expandProgress;

              final bool showForm = !_isLoadingExisting &&
                  (_currentClaim == null ||
                      (!_currentClaim!.isPending && !_currentClaim!.isApproved));

              return ClipRRect(
                key: const Key('merchant_claim_sheet'),
                clipBehavior: Clip.antiAlias,
                borderRadius: BorderRadius.vertical(
                  top: Radius.circular(topRadius),
                ),
                child: Material(
                  color: KijijiTokens.surfacePaper,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      _buildHeader(topInset: headerTopInset),
                      const Divider(
                        height: 1,
                        thickness: 1,
                        color: KijijiTokens.hairlineWarm,
                      ),
                      Expanded(
                        child: ListView(
                          controller: scrollController,
                          padding: EdgeInsets.fromLTRB(
                            18,
                            18,
                            18,
                            bottomSafe + keyboardInset + 24,
                          ),
                          children: <Widget>[
                            if (_errorMessage != null) ...<Widget>[
                              _buildBanner(
                                key: const Key('merchant_claim_error_banner'),
                                icon: StiftIconId.alertCircle,
                                bgColor: KijijiTokens.statusDangerTint,
                                borderColor:
                                    KijijiTokens.statusDanger.withAlpha(90),
                                iconColor: KijijiTokens.statusDanger,
                                text: _errorMessage!,
                              ),
                              const SizedBox(height: 12),
                            ],
                            if (_infoMessage != null) ...<Widget>[
                              _buildBanner(
                                key: const Key('merchant_claim_info_banner'),
                                icon: StiftIconId.checkCircle,
                                bgColor: KijijiTokens.statusPositiveTint,
                                borderColor:
                                    KijijiTokens.statusPositive.withAlpha(90),
                                iconColor: KijijiTokens.statusPositive,
                                text: _infoMessage!,
                              ),
                              const SizedBox(height: 12),
                            ],
                            if (_isLoadingExisting)
                              const Padding(
                                padding: EdgeInsets.symmetric(vertical: 36),
                                child: Center(
                                  child: CircularProgressIndicator(
                                    color: KijijiTokens.surfaceEspresso,
                                  ),
                                ),
                              )
                            else ...<Widget>[
                              if (_currentClaim != null) ...<Widget>[
                                _buildClaimStatusCard(_currentClaim!),
                                if (showForm) const SizedBox(height: 16),
                              ],
                              if (showForm) _buildClaimForm(),
                            ],
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
              );
            },
          );
        },
      ),
    );
  }

  Widget _buildHeader({required double topInset}) {
    return Container(
      color: KijijiTokens.surfaceCardWhite,
      padding: EdgeInsets.only(top: topInset),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Padding(
            padding: const EdgeInsets.only(top: 10, bottom: 6),
            child: Center(
              child: Container(
                width: 40,
                height: 4,
                decoration: BoxDecoration(
                  color: KijijiTokens.surfaceCappuccino,
                  borderRadius: BorderRadius.circular(999),
                ),
              ),
            ),
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 8, 12),
            child: Row(
              children: <Widget>[
                Container(
                  width: 38,
                  height: 38,
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceSunGold,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: const Center(
                    child: KijijiStiftIcon(
                      StiftIconId.marketStall,
                      size: 20,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      Text(
                        _isOsmClaim
                            ? 'Claim OpenStreetMap Shop'
                            : 'Request Shop Verification',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      const Text(
                        'Verified in person by a community steward',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
                SizedBox(
                  width: 44,
                  height: 44,
                  child: IconButton(
                    key: const Key('merchant_claim_close_btn'),
                    tooltip: 'Close',
                    icon: const KijijiStiftIcon(
                      StiftIconId.close,
                      size: 20,
                      color: KijijiTokens.inkPrimary,
                    ),
                    onPressed: () {
                      final NavigatorState nav = Navigator.of(context);
                      if (nav.canPop()) nav.pop();
                    },
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildBanner({
    required Key key,
    required StiftIconId icon,
    required Color bgColor,
    required Color borderColor,
    required Color iconColor,
    required String text,
  }) {
    return Container(
      key: key,
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: bgColor,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: borderColor, width: 1),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          KijijiStiftIcon(icon, size: 18, color: iconColor),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              text,
              style: const TextStyle(
                fontSize: 12.5,
                height: 1.35,
                fontWeight: FontWeight.w600,
                color: KijijiTokens.inkPrimary,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildClaimStatusCard(MerchantVerificationClaimModel claim) {
    final Color pillBg;
    final Color pillFg;
    final String pillLabel;
    final StiftIconId statusIcon;

    if (claim.isPending) {
      pillBg = KijijiTokens.surfaceSunGold;
      pillFg = KijijiTokens.surfaceEspresso;
      pillLabel = 'Pending Steward Review';
      statusIcon = StiftIconId.hourglass;
    } else if (claim.isApproved) {
      pillBg = KijijiTokens.statusPositiveTint;
      pillFg = KijijiTokens.statusPositive;
      pillLabel = 'Verified · Approved';
      statusIcon = StiftIconId.verified;
    } else if (claim.isRejected) {
      pillBg = KijijiTokens.statusDangerTint;
      pillFg = KijijiTokens.statusDanger;
      pillLabel = 'Not Approved';
      statusIcon = StiftIconId.alertCircle;
    } else {
      pillBg = KijijiTokens.surfaceEditorialTint;
      pillFg = KijijiTokens.inkSecondary;
      pillLabel = 'Withdrawn';
      statusIcon = StiftIconId.info;
    }

    return Container(
      key: const Key('merchant_claim_status_card'),
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceCardWhite,
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        boxShadow: KijijiTokens.cardShadow,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Wrap(
            spacing: 8,
            runSpacing: 6,
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: <Widget>[
              Container(
                key: const Key('merchant_claim_status_pill'),
                padding:
                    const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                decoration: BoxDecoration(
                  color: pillBg,
                  borderRadius: BorderRadius.circular(999),
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    KijijiStiftIcon(statusIcon, size: 13, color: pillFg),
                    const SizedBox(width: 5),
                    Flexible(
                      child: Text(
                        pillLabel,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 11.5,
                          fontWeight: FontWeight.w800,
                          color: pillFg,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              if (claim.isOsmLinked)
                Container(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfacePaper,
                    borderRadius: BorderRadius.circular(999),
                    border: Border.all(color: KijijiTokens.surfaceCappuccino),
                  ),
                  child: const Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      KijijiStiftIcon(
                        StiftIconId.globe,
                        size: 11,
                        color: KijijiTokens.inkSecondary,
                      ),
                      SizedBox(width: 4),
                      Text(
                        'OpenStreetMap',
                        style: TextStyle(
                          fontSize: 10.5,
                          fontWeight: FontWeight.w700,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            claim.requestedShopName,
            style: const TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkPrimary,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            '${claim.requestedCategory} · ${claim.requestedLandmark}',
            style: const TextStyle(
              fontSize: 12.5,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          if (claim.isPending) ...<Widget>[
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: KijijiTokens.surfacePaper,
                borderRadius: BorderRadius.circular(14),
              ),
              child: const Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.shield,
                    size: 16,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'A community steward will verify your ownership in person before linking your Kijiji account — preventing impersonation.',
                      style: TextStyle(
                        fontSize: 12,
                        height: 1.35,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 14),
            SizedBox(
              height: 46,
              child: OutlinedButton.icon(
                key: const Key('merchant_claim_withdraw_btn'),
                onPressed: _isWithdrawing ? null : () => _withdrawClaim().ignore(),
                icon: _isWithdrawing
                    ? const SizedBox(
                        width: 16,
                        height: 16,
                        child: CircularProgressIndicator(
                          strokeWidth: 2,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                      )
                    : const KijijiStiftIcon(
                        StiftIconId.close,
                        size: 16,
                        color: KijijiTokens.surfaceEspresso,
                      ),
                label: const Text(
                  'Withdraw Request',
                  style: TextStyle(fontWeight: FontWeight.w800),
                ),
              ),
            ),
          ] else if (claim.isRejected &&
              claim.reviewReason.isNotEmpty) ...<Widget>[
            const SizedBox(height: 10),
            Text(
              'Steward note: ${claim.reviewReason}',
              style: const TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w600,
                color: KijijiTokens.statusDanger,
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildClaimForm() {
    final MarketMerchantItem? osm = widget.osmMerchant;
    return Container(
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: KijijiTokens.surfaceCardWhite,
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        boxShadow: KijijiTokens.cardShadow,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          if (osm != null) ...<Widget>[
            Container(
              key: const Key('merchant_claim_osm_summary'),
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: KijijiTokens.surfacePaper,
                borderRadius: BorderRadius.circular(16),
                border: Border.all(color: KijijiTokens.surfaceCappuccino),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Row(
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.globe,
                        size: 14,
                        color: KijijiTokens.inkSecondary,
                      ),
                      const SizedBox(width: 6),
                      const Expanded(
                        child: Text(
                          'OpenStreetMap · Existing Listing',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 11.5,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.inkSecondary,
                          ),
                        ),
                      ),
                      if (osm.osmNodeId != null) ...<Widget>[
                        const SizedBox(width: 8),
                        Text(
                          '#${osm.osmNodeId}',
                          style: const TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkMuted,
                            fontFeatures: KijijiTokens.tabularFigures,
                          ),
                        ),
                      ],
                    ],
                  ),
                  const SizedBox(height: 8),
                  Text(
                    osm.name,
                    style: const TextStyle(
                      fontSize: 16,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    osm.specialty,
                    style: const TextStyle(
                      fontSize: 12.5,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Row(
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.location,
                        size: 13,
                        color: KijijiTokens.inkMuted,
                      ),
                      const SizedBox(width: 4),
                      Expanded(
                        child: Text(
                          osm.neighborhood,
                          style: const TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkMuted,
                          ),
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: KijijiTokens.surfaceEditorialTint,
                borderRadius: BorderRadius.circular(14),
              ),
              child: const Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.shield,
                    size: 16,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'A community steward will verify your ownership in person before linking your Kijiji account — preventing impersonation.',
                      style: TextStyle(
                        fontSize: 12,
                        height: 1.35,
                        fontWeight: FontWeight.w600,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ] else ...<Widget>[
            const Text(
              'Shop Details',
              style: TextStyle(
                fontSize: 15,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.inkPrimary,
              ),
            ),
            const SizedBox(height: 6),
            const Text(
              'Tell your community stewards about your local Bitcoin shop so they can verify you in person and place your public shop pin.',
              style: TextStyle(
                fontSize: 12.5,
                height: 1.35,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 14),
            TextField(
              key: const Key('merchant_claim_shop_name_field'),
              controller: _shopNameController,
              enabled: !_isSubmitting,
              maxLength: 64,
              decoration: InputDecoration(
                labelText: 'Shop Name',
                hintText: 'e.g. Kilifi Sats Grocer',
                filled: true,
                fillColor: KijijiTokens.surfacePaper,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
            const SizedBox(height: 8),
            const Text(
              'Category',
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: _kCategories.map((({String id, String label}) cat) {
                final bool selected = _selectedCategory == cat.id;
                return ChoiceChip(
                  key: Key('merchant_claim_category_${cat.id}'),
                  label: Text(cat.label),
                  showCheckmark: false,
                  selected: selected,
                  selectedColor: KijijiTokens.surfaceEspresso,
                  backgroundColor: KijijiTokens.surfacePaper,
                  side: BorderSide.none,
                  labelStyle: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w800,
                    color: selected
                        ? const Color(0xFFFFFFFF)
                        : KijijiTokens.inkPrimary,
                  ),
                  onSelected: _isSubmitting
                      ? null
                      : (_) => setState(() => _selectedCategory = cat.id),
                );
              }).toList(),
            ),
            const SizedBox(height: 14),
            TextField(
              key: const Key('merchant_claim_landmark_field'),
              controller: _landmarkController,
              enabled: !_isSubmitting,
              maxLength: 96,
              decoration: InputDecoration(
                labelText: 'Public Street or Landmark',
                hintText: 'e.g. Near Main Market Stage, Opposite Post Office',
                helperText: 'Public landmark only · Never enter GPS coordinates',
                filled: true,
                fillColor: KijijiTokens.surfacePaper,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
          ],
          const SizedBox(height: 16),
          const Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                'Note for Community Stewards',
                style: TextStyle(
                  fontSize: 13.5,
                  fontWeight: FontWeight.w800,
                  color: KijijiTokens.inkPrimary,
                ),
              ),
              SizedBox(height: 5),
              DecoratedBox(
                decoration: BoxDecoration(
                  color: KijijiTokens.surfacePaper,
                  borderRadius: BorderRadius.all(Radius.circular(999)),
                ),
                child: Padding(
                  padding: EdgeInsets.symmetric(horizontal: 9, vertical: 3),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      KijijiStiftIcon(
                        StiftIconId.padlock,
                        size: 11,
                        color: KijijiTokens.inkSecondary,
                      ),
                      SizedBox(width: 5),
                      Flexible(
                        child: Text(
                          'Private · Only visible to community stewards',
                          style: TextStyle(
                            fontSize: 10.5,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.inkSecondary,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          TextField(
            key: const Key('merchant_claim_steward_note_field'),
            controller: _stewardNoteController,
            enabled: !_isSubmitting,
            maxLength: 280,
            maxLines: 3,
            minLines: 2,
            decoration: InputDecoration(
              hintText: 'Optional · e.g. Ask for Faith at the front desk',
              filled: true,
              fillColor: KijijiTokens.surfacePaper,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(14),
                borderSide: BorderSide.none,
              ),
            ),
          ),
          const SizedBox(height: 14),
          SizedBox(
            height: 50,
            child: FilledButton.icon(
              key: const Key('merchant_claim_submit_btn'),
              onPressed: _isSubmitting ? null : () => _submitClaim().ignore(),
              style: FilledButton.styleFrom(
                backgroundColor: KijijiTokens.surfaceEspresso,
                foregroundColor: const Color(0xFFFFFFFF),
              ),
              icon: _isSubmitting
                  ? const SizedBox(
                      width: 18,
                      height: 18,
                      child: CircularProgressIndicator(
                        strokeWidth: 2.2,
                        color: Color(0xFFFFFFFF),
                      ),
                    )
                  : const KijijiStiftIcon(
                      StiftIconId.verified,
                      size: 18,
                      color: KijijiTokens.surfaceSunGold,
                    ),
              label: Text(
                _isOsmClaim
                    ? 'Request Ownership Verification'
                    : 'Submit Verification Request',
                style: const TextStyle(
                  fontSize: 14.5,
                  fontWeight: FontWeight.w800,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
