/// Interactive Slice 4 Compose Bottom Sheets:
/// - `TownsquareComposeSheet`: Scope-aware Nostr post / Merchant Discount composer
/// - `MarketAddProductSheet`: Live Market product listing publisher
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi` or `lib/core/security/` imports.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';

Future<void> showTownsquareComposeSheet({
  required BuildContext context,
  required TownsquareScope scope,
  required String communityShortName,
  required TownsquarePublishResult Function({
    required String content,
    int? discountPercent,
  }) onPublish,
}) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    backgroundColor: BitcoinBabiesTokens.surfaceCardWhite,
    shape: const RoundedRectangleBorder(
      borderRadius: BorderRadius.vertical(
        top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius),
      ),
    ),
    builder: (BuildContext sheetContext) {
      return TownsquareComposeSheet(
        scope: scope,
        communityShortName: communityShortName,
        onPublish: onPublish,
      );
    },
  );
}

class TownsquareComposeSheet extends StatefulWidget {
  const TownsquareComposeSheet({
    super.key,
    required this.scope,
    required this.communityShortName,
    required this.onPublish,
  });

  final TownsquareScope scope;
  final String communityShortName;
  final TownsquarePublishResult Function({
    required String content,
    int? discountPercent,
  }) onPublish;

  @override
  State<TownsquareComposeSheet> createState() => _TownsquareComposeSheetState();
}

class _TownsquareComposeSheetState extends State<TownsquareComposeSheet> {
  final TextEditingController _contentController = TextEditingController();
  bool _isDiscount = false;
  int _discountPercent = 15;
  String? _error;
  String? _errorTraceId;

  bool get _isInternational => widget.scope == TownsquareScope.international;

  @override
  void didUpdateWidget(covariant TownsquareComposeSheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (_isInternational && _isDiscount) {
      _isDiscount = false;
    }
  }

  @override
  void dispose() {
    _contentController.dispose();
    super.dispose();
  }

  void _submit() {
    final bool effectiveDiscount = !_isInternational && _isDiscount;
    final TownsquarePublishResult res = widget.onPublish(
      content: _contentController.text.trim(),
      discountPercent: effectiveDiscount ? _discountPercent : null,
    );
    if (res.success) {
      Navigator.of(context).pop();
      return;
    }
    setState(() {
      _error = res.errorCode != null
          ? '${res.message} (${res.errorCode})'
          : res.message;
      _errorTraceId = res.traceId;
    });
  }

  @override
  Widget build(BuildContext context) {
    final bool isInternational = _isInternational;
    final bool showDiscount = !isInternational && _isDiscount;
    final double maxH = MediaQuery.of(context).size.height * 0.85;

    return ConstrainedBox(
      key: const Key('townsquare_compose_sheet'),
      constraints: BoxConstraints(maxHeight: maxH),
      child: SingleChildScrollView(
        padding: EdgeInsets.fromLTRB(
          18,
          16,
          18,
          MediaQuery.of(context).viewInsets.bottom + 24,
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Center(
              child: Container(
                width: 40,
                height: 4,
                margin: const EdgeInsets.only(bottom: 12),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.surfaceCappuccino,
                  borderRadius: BorderRadius.circular(999),
                ),
              ),
            ),
            const Text(
              'New Townsquare Post',
              style: TextStyle(
                fontSize: 17,
                fontWeight: FontWeight.w800,
                color: BitcoinBabiesTokens.inkPrimary,
              ),
            ),
            const SizedBox(height: 8),
            // Explicit NIP-70 Scope Badge
            Container(
              key: const Key('compose_scope_badge'),
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
              decoration: BoxDecoration(
                color: isInternational
                    ? BitcoinBabiesTokens.statusCautionTint
                    : BitcoinBabiesTokens.surfaceSunGold,
                borderRadius: BorderRadius.circular(999),
              ),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Icon(
                    isInternational
                        ? Icons.public_outlined
                        : Icons.shield_outlined,
                    size: 15,
                    color: isInternational
                        ? BitcoinBabiesTokens.statusCaution
                        : BitcoinBabiesTokens.surfaceEspresso,
                  ),
                  const SizedBox(width: 6),
                  Flexible(
                    child: Text(
                      isInternational
                          ? 'International · Public Worldwide'
                          : '${widget.communityShortName} · Community Relay',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 11.5,
                        fontWeight: FontWeight.w800,
                        color: isInternational
                            ? BitcoinBabiesTokens.statusCaution
                            : BitcoinBabiesTokens.surfaceEspresso,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: <Widget>[
                ChoiceChip(
                  key: const Key('compose_kind_note'),
                  label: const Text('Normal Note'),
                  selected: !showDiscount,
                  selectedColor: BitcoinBabiesTokens.surfaceSunGold,
                  backgroundColor: BitcoinBabiesTokens.surfacePaper,
                  side: BorderSide.none,
                  onSelected: (_) => setState(() => _isDiscount = false),
                ),
                if (!isInternational)
                  ChoiceChip(
                    key: const Key('compose_kind_discount'),
                    label: const Text('Merchant Discount'),
                    selected: showDiscount,
                    selectedColor: BitcoinBabiesTokens.surfaceSunGold,
                    backgroundColor: BitcoinBabiesTokens.surfacePaper,
                    side: BorderSide.none,
                    onSelected: (_) => setState(() => _isDiscount = true),
                  ),
              ],
            ),
            if (showDiscount) ...<Widget>[
              const SizedBox(height: 10),
              Wrap(
                spacing: 8,
                children: const <int>[10, 15, 20].map((int pct) {
                  return ChoiceChip(
                    key: Key('compose_discount_$pct'),
                    label: Text('$pct% OFF'),
                    selected: _discountPercent == pct,
                    selectedColor: BitcoinBabiesTokens.accentBitcoin,
                    backgroundColor: BitcoinBabiesTokens.surfacePaper,
                    side: BorderSide.none,
                    onSelected: (_) => setState(() => _discountPercent = pct),
                  );
                }).toList(),
              ),
            ],
            const SizedBox(height: 12),
            TextField(
              key: const Key('compose_post_content_input'),
              controller: _contentController,
              maxLines: 4,
              minLines: 3,
              decoration: InputDecoration(
                hintText: showDiscount
                    ? 'Describe your Spark sats deal for Kimbo neighbors…'
                    : 'Share a community update, market tip, or hello…',
                filled: true,
                fillColor: BitcoinBabiesTokens.surfaceEditorialTint,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
            if (_error != null) ...<Widget>[
              const SizedBox(height: 8),
              Container(
                key: const Key('compose_error_banner'),
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.statusDangerTint,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      _error!,
                      style: const TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w700,
                        color: BitcoinBabiesTokens.statusDanger,
                      ),
                    ),
                    if (_errorTraceId != null &&
                        _errorTraceId!.isNotEmpty) ...<Widget>[
                      const SizedBox(height: 4),
                      Directionality(
                        textDirection: TextDirection.ltr,
                        child: Text(
                          'trace_id: ${_errorTraceId!}',
                          key: const Key('compose_error_trace_id'),
                          style: const TextStyle(
                            fontSize: 11,
                            fontFamily: 'monospace',
                            color: BitcoinBabiesTokens.inkSecondary,
                          ),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ],
            const SizedBox(height: 14),
            SizedBox(
              width: double.infinity,
              child: FilledButton(
                key: const Key('compose_publish_btn'),
                onPressed: _submit,
                child: Text(
                  showDiscount
                      ? 'Publish $_discountPercent% OFF Deal'
                      : 'Publish to Townsquare',
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

Future<void> showMarketAddProductSheet({
  required BuildContext context,
  required void Function({
    required String name,
    required int priceSats,
    required String category,
    required bool hasTenPercentDeal,
  }) onAddProduct,
}) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    backgroundColor: BitcoinBabiesTokens.surfaceCardWhite,
    shape: const RoundedRectangleBorder(
      borderRadius: BorderRadius.vertical(
        top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius),
      ),
    ),
    builder: (BuildContext sheetContext) {
      return MarketAddProductSheet(onAddProduct: onAddProduct);
    },
  );
}

class MarketAddProductSheet extends StatefulWidget {
  const MarketAddProductSheet({
    super.key,
    required this.onAddProduct,
  });

  final void Function({
    required String name,
    required int priceSats,
    required String category,
    required bool hasTenPercentDeal,
  }) onAddProduct;

  @override
  State<MarketAddProductSheet> createState() => _MarketAddProductSheetState();
}

class _MarketAddProductSheetState extends State<MarketAddProductSheet> {
  static const List<String> _categories = <String>[
    'Produce',
    'Pantry',
    'Craft',
    'Services',
  ];

  final TextEditingController _nameController = TextEditingController();
  final TextEditingController _priceController =
      TextEditingController(text: '3000');
  String _selectedCategory = 'Produce';
  bool _hasTenPercentDeal = false;
  String? _error;

  @override
  void dispose() {
    _nameController.dispose();
    _priceController.dispose();
    super.dispose();
  }

  void _submit() {
    final String name = _nameController.text.trim();
    final int price = int.tryParse(_priceController.text.trim()) ?? 0;
    if (name.isEmpty) {
      setState(() => _error = 'Enter a product name.');
      return;
    }
    if (price <= 0) {
      setState(() => _error = 'Enter a valid price in sats.');
      return;
    }
    widget.onAddProduct(
      name: name,
      priceSats: price,
      category: _selectedCategory,
      hasTenPercentDeal: _hasTenPercentDeal,
    );
    Navigator.of(context).pop();
  }

  @override
  Widget build(BuildContext context) {
    final double maxH = MediaQuery.of(context).size.height * 0.85;
    return ConstrainedBox(
      key: const Key('market_add_product_sheet'),
      constraints: BoxConstraints(maxHeight: maxH),
      child: SingleChildScrollView(
        padding: EdgeInsets.fromLTRB(
          18,
          16,
          18,
          MediaQuery.of(context).viewInsets.bottom + 24,
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Center(
              child: Container(
                width: 40,
                height: 4,
                margin: const EdgeInsets.only(bottom: 12),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.surfaceCappuccino,
                  borderRadius: BorderRadius.circular(999),
                ),
              ),
            ),
            const Text(
              'Add Market Product',
              style: TextStyle(
                fontSize: 17,
                fontWeight: FontWeight.w800,
                color: BitcoinBabiesTokens.inkPrimary,
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              key: const Key('market_product_name_input'),
              controller: _nameController,
              decoration: InputDecoration(
                labelText: 'Product Name',
                hintText: 'e.g., Fresh Avocado Crate',
                filled: true,
                fillColor: BitcoinBabiesTokens.surfaceEditorialTint,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              key: const Key('market_product_price_input'),
              controller: _priceController,
              keyboardType: TextInputType.number,
              decoration: InputDecoration(
                labelText: 'Price (sats)',
                filled: true,
                fillColor: BitcoinBabiesTokens.surfaceEditorialTint,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
            const SizedBox(height: 12),
            const Text(
              'Category',
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w800,
                color: BitcoinBabiesTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 6),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: _categories.map((String cat) {
                return ChoiceChip(
                  key: Key('market_cat_$cat'),
                  label: Text(cat),
                  selected: _selectedCategory == cat,
                  selectedColor: BitcoinBabiesTokens.surfaceSunGold,
                  backgroundColor: BitcoinBabiesTokens.surfacePaper,
                  side: BorderSide.none,
                  onSelected: (_) => setState(() => _selectedCategory = cat),
                );
              }).toList(),
            ),
            const SizedBox(height: 8),
            SwitchListTile(
              key: const Key('market_deal_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text(
                'Offer -10% Sats Deal',
                style: TextStyle(
                  fontSize: 13.5,
                  fontWeight: FontWeight.w700,
                  color: BitcoinBabiesTokens.inkPrimary,
                ),
              ),
              activeThumbColor: BitcoinBabiesTokens.accentBitcoin,
              value: _hasTenPercentDeal,
              onChanged: (bool v) => setState(() => _hasTenPercentDeal = v),
            ),
            if (_error != null) ...<Widget>[
              const SizedBox(height: 6),
              Text(
                _error!,
                key: const Key('market_product_error_banner'),
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: BitcoinBabiesTokens.statusDanger,
                ),
              ),
            ],
            const SizedBox(height: 12),
            SizedBox(
              width: double.infinity,
              child: FilledButton(
                key: const Key('market_publish_product_btn'),
                onPressed: _submit,
                child: const Text('Publish Product to Market'),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
