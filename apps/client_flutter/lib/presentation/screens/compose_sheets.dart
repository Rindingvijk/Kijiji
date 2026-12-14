/// Interactive Slice 4 Compose Bottom Sheets:
/// - `TownsquareComposeSheet`: Scope-aware Nostr post / Merchant Discount composer
/// - `MarketAddProductSheet`: Live Market product listing publisher
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi` or `lib/core/security/` imports.

import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/rounded_sheet.dart';

Future<void> showTownsquareComposeSheet({
  required BuildContext context,
  required TownsquareScope scope,
  required String communityShortName,
  required TownsquarePublishResult Function({
    required String content,
    int? discountPercent,
  }) onPublish,
}) {
  return showRoundedCommunitySheet<void>(
    context: context,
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

    return RoundedSheetFrame(
      key: const Key('townsquare_compose_sheet'),
      title: 'New Townsquare Post',
      maxHeightFraction: 0.85,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          // Explicit Community vs International Scope Badge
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
                    ? 'Describe your Bitcoin deal for local neighbors…'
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
    );
  }
}

Future<void> showMarketAddProductSheet({
  required BuildContext context,
  required HomeSnapshot snapshot,
  required MarketListingPublishResult Function({
    required String title,
    required String description,
    required int priceSats,
    required String priceAmountStr,
    required String currency,
    String? category,
    String? discountLabel,
    Uint8List? photoBytes,
  }) onPublishListing,
}) {
  return showRoundedCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return MarketAddProductSheet(
        snapshot: snapshot,
        onPublishListing: onPublishListing,
      );
    },
  );
}

class MarketAddProductSheet extends StatefulWidget {
  const MarketAddProductSheet({
    super.key,
    required this.snapshot,
    required this.onPublishListing,
  });

  final HomeSnapshot snapshot;
  final MarketListingPublishResult Function({
    required String title,
    required String description,
    required int priceSats,
    required String priceAmountStr,
    required String currency,
    String? category,
    String? discountLabel,
    Uint8List? photoBytes,
  }) onPublishListing;

  @override
  State<MarketAddProductSheet> createState() => _MarketAddProductSheetState();
}

class _MarketAddProductSheetState extends State<MarketAddProductSheet> {
  static const List<({String label, String keySuffix})> _categoryOptions =
      <({String label, String keySuffix})>[
    (label: 'Food & Groceries', keySuffix: 'food_groceries'),
    (label: 'Goods', keySuffix: 'goods'),
    (label: 'Services', keySuffix: 'services'),
    (label: 'Crafts', keySuffix: 'crafts'),
    (label: 'Electronics', keySuffix: 'electronics'),
    (label: 'Other', keySuffix: 'other'),
  ];

  final TextEditingController _nameController = TextEditingController();
  final TextEditingController _descriptionController = TextEditingController();
  final TextEditingController _priceController = TextEditingController();
  final TextEditingController _discountController = TextEditingController();

  late bool _isSatsUnit;
  String? _selectedCategory;
  Uint8List? _pickedPhotoBytes;
  bool _isPickingPhoto = false;
  String? _error;
  String? _errorTraceId;

  bool get _isSatsOnlyLocked =>
      widget.snapshot.rateFreshness ==
          RateFreshnessBand.suppressedSatsOnly24h ||
      widget.snapshot.satsPerFiatMajorX100 <= 0;

  @override
  void initState() {
    super.initState();
    _isSatsUnit = _isSatsOnlyLocked;
    _priceController.text = _isSatsUnit ? '3500' : '350';
  }

  @override
  void dispose() {
    _zeroizeAndClearPickedPhoto();
    _nameController.dispose();
    _descriptionController.dispose();
    _priceController.dispose();
    _discountController.dispose();
    super.dispose();
  }

  void _zeroizeAndClearPickedPhoto() {
    AppRuntimeFacade.zeroizeByteBuffer(_pickedPhotoBytes);
    _pickedPhotoBytes = null;
  }

  /// Deterministic integer fixed-point parsing: local fiat decimal -> minor units (×100).
  int? _parseFiatMinor(String raw) {
    final String clean = raw.trim().replaceAll(',', '');
    if (clean.isEmpty) return null;
    if (!RegExp(r'^[0-9]+(?:\.[0-9]{1,2})?$').hasMatch(clean)) {
      return null;
    }
    final List<String> parts = clean.split('.');
    final int? major = int.tryParse(parts[0]);
    if (major == null || major < 0 || major > 999999999999) return null;
    int minor = 0;
    if (parts.length == 2) {
      final String frac = parts[1];
      minor = frac.length == 1
          ? (int.tryParse(frac) ?? 0) * 10
          : (int.tryParse(frac) ?? 0);
    }
    return major * 100 + minor;
  }

  int _fiatMinorToSats(int fiatMinor) {
    final int rate = widget.snapshot.satsPerFiatMajorX100;
    if (rate <= 0 || fiatMinor <= 0) return 0;
    return (fiatMinor * rate + 5000) ~/ 10000;
  }

  int _satsToFiatMinor(int sats) {
    final int rate = widget.snapshot.satsPerFiatMajorX100;
    if (rate <= 0 || sats <= 0) return 0;
    return (sats * 10000 + rate ~/ 2) ~/ rate;
  }

  String _formatFiatMinor(int minor) {
    final int major = minor ~/ 100;
    final int rem = minor % 100;
    if (rem == 0) return formatGroupedInt(major);
    return '${formatGroupedInt(major)}.${rem.toString().padLeft(2, '0')}';
  }

  String _formatFiatMinorAsInput(int minor) {
    if (minor <= 0) return '';
    final int major = minor ~/ 100;
    final int rem = minor % 100;
    if (rem == 0) return '$major';
    if (rem % 10 == 0) return '$major.${rem ~/ 10}';
    return '$major.${rem.toString().padLeft(2, '0')}';
  }

  int? get _computedPriceSats {
    final String raw = _priceController.text.trim().replaceAll(',', '');
    if (raw.isEmpty) return null;
    if (_isSatsUnit) {
      if (!RegExp(r'^[0-9]+$').hasMatch(raw)) return null;
      return int.tryParse(raw);
    }
    final int? fiatMinor = _parseFiatMinor(raw);
    if (fiatMinor == null || fiatMinor <= 0) return null;
    return _fiatMinorToSats(fiatMinor);
  }

  String _liveConversionPreviewText() {
    final int? sats = _computedPriceSats;
    if (sats == null || sats <= 0) {
      return _isSatsUnit
          ? 'Enter price in sats'
          : 'Enter price in ${widget.snapshot.fiatCurrency}';
    }
    if (_isSatsOnlyLocked) {
      return '${formatGroupedInt(sats)} sats';
    }
    if (_isSatsUnit) {
      final int fiatMinor = _satsToFiatMinor(sats);
      return '≈ ${_formatFiatMinor(fiatMinor)} ${widget.snapshot.fiatCurrency}';
    }
    return '≈ ${formatGroupedInt(sats)} sats';
  }

  void _togglePriceUnit() {
    if (_isSatsOnlyLocked) return;
    final int? currentSats = _computedPriceSats;
    setState(() {
      _error = null;
      _errorTraceId = null;
      if (_isSatsUnit) {
        _isSatsUnit = false;
        _priceController.text = currentSats != null && currentSats > 0
            ? _formatFiatMinorAsInput(_satsToFiatMinor(currentSats))
            : '';
      } else {
        _isSatsUnit = true;
        _priceController.text =
            currentSats != null && currentSats > 0 ? '$currentSats' : '';
      }
    });
  }

  Future<void> _pickPhoto() async {
    if (_isPickingPhoto) return;
    setState(() => _isPickingPhoto = true);
    try {
      final PickedProfileImage? picked = await ProfileImagePicker.pickImage();
      if (!mounted) {
        if (picked != null) {
          AppRuntimeFacade.zeroizeByteBuffer(picked.bytes);
        }
        return;
      }
      if (picked == null) {
        setState(() => _isPickingPhoto = false);
        return;
      }
      // Take an owned copy & zeroize both any prior photo and the temporary picker buffer (`SEC-FT2-05`)
      final Uint8List ownedCopy = Uint8List.fromList(picked.bytes);
      AppRuntimeFacade.zeroizeByteBuffer(picked.bytes);
      setState(() {
        _zeroizeAndClearPickedPhoto();
        _pickedPhotoBytes = ownedCopy;
        _isPickingPhoto = false;
        _error = null;
        _errorTraceId = null;
      });
    } on ImageValidationException catch (e) {
      if (!mounted) return;
      setState(() {
        _isPickingPhoto = false;
        _error = '${e.message} (${e.errorCode})';
        _errorTraceId = 'img-guard-${e.errorCode.toLowerCase()}';
      });
    } on FormatException catch (e) {
      if (!mounted) return;
      setState(() {
        _isPickingPhoto = false;
        _error = '${e.message} (IMAGE_FORMAT_UNSUPPORTED)';
        _errorTraceId = 'img-guard-format';
      });
    } finally {
      if (mounted && _isPickingPhoto) {
        setState(() => _isPickingPhoto = false);
      }
    }
  }

  void _removePhoto() {
    setState(() {
      _zeroizeAndClearPickedPhoto();
    });
  }

  void _submit() {
    final String title = _nameController.text.trim();
    if (title.isEmpty || title.runes.length > 80) {
      setState(() {
        _error = 'Enter a product name (up to 80 characters).';
        _errorTraceId = null;
      });
      return;
    }

    final String description = _descriptionController.text.trim();
    if (description.runes.length > 500) {
      setState(() {
        _error = 'Short description must be 500 characters or fewer.';
        _errorTraceId = null;
      });
      return;
    }

    final int? priceSats = _computedPriceSats;
    if (priceSats == null ||
        priceSats < 1 ||
        priceSats > maxBolt11AmountSats) {
      setState(() {
        _error =
            'Enter a valid price between 1 sat and 100,000,000 sats.';
        _errorTraceId = null;
      });
      return;
    }

    final String rawDiscount = _discountController.text.trim();
    final String? discountLabel = rawDiscount.isEmpty ? null : rawDiscount;
    if (discountLabel != null) {
      if (discountLabel.runes.length > 28) {
        setState(() {
          _error = 'Discount badge must be 28 characters or fewer.';
          _errorTraceId = null;
        });
        return;
      }
      if (AppRuntimeFacade.containsReservedMarketDiscountWord(discountLabel)) {
        setState(() {
          _error =
              'Discount badges cannot include reserved words like Verified, Official, Steward, Admin, or Moderator.';
          _errorTraceId = 'mkt-discount-guard';
        });
        return;
      }
    }

    final bool forceSatsUnit = _isSatsUnit || _isSatsOnlyLocked;
    final int? fiatMinor =
        forceSatsUnit ? null : _parseFiatMinor(_priceController.text);
    // Canonicalize fiat amounts (strip leading zeros & trailing `.00`) and fall back to
    // canonical `SAT` for sub-1-unit fiat inputs (`fiatMinor < 100`) so every published
    // `price_amount_str` matches Rust `^[1-9][0-9]{0,11}(\.[0-9]{1,2})?$` (`CR-FT2-06`).
    final bool submitInFiat =
        !forceSatsUnit && fiatMinor != null && fiatMinor >= 100;
    final String effectiveCurrency =
        submitInFiat ? widget.snapshot.fiatCurrency : 'SAT';
    final String effectiveAmountStr = submitInFiat
        ? (fiatMinor % 100 == 0
            ? '${fiatMinor ~/ 100}'
            : '${fiatMinor ~/ 100}.${(fiatMinor % 100).toString().padLeft(2, '0')}')
        : '$priceSats';

    final MarketListingPublishResult res = widget.onPublishListing(
      title: title,
      description: description,
      priceSats: priceSats,
      priceAmountStr: effectiveAmountStr,
      currency: effectiveCurrency,
      category: _selectedCategory,
      discountLabel: discountLabel,
      photoBytes: _pickedPhotoBytes,
    );
    if (res.success) {
      _zeroizeAndClearPickedPhoto();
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

  InputDecoration _softInput({
    required String label,
    String? hint,
  }) {
    return InputDecoration(
      labelText: label,
      hintText: hint,
      filled: true,
      fillColor: BitcoinBabiesTokens.surfaceEditorialTint,
      isDense: true,
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(14),
        borderSide: BorderSide.none,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final String unitLabel =
        _isSatsUnit ? 'sats' : widget.snapshot.fiatCurrency;

    return RoundedSheetFrame(
      key: const Key('market_add_product_sheet'),
      title: 'Add Market Listing',
      maxHeightFraction: 0.90,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          // Warm Paper Community Market Scope Pill (Sun-Gold strictly reserved for Verified Merchants!)
          Container(
            key: const Key('market_compose_scope_badge'),
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.surfacePaper,
              borderRadius: BorderRadius.circular(999),
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                const Icon(
                  Icons.storefront_outlined,
                  size: 15,
                  color: BitcoinBabiesTokens.accentBitcoin,
                ),
                const SizedBox(width: 6),
                Flexible(
                  child: Text(
                    '${widget.snapshot.communityShortName} · Community Market',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w800,
                      color: BitcoinBabiesTokens.inkPrimary,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),

          // Product Photo Upload Row (72x72 rounded 14dp preview + Upload Photo / Remove)
          Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: <Widget>[
              Container(
                key: const Key('market_compose_photo_preview'),
                width: 72,
                height: 72,
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.surfaceEditorialTint,
                  borderRadius: BorderRadius.circular(14),
                ),
                clipBehavior: Clip.antiAlias,
                alignment: Alignment.center,
                child: _pickedPhotoBytes != null
                    ? Image.memory(
                        _pickedPhotoBytes!,
                        width: 72,
                        height: 72,
                        fit: BoxFit.cover,
                        gaplessPlayback: true,
                      )
                    : const Icon(
                        Icons.storefront_outlined,
                        size: 26,
                        color: BitcoinBabiesTokens.accentBitcoin,
                      ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: <Widget>[
                    OutlinedButton.icon(
                      key: const Key('market_upload_photo_btn'),
                      onPressed: _isPickingPhoto ? null : _pickPhoto,
                      style: OutlinedButton.styleFrom(
                        minimumSize: const Size(44, 44),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 10,
                        ),
                      ),
                      icon: const Icon(Icons.add_a_photo_outlined, size: 17),
                      label: const Text('Upload Photo'),
                    ),
                    if (_pickedPhotoBytes != null)
                      TextButton(
                        key: const Key('market_remove_photo_btn'),
                        onPressed: _removePhoto,
                        style: TextButton.styleFrom(
                          minimumSize: const Size(44, 44),
                          foregroundColor: BitcoinBabiesTokens.inkSecondary,
                        ),
                        child: const Text('Remove'),
                      ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          const Row(
            key: Key('market_photo_privacy_note'),
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Icon(
                Icons.shield_outlined,
                size: 14,
                color: BitcoinBabiesTokens.statusPositive,
              ),
              SizedBox(width: 5),
              Expanded(
                child: Text(
                  'Location info is automatically removed from photos.',
                  style: TextStyle(
                    fontSize: 11.5,
                    color: BitcoinBabiesTokens.inkSecondary,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),

          // Product Name (required, <= 80 chars)
          TextField(
            key: const Key('market_product_name_input'),
            controller: _nameController,
            maxLength: 80,
            decoration: _softInput(
              label: 'Product Name',
              hint: 'e.g. Fresh Avocado Crate',
            ),
          ),
          const SizedBox(height: 8),

          // Short Description (optional, <= 500 chars + tabular counter)
          TextField(
            key: const Key('market_product_description_input'),
            controller: _descriptionController,
            minLines: 2,
            maxLines: 4,
            maxLength: 500,
            decoration: _softInput(
              label: 'Short Description',
              hint: 'Size, quality, or pickup details…',
            ),
          ),
          const SizedBox(height: 8),

          // Price in Local Currency KES <-> sats (defaults to KES)
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Expanded(
                child: TextField(
                  key: const Key('market_product_price_input'),
                  controller: _priceController,
                  keyboardType: _isSatsUnit
                      ? TextInputType.number
                      : const TextInputType.numberWithOptions(decimal: true),
                  onChanged: (_) => setState(() {}),
                  decoration: _softInput(
                    label: 'Price ($unitLabel)',
                    hint: _isSatsUnit ? '3500' : '350',
                  ),
                ),
              ),
              const SizedBox(width: 8),
              OutlinedButton.icon(
                key: const Key('market_price_unit_toggle_btn'),
                onPressed: _isSatsOnlyLocked ? null : _togglePriceUnit,
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(44, 46),
                  backgroundColor: BitcoinBabiesTokens.surfacePaper,
                  side: BorderSide.none,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 10,
                  ),
                ),
                icon: const Icon(Icons.swap_horiz, size: 17),
                label: Text(
                  unitLabel,
                  maxLines: 1,
                  softWrap: false,
                  style: const TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w800,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 4),
          Directionality(
            textDirection: TextDirection.ltr,
            child: Text(
              _liveConversionPreviewText(),
              key: const Key('market_price_live_preview'),
              style: const TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w700,
                color: BitcoinBabiesTokens.inkSecondary,
                fontFeatures: BitcoinBabiesTokens.tabularFigures,
              ),
            ),
          ),
          if (widget.snapshot.rateFreshness ==
              RateFreshnessBand.staleAmberWarn) ...<Widget>[
            const SizedBox(height: 4),
            const Text(
              'Exchange rate is over 1 hour old',
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w700,
                color: BitcoinBabiesTokens.statusCaution,
              ),
            ),
          ] else if (_isSatsOnlyLocked) ...<Widget>[
            const SizedBox(height: 4),
            const Text(
              'Sats-only safety mode (rate > 24h old)',
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w700,
                color: BitcoinBabiesTokens.statusCaution,
              ),
            ),
          ],
          const SizedBox(height: 12),

          // Optional Broad Community Categories (NONE forced; tap again to clear)
          const Text(
            'Category (optional)',
            style: TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w800,
              color: BitcoinBabiesTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 2),
          const Text(
            'Tap to select, tap again to clear',
            style: TextStyle(
              fontSize: 11,
              color: BitcoinBabiesTokens.inkMuted,
            ),
          ),
          const SizedBox(height: 6),
          Wrap(
            spacing: 8,
            runSpacing: 6,
            children: _categoryOptions.map((option) {
              final bool selected = _selectedCategory == option.label;
              return ChoiceChip(
                key: Key('market_cat_${option.keySuffix}'),
                label: Text(option.label),
                selected: selected,
                selectedColor: BitcoinBabiesTokens.surfaceEspresso,
                labelStyle: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: selected
                      ? const Color(0xFFFFFFFF)
                      : BitcoinBabiesTokens.inkPrimary,
                ),
                backgroundColor: BitcoinBabiesTokens.surfacePaper,
                side: BorderSide.none,
                onSelected: (_) => setState(() {
                  _selectedCategory = selected ? null : option.label;
                }),
              );
            }).toList(),
          ),
          const SizedBox(height: 12),

          // Optional Free-Text Discount Badge (replaces forced -10% Sats switch!)
          TextField(
            key: const Key('market_product_discount_input'),
            controller: _discountController,
            maxLength: 28,
            decoration: _softInput(
              label: 'Discount Badge (optional)',
              hint: 'e.g. 10% off, Weekend deal',
            ),
          ),

          if (_error != null) ...<Widget>[
            const SizedBox(height: 8),
            Container(
              key: const Key('market_product_error_banner'),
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
                        key: const Key('market_product_error_trace_id'),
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
          const SizedBox(height: 12),
          SizedBox(
            width: double.infinity,
            child: FilledButton(
              key: const Key('market_publish_product_btn'),
              onPressed: _submit,
              style: FilledButton.styleFrom(
                minimumSize: const Size(double.infinity, 48),
              ),
              child: const Text('Publish Listing'),
            ),
          ),
        ],
      ),
    );
  }
}
