/// Interactive Slice 4 Compose Bottom Sheets:
/// - `TownsquareComposeSheet`: Scope-aware Nostr post / Merchant Discount composer
/// - `MarketAddProductSheet`: Live Market product listing publisher
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi` or `lib/core/security/` imports.

import 'dart:async' show FutureOr;
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

Widget _composeFieldLabel(String text) {
  return Padding(
    padding: const EdgeInsets.only(bottom: 6),
    child: Text(
      text,
      style: const TextStyle(
        fontSize: 12,
        fontWeight: FontWeight.w700,
        color: KijijiTokens.inkSecondary,
      ),
    ),
  );
}

typedef TownsquareRichPublishCallback = FutureOr<TownsquarePublishResult>
    Function({
  required String content,
  required TownsquarePostKind postKind,
  required ProfileSlot authorSlot,
  int? discountPercent,
  List<Uint8List>? photoBytesList,
  List<String>? imageRefs,
  String? linkedListingId,
  int? discountExpiresAtUnix,
  String? eventTitle,
  int? eventStartUnix,
  String? eventLocationLabel,
  bool pinAnnouncement,
});

Future<void> showTownsquareComposeSheet({
  required BuildContext context,
  required TownsquareScope scope,
  required String communityShortName,
  TownsquarePublishResult Function({
    required String content,
    int? discountPercent,
  })? onPublish,
  TownsquareRichPublishCallback? onPublishRich,
  bool canPublishMerchantDeals = true,
  bool canPublishAnnouncements = false,
  bool isSteward = false,
  bool isWebSurface = false,
  bool isLiveNetworkEnabled = false,
  Future<TownsquarePhotoUploadBatchResult> Function(List<Uint8List> photos)?
      onUploadInternationalPhotos,
  Future<PickedProfileImage?> Function()? pickPhotoOverride,
  String personalLabel = 'Personal',
  String shopLabel = 'Shop',
  List<MarketProductItem> marketListings = const <MarketProductItem>[],
  int nowUnix = 1700000300,
  TextPolishService textPolishService = TextPolishService.disabled,
}) {
  return showRoundedCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return TownsquareComposeSheet(
        scope: scope,
        communityShortName: communityShortName,
        onPublish: onPublish,
        onPublishRich: onPublishRich,
        canPublishMerchantDeals: canPublishMerchantDeals,
        canPublishAnnouncements: canPublishAnnouncements,
        isSteward: isSteward,
        isWebSurface: isWebSurface,
        isLiveNetworkEnabled: isLiveNetworkEnabled,
        onUploadInternationalPhotos: onUploadInternationalPhotos,
        pickPhotoOverride: pickPhotoOverride,
        personalLabel: personalLabel,
        shopLabel: shopLabel,
        marketListings: marketListings,
        nowUnix: nowUnix,
        textPolishService: textPolishService,
      );
    },
  );
}

class TownsquareComposeSheet extends StatefulWidget {
  const TownsquareComposeSheet({
    super.key,
    required this.scope,
    required this.communityShortName,
    this.onPublish,
    this.onPublishRich,
    this.canPublishMerchantDeals = true,
    this.canPublishAnnouncements = false,
    this.isSteward = false,
    this.isWebSurface = false,
    this.isLiveNetworkEnabled = false,
    this.onUploadInternationalPhotos,
    this.pickPhotoOverride,
    this.personalLabel = 'Personal',
    this.shopLabel = 'Shop',
    this.marketListings = const <MarketProductItem>[],
    this.nowUnix = 1700000300,
    this.textPolishService = TextPolishService.disabled,
  }) : assert(onPublish != null || onPublishRich != null);

  final TownsquareScope scope;
  final String communityShortName;
  final TownsquarePublishResult Function({
    required String content,
    int? discountPercent,
  })? onPublish;
  final TownsquareRichPublishCallback? onPublishRich;
  final bool canPublishMerchantDeals;
  final bool canPublishAnnouncements;
  final bool isSteward;
  final bool isWebSurface;
  final bool isLiveNetworkEnabled;
  final Future<TownsquarePhotoUploadBatchResult> Function(
    List<Uint8List> photos,
  )? onUploadInternationalPhotos;
  final Future<PickedProfileImage?> Function()? pickPhotoOverride;
  final String personalLabel;
  final String shopLabel;
  final List<MarketProductItem> marketListings;
  final int nowUnix;
  final TextPolishService textPolishService;

  @override
  State<TownsquareComposeSheet> createState() => _TownsquareComposeSheetState();
}

class _TownsquareComposeSheetState extends State<TownsquareComposeSheet> {
  static const int _kMaxPhotos = 4;

  final TextEditingController _contentController = TextEditingController();
  final TextEditingController _eventTitleController = TextEditingController();
  final TextEditingController _eventLocationController = TextEditingController();
  final TextEditingController _customDiscountController =
      TextEditingController(text: '15');

  TownsquarePostKind _postKind = TownsquarePostKind.note;
  ProfileSlot _authorSlot = ProfileSlot.personal;
  int _discountPercent = 15;
  String? _selectedListingId;
  int? _expiryOffsetDays; // null = no expiry, 1 = Today, 3 = 3 days, 7 = 7 days
  int _eventStartOffsetHours = 24;
  DateTime? _customEventDateTime;
  bool _pinAnnouncement = false;
  final List<Uint8List> _pickedPhotos = <Uint8List>[];
  bool _isPickingPhoto = false;
  bool _isUploadingPhotos = false;
  bool _isPolishingText = false;
  String? _prePolishContent;
  String? _error;
  String? _errorTraceId;

  bool get _isInternational => widget.scope == TownsquareScope.international;

  @override
  void didUpdateWidget(covariant TownsquareComposeSheet oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (_isInternational) {
      _postKind = TownsquarePostKind.note;
      _authorSlot = ProfileSlot.personal;
      _pinAnnouncement = false;
    }
  }

  void _zeroizeAndClearPickedPhotos() {
    for (final Uint8List buf in _pickedPhotos) {
      AppRuntimeFacade.zeroizeByteBuffer(buf);
    }
    _pickedPhotos.clear();
  }

  @override
  void dispose() {
    _zeroizeAndClearPickedPhotos();
    _contentController.dispose();
    _eventTitleController.dispose();
    _eventLocationController.dispose();
    _customDiscountController.dispose();
    super.dispose();
  }

  DateTime _resolveSelectedEventDateTime() {
    if (_customEventDateTime != null) {
      return _customEventDateTime!;
    }
    final DateTime baseNow = DateTime.fromMillisecondsSinceEpoch(
      widget.nowUnix * 1000,
    );
    if (_eventStartOffsetHours == 24) {
      // Exact "Tomorrow 10:00" local calendar date instead of naive now + 24h (`P1-8`).
      final DateTime nextDay = baseNow.add(const Duration(days: 1));
      return DateTime(nextDay.year, nextDay.month, nextDay.day, 10, 0);
    }
    return baseNow.add(Duration(hours: _eventStartOffsetHours));
  }

  Future<void> _pickEventDate(BuildContext context) async {
    final DateTime baseNow = DateTime.fromMillisecondsSinceEpoch(
      widget.nowUnix * 1000,
    );
    final DateTime current = _resolveSelectedEventDateTime();
    final DateTime firstDate =
        DateTime(baseNow.year, baseNow.month, baseNow.day);
    final DateTime? picked = await showDatePicker(
      context: context,
      initialDate: current.isBefore(firstDate) ? firstDate : current,
      firstDate: firstDate,
      lastDate: firstDate.add(const Duration(days: 365)),
    );
    if (picked == null || !mounted) return;
    setState(() {
      _customEventDateTime = DateTime(
        picked.year,
        picked.month,
        picked.day,
        current.hour,
        current.minute,
      );
    });
  }

  Future<void> _pickEventTime(BuildContext context) async {
    final DateTime current = _resolveSelectedEventDateTime();
    final TimeOfDay? picked = await showTimePicker(
      context: context,
      initialTime: TimeOfDay(hour: current.hour, minute: current.minute),
    );
    if (picked == null || !mounted) return;
    setState(() {
      _customEventDateTime = DateTime(
        current.year,
        current.month,
        current.day,
        picked.hour,
        picked.minute,
      );
    });
  }

  Future<void> _pickPhoto() async {
    if (_isPickingPhoto ||
        _isUploadingPhotos ||
        _pickedPhotos.length >= _kMaxPhotos) {
      return;
    }
    if (_isInternational && widget.isWebSurface && widget.isLiveNetworkEnabled) {
      setState(() {
        _error =
            'Public photo uploads to Nostr Blossom servers require the Android/iOS app.';
        _errorTraceId = null;
      });
      return;
    }
    setState(() => _isPickingPhoto = true);
    try {
      final PickedProfileImage? picked = await (widget.pickPhotoOverride != null
          ? widget.pickPhotoOverride!()
          : ProfileImagePicker.pickImage());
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
      final Uint8List ownedCopy = Uint8List.fromList(picked.bytes);
      AppRuntimeFacade.zeroizeByteBuffer(picked.bytes);
      setState(() {
        if (_pickedPhotos.length < _kMaxPhotos) {
          _pickedPhotos.add(ownedCopy);
        } else {
          AppRuntimeFacade.zeroizeByteBuffer(ownedCopy);
        }
        _isPickingPhoto = false;
        _error = null;
        _errorTraceId = null;
      });
    } on ImagePickerException catch (e) {
      if (!mounted) return;
      setState(() {
        _isPickingPhoto = false;
        _error = e.message;
        _errorTraceId = 'img-picker-${e.errorCode.toLowerCase()}';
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

  void _removePhotoAt(int index) {
    if (index < 0 || index >= _pickedPhotos.length) return;
    setState(() {
      final Uint8List removed = _pickedPhotos.removeAt(index);
      AppRuntimeFacade.zeroizeByteBuffer(removed);
    });
  }

  Future<void> _polishPostText() async {
    if (_isPolishingText || !widget.textPolishService.isEnabled) return;
    final String orig = _contentController.text;
    setState(() {
      _isPolishingText = true;
      _error = null;
      _errorTraceId = null;
    });
    try {
      final TextPolishResult res =
          await widget.textPolishService.polishListingText(
        title: _postKind == TownsquarePostKind.event
            ? _eventTitleController.text
            : '',
        description: orig,
      );
      if (!mounted) return;
      if (res.success) {
        setState(() {
          _prePolishContent = orig;
          _contentController.text = res.description;
          if (_postKind == TownsquarePostKind.event && res.title.isNotEmpty) {
            _eventTitleController.text = res.title;
          }
          _isPolishingText = false;
        });
      } else {
        setState(() {
          _isPolishingText = false;
          _error = res.errorMessage ??
              'Could not improve text right now. Your draft was kept unchanged.';
        });
      }
    } finally {
      if (mounted && _isPolishingText) {
        setState(() => _isPolishingText = false);
      }
    }
  }

  void _undoPolish() {
    if (_prePolishContent == null) return;
    setState(() {
      _contentController.text = _prePolishContent!;
      _prePolishContent = null;
    });
  }

  Future<void> _submit() async {
    if (_isUploadingPhotos) return;
    final TownsquarePostKind effectiveKind =
        _isInternational ? TownsquarePostKind.note : _postKind;
    final ProfileSlot effectiveSlot =
        _isInternational ? ProfileSlot.personal : _authorSlot;
    final bool isDiscount = effectiveKind == TownsquarePostKind.discount;
    final bool isEvent = effectiveKind == TownsquarePostKind.event;
    final bool isAnnouncement = effectiveKind == TownsquarePostKind.announcement;

    final int? discountExpiresAtUnix = (isDiscount && _expiryOffsetDays != null)
        ? widget.nowUnix + (_expiryOffsetDays! * 86400)
        : null;
    final int? eventStartUnix = isEvent
        ? (_resolveSelectedEventDateTime().millisecondsSinceEpoch ~/ 1000)
        : null;

    List<String>? verifiedImageRefs;
    if (_isInternational &&
        _pickedPhotos.isNotEmpty &&
        widget.isLiveNetworkEnabled) {
      if (widget.isWebSurface) {
        setState(() {
          _error =
              'Public photo uploads to Nostr Blossom servers require the Android/iOS app.';
          _errorTraceId = null;
        });
        return;
      }
      if (widget.onUploadInternationalPhotos == null) {
        setState(() {
          _error =
              'Public Blossom photo upload is unavailable right now. Post was not published.';
          _errorTraceId = null;
        });
        return;
      }
      setState(() {
        _isUploadingPhotos = true;
        _error = null;
        _errorTraceId = null;
      });
      try {
        final TownsquarePhotoUploadBatchResult uploaded =
            await widget.onUploadInternationalPhotos!(
          List<Uint8List>.unmodifiable(_pickedPhotos),
        );
        if (!mounted) return;
        if (!uploaded.success || uploaded.urls.isEmpty) {
          setState(() {
            _isUploadingPhotos = false;
            _error = uploaded.errorCode != null
                ? '${uploaded.message} (${uploaded.errorCode})'
                : (uploaded.message.isNotEmpty
                    ? uploaded.message
                    : 'Could not upload photo to public Blossom server.');
            _errorTraceId = uploaded.traceId;
          });
          return;
        }
        verifiedImageRefs = uploaded.urls;
      } finally {
        if (mounted && _isUploadingPhotos) {
          setState(() => _isUploadingPhotos = false);
        }
      }
    }

    setState(() {
      _isUploadingPhotos = true;
      _error = null;
      _errorTraceId = null;
    });
    late final TownsquarePublishResult res;
    try {
      res = widget.onPublishRich != null
          ? await widget.onPublishRich!(
              content: _contentController.text.trim(),
              postKind: effectiveKind,
              authorSlot: effectiveSlot,
              discountPercent: isDiscount ? _discountPercent : null,
              photoBytesList: _pickedPhotos.isNotEmpty
                  ? List<Uint8List>.unmodifiable(_pickedPhotos)
                  : null,
              imageRefs: verifiedImageRefs,
              linkedListingId: isDiscount ? _selectedListingId : null,
              discountExpiresAtUnix: discountExpiresAtUnix,
              eventTitle: isEvent ? _eventTitleController.text.trim() : null,
              eventStartUnix: eventStartUnix,
              eventLocationLabel:
                  isEvent ? _eventLocationController.text.trim() : null,
              pinAnnouncement:
                  isAnnouncement && widget.isSteward && _pinAnnouncement,
            )
          : widget.onPublish!(
              content: _contentController.text.trim(),
              discountPercent: isDiscount ? _discountPercent : null,
            );
    } on Object {
      if (!mounted) return;
      setState(() {
        _isUploadingPhotos = false;
        _error = 'Unable to publish right now. Please try again.';
        _errorTraceId = 'compose-publish-error';
      });
      return;
    }

    if (!mounted) {
      if (res.success) {
        _zeroizeAndClearPickedPhotos();
      }
      return;
    }

    if (res.success) {
      _zeroizeAndClearPickedPhotos();
      setState(() => _isUploadingPhotos = false);
      Navigator.of(context).maybePop();
      return;
    }
    setState(() {
      _isUploadingPhotos = false;
      _error = res.errorCode != null
          ? '${res.message} (${res.errorCode})'
          : res.message;
      _errorTraceId = res.traceId;
    });
  }

  Widget _buildPostAsCard({
    required Key key,
    required StiftIconId icon,
    required String title,
    required String subtitle,
    required bool selected,
    required Color selectedFill,
    required Color selectedInk,
    required Color selectedSubInk,
    required VoidCallback onTap,
  }) {
    return Expanded(
      child: Material(
        key: key,
        color: selected ? selectedFill : KijijiTokens.surfacePaper,
        borderRadius: BorderRadius.circular(14),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          borderRadius: BorderRadius.circular(14),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
            child: Row(
              children: <Widget>[
                KijijiStiftIcon(
                  icon,
                  size: 17,
                  color: selected ? selectedInk : KijijiTokens.inkPrimary,
                ),
                const SizedBox(width: 7),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        title,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w800,
                          color:
                              selected ? selectedInk : KijijiTokens.inkPrimary,
                        ),
                      ),
                      Text(
                        subtitle,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 10.5,
                          color: selected
                              ? selectedSubInk
                              : KijijiTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final bool isInternational = _isInternational;
    final TownsquarePostKind effectiveKind =
        isInternational ? TownsquarePostKind.note : _postKind;
    final bool showDiscount = effectiveKind == TownsquarePostKind.discount;
    final bool showEvent = effectiveKind == TownsquarePostKind.event;
    final bool showAnnouncement =
        effectiveKind == TownsquarePostKind.announcement;

    final String publishButtonLabel = isInternational
        ? 'Publish Publicly to International'
        : switch (effectiveKind) {
            TownsquarePostKind.discount =>
              'Publish $_discountPercent% OFF Deal',
            TownsquarePostKind.event => 'Publish Community Event',
            TownsquarePostKind.announcement => 'Publish Announcement',
            TownsquarePostKind.note ||
            TownsquarePostKind.article =>
              'Publish to Townsquare',
          };

    return RoundedSheetFrame(
      key: const Key('townsquare_compose_sheet'),
      title: 'New Townsquare Post',
      maxHeightFraction: 0.90,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          // International Scope Badge + Non-dismissible warning banner (`ADR-0006` §10.3 & §10.6 #4:
          // redundant yellow Local Community Relay pill removed cleanly!)
          if (isInternational) ...<Widget>[
            Container(
              key: const Key('compose_scope_badge'),
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
              decoration: BoxDecoration(
                color: KijijiTokens.statusCautionTint,
                borderRadius: BorderRadius.circular(999),
              ),
              child: const Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.globe,
                    size: 15,
                    color: KijijiTokens.statusCaution,
                  ),
                  SizedBox(width: 6),
                  Flexible(
                    child: Text(
                      'International · Public Worldwide',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 11.5,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.statusCaution,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 10),
            Container(
              key: const Key('compose_international_warning_banner'),
              width: double.infinity,
              padding: const EdgeInsets.all(11),
              decoration: BoxDecoration(
                color: KijijiTokens.statusCautionTint,
                borderRadius: BorderRadius.circular(14),
              ),
              child: const Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.warning,
                    size: 18,
                    color: KijijiTokens.statusCaution,
                  ),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Heads up: this post is public worldwide on Nostr and cannot be guaranteed deleted once relayed.',
                      style: TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w800,
                        height: 1.35,
                        color: KijijiTokens.statusCaution,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 10),
          ],

          // Prominent Post As Personal (Espresso) vs Shop (Sun-Gold) for Merchants on Community
          if (!isInternational && widget.canPublishMerchantDeals) ...<Widget>[
            const Text(
              'Post as',
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 6),
            Row(
              children: <Widget>[
                _buildPostAsCard(
                  key: const Key('compose_post_as_personal'),
                  icon: StiftIconId.person,
                  title: 'Personal',
                  subtitle: widget.personalLabel,
                  selected: _authorSlot == ProfileSlot.personal,
                  selectedFill: KijijiTokens.surfaceEspresso,
                  selectedInk: const Color(0xFFFFFFFF),
                  selectedSubInk: KijijiTokens.inkOnEspressoMuted,
                  onTap: () =>
                      setState(() => _authorSlot = ProfileSlot.personal),
                ),
                const SizedBox(width: 8),
                _buildPostAsCard(
                  key: const Key('compose_post_as_shop'),
                  icon: StiftIconId.marketStall,
                  title: 'Shop',
                  subtitle: widget.shopLabel,
                  selected: _authorSlot == ProfileSlot.shop,
                  selectedFill: KijijiTokens.surfaceSunGold,
                  selectedInk: KijijiTokens.surfaceEspresso,
                  selectedSubInk: KijijiTokens.inkSecondary,
                  onTap: () => setState(() => _authorSlot = ProfileSlot.shop),
                ),
              ],
            ),
            const SizedBox(height: 10),
          ],

          // Direct X-style text input (defaults directly to plain post — zero extra "Note" tap!)
          TextField(
            key: const Key('compose_post_content_input'),
            controller: _contentController,
            maxLines: 4,
            minLines: 3,
            decoration: InputDecoration(
              hintText: isInternational
                  ? 'Share a public update with #hashtags…'
                  : (showDiscount
                      ? 'Describe your Bitcoin deal for local neighbors…'
                      : (showEvent
                          ? 'What should neighbors bring or expect?'
                          : 'What’s happening in your community?')),
              filled: true,
              fillColor: KijijiTokens.surfaceEditorialTint,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(14),
                borderSide: BorderSide.none,
              ),
            ),
          ),

          // Attached 1-4 Photo thumbnails (BOTH Community & International!)
          if (_pickedPhotos.isNotEmpty) ...<Widget>[
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: <Widget>[
                for (int i = 0; i < _pickedPhotos.length; i++)
                  Stack(
                    clipBehavior: Clip.none,
                    children: <Widget>[
                      ClipRRect(
                        borderRadius: BorderRadius.circular(12),
                        child: Image.memory(
                          _pickedPhotos[i],
                          width: 64,
                          height: 64,
                          fit: BoxFit.cover,
                          gaplessPlayback: true,
                        ),
                      ),
                      Positioned(
                        top: -6,
                        right: -6,
                        child: InkWell(
                          key: Key('compose_remove_photo_btn_$i'),
                          onTap: () => _removePhotoAt(i),
                          customBorder: const CircleBorder(),
                          child: Container(
                            width: 22,
                            height: 22,
                            decoration: const BoxDecoration(
                              color: KijijiTokens.surfaceEspresso,
                              shape: BoxShape.circle,
                            ),
                            child: const KijijiStiftIcon(
                              StiftIconId.close,
                              size: 11,
                              color: Color(0xFFFFFFFF),
                            ),
                          ),
                        ),
                      ),
                    ],
                  ),
              ],
            ),
          ],

          // Sleek Compact X-Style Toolbar Row (`ADR-0006` §10.6 #4–5):
          // [Add <image>] + optional [+ Event] [+ Deal] [+ Pin] + opt-in BC-09 AI polish
          const SizedBox(height: 10),
          Wrap(
            key: const Key('compose_action_toolbar'),
            spacing: 8,
            runSpacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: <Widget>[
              OutlinedButton(
                key: const Key('compose_add_photo_btn'),
                onPressed: _isPickingPhoto ||
                        _isUploadingPhotos ||
                        _pickedPhotos.length >= _kMaxPhotos
                    ? null
                    : _pickPhoto,
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(44, 38),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 11,
                    vertical: 6,
                  ),
                  backgroundColor: KijijiTokens.surfacePaper,
                  foregroundColor: KijijiTokens.inkPrimary,
                  side: BorderSide.none,
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    Text(
                      _pickedPhotos.isEmpty
                          ? 'Add'
                          : 'Add (${_pickedPhotos.length}/$_kMaxPhotos)',
                      style: const TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                    const SizedBox(width: 5),
                    const KijijiStiftIcon(
                      StiftIconId.image,
                      size: 16,
                      color: KijijiTokens.inkPrimary,
                    ),
                  ],
                ),
              ),
              if (!isInternational)
                ChoiceChip(
                  key: const Key('compose_kind_event'),
                  label: const Text('+ Event'),
                  showCheckmark: false,
                  selected: effectiveKind == TownsquarePostKind.event,
                  selectedColor: KijijiTokens.surfaceSunGold,
                  backgroundColor: KijijiTokens.surfacePaper,
                  side: BorderSide.none,
                  onSelected: (_) => setState(
                    () => _postKind = effectiveKind == TownsquarePostKind.event
                        ? TownsquarePostKind.note
                        : TownsquarePostKind.event,
                  ),
                ),
              if (!isInternational && widget.canPublishMerchantDeals)
                ChoiceChip(
                  key: const Key('compose_kind_discount'),
                  label: const Text('+ Deal'),
                  showCheckmark: false,
                  selected: effectiveKind == TownsquarePostKind.discount,
                  selectedColor: KijijiTokens.surfaceSunGold,
                  backgroundColor: KijijiTokens.surfacePaper,
                  side: BorderSide.none,
                  onSelected: (_) => setState(() {
                    if (effectiveKind == TownsquarePostKind.discount) {
                      _postKind = TownsquarePostKind.note;
                    } else {
                      _postKind = TownsquarePostKind.discount;
                      _authorSlot = ProfileSlot.shop;
                    }
                  }),
                ),
              if (!isInternational && widget.canPublishAnnouncements)
                ChoiceChip(
                  key: const Key('compose_kind_announcement'),
                  label: const Text('+ Pin'),
                  showCheckmark: false,
                  selected: effectiveKind == TownsquarePostKind.announcement,
                  selectedColor: KijijiTokens.surfaceSunGold,
                  backgroundColor: KijijiTokens.surfacePaper,
                  side: BorderSide.none,
                  onSelected: (_) => setState(() {
                    if (effectiveKind == TownsquarePostKind.announcement) {
                      _postKind = TownsquarePostKind.note;
                      _pinAnnouncement = false;
                    } else {
                      _postKind = TownsquarePostKind.announcement;
                      _pinAnnouncement = widget.isSteward;
                    }
                  }),
                ),
              if (widget.textPolishService.isEnabled) ...<Widget>[
                OutlinedButton(
                  key: const Key('polish_text_btn'),
                  onPressed: _isPolishingText ? null : _polishPostText,
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 38),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 6,
                    ),
                    backgroundColor: KijijiTokens.surfacePaper,
                    side: BorderSide.none,
                  ),
                  child: const KijijiStiftIcon(
                    StiftIconId.sparkle,
                    size: 16,
                    color: KijijiTokens.accentBitcoin,
                  ),
                ),
                if (_prePolishContent != null)
                  TextButton(
                    key: const Key('polish_text_undo_btn'),
                    onPressed: _undoPolish,
                    child: const Text('Undo'),
                  ),
              ],
            ],
          ),

          // Compact Expandable Event Card (toggled by [+ Event], dismissible via ×)
          if (showEvent) ...<Widget>[
            const SizedBox(height: 10),
            Container(
              key: const Key('compose_event_panel'),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: KijijiTokens.surfacePaper,
                borderRadius: BorderRadius.circular(14),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Row(
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.calendar,
                        size: 15,
                        color: KijijiTokens.inkPrimary,
                      ),
                      const SizedBox(width: 6),
                      const Expanded(
                        child: Text(
                          'Event Details',
                          style: TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ),
                      InkWell(
                        key: const Key('compose_close_event_panel'),
                        onTap: () =>
                            setState(() => _postKind = TownsquarePostKind.note),
                        borderRadius: BorderRadius.circular(999),
                        child: const Padding(
                          padding: EdgeInsets.all(4),
                          child: KijijiStiftIcon(
                            StiftIconId.close,
                            size: 15,
                            color: KijijiTokens.inkMuted,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  _composeFieldLabel('Event Title'),
                  TextField(
                    key: const Key('compose_event_title_input'),
                    controller: _eventTitleController,
                    maxLength: 80,
                    decoration: InputDecoration(
                      hintText: 'e.g. Saturday Produce Market',
                      filled: true,
                      fillColor: KijijiTokens.surfaceCardWhite,
                      isDense: true,
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(12),
                        borderSide: BorderSide.none,
                      ),
                    ),
                  ),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    children: const <({String label, int hours})>[
                      (label: 'Today +3h', hours: 3),
                      (label: 'Tomorrow 10:00', hours: 24),
                      (label: 'In 3 days', hours: 72),
                    ].map((({String label, int hours}) preset) {
                      return ChoiceChip(
                        key: Key('compose_event_time_${preset.hours}h'),
                        label: Text(preset.label),
                        showCheckmark: false,
                        selected: _customEventDateTime == null &&
                            _eventStartOffsetHours == preset.hours,
                        selectedColor: KijijiTokens.accentBitcoin,
                        backgroundColor: KijijiTokens.surfaceCardWhite,
                        side: BorderSide.none,
                        onSelected: (_) => setState(() {
                          _customEventDateTime = null;
                          _eventStartOffsetHours = preset.hours;
                        }),
                      );
                    }).toList(),
                  ),
                  const SizedBox(height: 8),
                  Builder(
                    builder: (BuildContext pickerCtx) {
                      final AppLanguage lang = resolveAppLanguage(pickerCtx);
                      final DateTime dt = _resolveSelectedEventDateTime();
                      final String dateStr =
                          '${dt.year.toString().padLeft(4, '0')}-${dt.month.toString().padLeft(2, '0')}-${dt.day.toString().padLeft(2, '0')}';
                      final String timeStr =
                          '${dt.hour.toString().padLeft(2, '0')}:${dt.minute.toString().padLeft(2, '0')}';
                      return Wrap(
                        spacing: 8,
                        runSpacing: 6,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: <Widget>[
                          OutlinedButton.icon(
                            key: const Key('compose_event_pick_date_btn'),
                            style: OutlinedButton.styleFrom(
                              minimumSize: const Size(44, 44),
                              backgroundColor: KijijiTokens.surfaceCardWhite,
                              side: BorderSide.none,
                              padding: const EdgeInsets.symmetric(
                                horizontal: 12,
                                vertical: 8,
                              ),
                            ),
                            onPressed: () => _pickEventDate(pickerCtx),
                            icon: const KijijiStiftIcon(
                              StiftIconId.calendar,
                              size: 16,
                            ),
                            label: Text(
                              _customEventDateTime != null
                                  ? dateStr
                                  : AppStrings.t(lang, 'pick_event_date'),
                            ),
                          ),
                          OutlinedButton.icon(
                            key: const Key('compose_event_pick_time_btn'),
                            style: OutlinedButton.styleFrom(
                              minimumSize: const Size(44, 44),
                              backgroundColor: KijijiTokens.surfaceCardWhite,
                              side: BorderSide.none,
                              padding: const EdgeInsets.symmetric(
                                horizontal: 12,
                                vertical: 8,
                              ),
                            ),
                            onPressed: () => _pickEventTime(pickerCtx),
                            icon: const KijijiStiftIcon(
                              StiftIconId.clock,
                              size: 16,
                            ),
                            label: Text(
                              _customEventDateTime != null
                                  ? timeStr
                                  : AppStrings.t(lang, 'pick_event_time'),
                            ),
                          ),
                          Directionality(
                            textDirection: TextDirection.ltr,
                            child: Text(
                              '$dateStr · $timeStr',
                              key: const Key('compose_event_selected_datetime'),
                              style: const TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w700,
                                color: KijijiTokens.inkSecondary,
                                fontFeatures: KijijiTokens.tabularFigures,
                              ),
                            ),
                          ),
                        ],
                      );
                    },
                  ),
                  const SizedBox(height: 8),
                  _composeFieldLabel('Neighborhood / Meeting Place'),
                  TextField(
                    key: const Key('compose_event_location_input'),
                    controller: _eventLocationController,
                    maxLength: 64,
                    decoration: InputDecoration(
                      hintText: 'e.g. Town Square · Community Center',
                      helperText:
                          'Coarse neighborhood only — exact GPS coordinates and map links are blocked.',
                      helperMaxLines: 2,
                      filled: true,
                      fillColor: KijijiTokens.surfaceCardWhite,
                      isDense: true,
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(12),
                        borderSide: BorderSide.none,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],

          // Compact Expandable Merchant Deal Card (toggled by [+ Deal], dismissible via ×)
          if (showDiscount) ...<Widget>[
            const SizedBox(height: 10),
            Container(
              key: const Key('compose_deal_panel'),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: KijijiTokens.surfacePaper,
                borderRadius: BorderRadius.circular(14),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Row(
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.tag,
                        size: 15,
                        color: KijijiTokens.inkPrimary,
                      ),
                      const SizedBox(width: 6),
                      const Expanded(
                        child: Text(
                          'Merchant Deal',
                          style: TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ),
                      InkWell(
                        key: const Key('compose_close_deal_panel'),
                        onTap: () =>
                            setState(() => _postKind = TownsquarePostKind.note),
                        borderRadius: BorderRadius.circular(999),
                        child: const Padding(
                          padding: EdgeInsets.all(4),
                          child: KijijiStiftIcon(
                            StiftIconId.close,
                            size: 15,
                            color: KijijiTokens.inkMuted,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    children: const <int>[10, 15, 20].map((int pct) {
                      return ChoiceChip(
                        key: Key('compose_discount_$pct'),
                        label: Text('$pct% OFF'),
                        showCheckmark: false,
                        selected: _discountPercent == pct,
                        selectedColor: KijijiTokens.accentBitcoin,
                        backgroundColor: KijijiTokens.surfaceCardWhite,
                        side: BorderSide.none,
                        onSelected: (_) => setState(() {
                          _discountPercent = pct;
                          _customDiscountController.text = '$pct';
                        }),
                      );
                    }).toList(),
                  ),
                  const SizedBox(height: 8),
                  _composeFieldLabel(
                    AppStrings.t(
                      resolveAppLanguage(context),
                      'custom_discount_label',
                    ),
                  ),
                  SizedBox(
                    width: 148,
                    child: Directionality(
                      textDirection: TextDirection.ltr,
                      child: TextField(
                        key: const Key('compose_discount_custom_input'),
                        controller: _customDiscountController,
                        keyboardType: TextInputType.number,
                        maxLength: 2,
                        onChanged: (String raw) {
                          final int? parsed = int.tryParse(raw.trim());
                          if (parsed != null && parsed >= 1 && parsed <= 99) {
                            setState(() => _discountPercent = parsed);
                          }
                        },
                        decoration: InputDecoration(
                          counterText: '',
                          hintText: '1–99',
                          suffixText: '%',
                          filled: true,
                          fillColor: KijijiTokens.surfaceCardWhite,
                          isDense: true,
                          border: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(12),
                            borderSide: BorderSide.none,
                          ),
                        ),
                      ),
                    ),
                  ),
                  if (widget.marketListings.isNotEmpty) ...<Widget>[
                    const SizedBox(height: 8),
                    DropdownButtonFormField<String?>(
                      key: const Key('compose_deal_listing_picker'),
                      initialValue: _selectedListingId,
                      isExpanded: true,
                      decoration: InputDecoration(
                        labelText: 'Link Market Product (optional)',
                        filled: true,
                        fillColor: KijijiTokens.surfaceCardWhite,
                        isDense: true,
                        border: OutlineInputBorder(
                          borderRadius: BorderRadius.circular(12),
                          borderSide: BorderSide.none,
                        ),
                      ),
                      items: <DropdownMenuItem<String?>>[
                        const DropdownMenuItem<String?>(
                          value: null,
                          child: Text('Link to my Shop profile'),
                        ),
                        ...widget.marketListings.map((MarketProductItem item) {
                          final String itemId = item.listingId ?? item.id;
                          return DropdownMenuItem<String?>(
                            value: itemId,
                            child: Text(
                              item.name,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                            ),
                          );
                        }),
                      ],
                      onChanged: (String? v) =>
                          setState(() => _selectedListingId = v),
                    ),
                  ],
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    children: const <({String key, String label, int? days})>[
                      (key: 'none', label: 'No expiry', days: null),
                      (key: 'today', label: 'Today', days: 1),
                      (key: '3d', label: '3 days', days: 3),
                      (key: '7d', label: '7 days', days: 7),
                    ].map((({String key, String label, int? days}) preset) {
                      return ChoiceChip(
                        key: Key('compose_deal_expiry_${preset.key}'),
                        label: Text(preset.label),
                        showCheckmark: false,
                        selected: _expiryOffsetDays == preset.days,
                        selectedColor: KijijiTokens.surfaceSunGold,
                        backgroundColor: KijijiTokens.surfaceCardWhite,
                        side: BorderSide.none,
                        onSelected: (_) =>
                            setState(() => _expiryOffsetDays = preset.days),
                      );
                    }).toList(),
                  ),
                ],
              ),
            ),
          ],

          // Compact Expandable Announcement / Pin Card (toggled by [+ Pin], dismissible via ×)
          if (showAnnouncement) ...<Widget>[
            const SizedBox(height: 10),
            Container(
              key: const Key('compose_announcement_panel'),
              padding: const EdgeInsets.fromLTRB(12, 8, 8, 8),
              decoration: BoxDecoration(
                color: KijijiTokens.surfacePaper,
                borderRadius: BorderRadius.circular(14),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Row(
                    children: <Widget>[
                      const KijijiStiftIcon(
                        StiftIconId.pin,
                        size: 15,
                        color: KijijiTokens.inkPrimary,
                      ),
                      const SizedBox(width: 6),
                      const Expanded(
                        child: Text(
                          'Official Announcement',
                          style: TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w800,
                            color: KijijiTokens.inkPrimary,
                          ),
                        ),
                      ),
                      InkWell(
                        key: const Key('compose_close_announcement_panel'),
                        onTap: () => setState(() {
                          _postKind = TownsquarePostKind.note;
                          _pinAnnouncement = false;
                        }),
                        borderRadius: BorderRadius.circular(999),
                        child: const Padding(
                          padding: EdgeInsets.all(4),
                          child: KijijiStiftIcon(
                            StiftIconId.close,
                            size: 15,
                            color: KijijiTokens.inkMuted,
                          ),
                        ),
                      ),
                    ],
                  ),
                  if (widget.isSteward)
                    SwitchListTile(
                      key: const Key('compose_pin_announcement_switch'),
                      contentPadding: EdgeInsets.zero,
                      dense: true,
                      title: const Text(
                        'Pin to top of Townsquare',
                        style: TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w700,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      subtitle: const Text(
                        'Up to 2 announcements can stay pinned at the top.',
                        style: TextStyle(
                          fontSize: 11.5,
                          color: KijijiTokens.inkMuted,
                        ),
                      ),
                      value: _pinAnnouncement,
                      onChanged: (bool v) =>
                          setState(() => _pinAnnouncement = v),
                    ),
                ],
              ),
            ),
          ],

          if (_error != null) ...<Widget>[
            const SizedBox(height: 8),
            Container(
              key: const Key('compose_error_banner'),
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: KijijiTokens.statusDangerTint,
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
                      color: KijijiTokens.statusDanger,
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
                          color: KijijiTokens.inkSecondary,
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
              onPressed: _isUploadingPhotos ? null : () => _submit().ignore(),
              child: Text(
                _isUploadingPhotos
                    ? (_pickedPhotos.isNotEmpty
                        ? 'Uploading photos…'
                        : 'Publishing…')
                    : publishButtonLabel,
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
  AppRuntimeFacade? facade,
  MarketProductItem? initialListing,
  TextPolishService textPolishService = TextPolishService.disabled,
  required FutureOr<MarketListingPublishResult> Function({
    required String title,
    required String description,
    required int priceSats,
    required String priceAmountStr,
    required String currency,
    String? category,
    String? discountLabel,
    Uint8List? photoBytes,
    List<Uint8List>? photoBytesList,
    List<String>? retainedImageRefs,
    List<String>? tags,
    MarketStockMode stockMode,
    MarketFulfillmentMode fulfillmentMode,
    MarketPaymentPreference paymentPreference,
    String? pickupArea,
    ProfileSlot? authorSlot,
    String? listingId,
  }) onPublishListing,
}) {
  return showRoundedCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return MarketAddProductSheet(
        snapshot: snapshot,
        facade: facade,
        initialListing: initialListing,
        textPolishService: textPolishService,
        onPublishListing: onPublishListing,
      );
    },
  );
}

class MarketAddProductSheet extends StatefulWidget {
  const MarketAddProductSheet({
    super.key,
    required this.snapshot,
    this.facade,
    this.initialListing,
    this.textPolishService = TextPolishService.disabled,
    required this.onPublishListing,
  });

  final HomeSnapshot snapshot;
  final AppRuntimeFacade? facade;
  final MarketProductItem? initialListing;
  final TextPolishService textPolishService;
  final FutureOr<MarketListingPublishResult> Function({
    required String title,
    required String description,
    required int priceSats,
    required String priceAmountStr,
    required String currency,
    String? category,
    String? discountLabel,
    Uint8List? photoBytes,
    List<Uint8List>? photoBytesList,
    List<String>? retainedImageRefs,
    List<String>? tags,
    MarketStockMode stockMode,
    MarketFulfillmentMode fulfillmentMode,
    MarketPaymentPreference paymentPreference,
    String? pickupArea,
    ProfileSlot? authorSlot,
    String? listingId,
  }) onPublishListing;

  @override
  State<MarketAddProductSheet> createState() => _MarketAddProductSheetState();
}

class _MarketAddProductSheetState extends State<MarketAddProductSheet> {
  static const int _kMaxPhotos = 4;

  final TextEditingController _nameController = TextEditingController();
  final TextEditingController _descriptionController = TextEditingController();
  final TextEditingController _priceController = TextEditingController();
  final TextEditingController _discountController = TextEditingController();
  final TextEditingController _pickupAreaController = TextEditingController();
  final TextEditingController _tagsController = TextEditingController();

  late bool _isSatsUnit;
  late ProfileSlot _authorSlot;
  String? _selectedCategory;
  bool _categoryMissing = false;
  MarketStockMode _stockMode = MarketStockMode.singleItem;
  MarketFulfillmentMode _fulfillmentMode = MarketFulfillmentMode.pickup;
  MarketPaymentPreference _paymentPreference =
      MarketPaymentPreference.payAtPickup;
  bool _userPickedStock = false;
  bool _userPickedPayment = false;
  final List<Uint8List> _pickedPhotos = <Uint8List>[];
  final List<String> _retainedImageRefs = <String>[];
  bool _isPickingPhoto = false;
  bool _isSubmitting = false;
  bool _isPolishingText = false;
  String? _prePolishTitle;
  String? _prePolishDescription;
  String? _error;
  String? _errorTraceId;

  bool get _canUndoPolish =>
      _prePolishTitle != null || _prePolishDescription != null;

  bool get _isEditMode => widget.initialListing != null;

  List<({String label, String keySuffix})> _resolvedCategoryOptions() {
    final List<String> categories = List<String>.of(
      widget.snapshot.effectiveMarketCategories,
    );
    final String? editCat = widget.initialListing?.category?.trim();
    if (editCat != null && editCat.isNotEmpty && !categories.contains(editCat)) {
      categories.add(editCat);
    }
    final Set<String> usedSuffixes = <String>{};
    final List<({String label, String keySuffix})> options =
        <({String label, String keySuffix})>[];
    for (int i = 0; i < categories.length; i++) {
      final String label = categories[i];
      final String base = marketCategoryKeySuffix(label);
      final String suffix =
          usedSuffixes.add(base) ? base : '${base}_$i';
      options.add((label: label, keySuffix: suffix));
    }
    return options;
  }

  bool get _isSatsOnlyLocked =>
      widget.snapshot.rateFreshness ==
          RateFreshnessBand.suppressedSatsOnly24h ||
      widget.snapshot.satsPerFiatMajorX100 <= 0;

  @override
  void initState() {
    super.initState();
    final MarketProductItem? edit = widget.initialListing;
    if (edit != null) {
      _nameController.text = edit.name;
      _descriptionController.text = edit.description;
      _discountController.text = edit.discountTag ?? '';
      _pickupAreaController.text = edit.pickupArea ?? '';
      _tagsController.text = edit.tags.map((String t) => '#$t').join(', ');
      _selectedCategory = edit.category;
      _stockMode = edit.stockMode;
      _fulfillmentMode = edit.fulfillmentMode;
      _paymentPreference = edit.paymentPreference;
      _authorSlot = edit.authorSlot;
      _userPickedStock = true;
      _userPickedPayment = true;
      _isSatsUnit = _isSatsOnlyLocked || edit.isSatsAnchored;
      _priceController.text = _isSatsUnit
          ? '${edit.priceSats}'
          : (edit.priceAmountStr ?? '${edit.priceSats}');
      final List<String> existingRefs =
          edit.effectiveImageRefs.take(_kMaxPhotos).toList(growable: false);
      if (existingRefs.isNotEmpty) {
        // CR-SJW2-B1: When canonical imageRefs exist, seed ONLY _retainedImageRefs
        // so KijijiBlossomImage renders cached bytes without duplicating thumbnails.
        _retainedImageRefs.addAll(existingRefs);
      } else {
        for (final Uint8List b
            in edit.effectivePhotoBytesList.take(_kMaxPhotos)) {
          _pickedPhotos.add(Uint8List.fromList(b));
        }
      }
    } else {
      _selectedCategory = null;
      _authorSlot = ProfileSlot.personal;
      _isSatsUnit = _isSatsOnlyLocked;
      // P1-8: Never pre-fill fake price `350` / `3500` — start empty with clear hint.
      _priceController.text = '';
    }
  }

  @override
  void dispose() {
    _zeroizeAndClearPickedPhotos();
    _nameController.dispose();
    _descriptionController.dispose();
    _priceController.dispose();
    _discountController.dispose();
    _pickupAreaController.dispose();
    _tagsController.dispose();
    super.dispose();
  }

  void _zeroizeAndClearPickedPhotos() {
    for (final Uint8List buf in _pickedPhotos) {
      AppRuntimeFacade.zeroizeByteBuffer(buf);
    }
    _pickedPhotos.clear();
  }

  void _selectAuthorSlot(ProfileSlot slot) {
    setState(() {
      _authorSlot = slot;
      if (slot == ProfileSlot.shop) {
        if (!_userPickedStock) {
          _stockMode = MarketStockMode.inStock;
        }
        if (!_userPickedPayment) {
          _paymentPreference = MarketPaymentPreference.instantBitcoin;
        }
      } else {
        if (!_userPickedStock) {
          _stockMode = MarketStockMode.singleItem;
        }
        if (!_userPickedPayment) {
          _paymentPreference = MarketPaymentPreference.payAtPickup;
        }
      }
    });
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
    if (_isPickingPhoto || _totalPhotoCount >= _kMaxPhotos) return;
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
      // Take an owned copy & zeroize temporary picker buffer (`SEC-FT2-05`)
      final Uint8List ownedCopy = Uint8List.fromList(picked.bytes);
      AppRuntimeFacade.zeroizeByteBuffer(picked.bytes);
      setState(() {
        if (_totalPhotoCount < _kMaxPhotos) {
          _pickedPhotos.add(ownedCopy);
        } else {
          AppRuntimeFacade.zeroizeByteBuffer(ownedCopy);
        }
        _isPickingPhoto = false;
        _error = null;
        _errorTraceId = null;
      });
    } on ImagePickerException catch (e) {
      if (!mounted) return;
      setState(() {
        _isPickingPhoto = false;
        _error = e.message;
        _errorTraceId = 'img-picker-${e.errorCode.toLowerCase()}';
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

  int get _totalPhotoCount => _retainedImageRefs.length + _pickedPhotos.length;

  void _removeRetainedImageRefAt(int index) {
    if (index < 0 || index >= _retainedImageRefs.length) return;
    setState(() {
      _retainedImageRefs.removeAt(index);
    });
  }

  void _removePhotoAt(int index) {
    if (index < 0 || index >= _pickedPhotos.length) return;
    setState(() {
      final Uint8List removed = _pickedPhotos.removeAt(index);
      AppRuntimeFacade.zeroizeByteBuffer(removed);
    });
  }

  Future<void> _polishListingText() async {
    if (_isPolishingText || !widget.textPolishService.isEnabled) return;
    final String origTitle = _nameController.text;
    final String origDescription = _descriptionController.text;
    setState(() {
      _isPolishingText = true;
      _error = null;
      _errorTraceId = null;
    });
    try {
      final TextPolishResult res =
          await widget.textPolishService.polishListingText(
        title: origTitle,
        description: origDescription,
      );
      if (!mounted) return;
      if (res.success) {
        setState(() {
          _prePolishTitle = origTitle;
          _prePolishDescription = origDescription;
          _nameController.text = res.title;
          _descriptionController.text = res.description;
          _isPolishingText = false;
          _error = null;
          _errorTraceId = null;
        });
      } else {
        setState(() {
          _isPolishingText = false;
          _error = res.errorMessage ??
              'Could not improve text right now. Your draft was kept unchanged.';
          _errorTraceId = null;
        });
      }
    } finally {
      if (mounted && _isPolishingText) {
        setState(() => _isPolishingText = false);
      }
    }
  }

  void _undoPolishText() {
    if (!_canUndoPolish) return;
    setState(() {
      if (_prePolishTitle != null) {
        _nameController.text = _prePolishTitle!;
      }
      if (_prePolishDescription != null) {
        _descriptionController.text = _prePolishDescription!;
      }
      _prePolishTitle = null;
      _prePolishDescription = null;
    });
  }

  ({List<String> tags, String? error}) _parseAndValidateTags() {
    final String raw = _tagsController.text.trim();
    if (raw.isEmpty) {
      return (tags: const <String>[], error: null);
    }
    final List<String> parsed = <String>[];
    for (final String token in raw.split(RegExp(r'[\s,]+'))) {
      if (token.trim().isEmpty) continue;
      final String? normalized =
          AppRuntimeFacade.normalizeAndValidateMarketTag(token);
      if (normalized == null) {
        return (
          tags: const <String>[],
          error:
              'Tags must be 2–24 letters, numbers, or hyphens and cannot use reserved trust words.',
        );
      }
      if (!parsed.contains(normalized)) {
        if (parsed.length >= 5) {
          return (
            tags: const <String>[],
            error: 'You can add up to 5 search tags.',
          );
        }
        parsed.add(normalized);
      }
    }
    return (tags: parsed, error: null);
  }

  Future<void> _submit() async {
    if (_isSubmitting || _isPickingPhoto) return;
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

    final String? selectedCategory = _selectedCategory?.trim();
    if (selectedCategory == null || selectedCategory.isEmpty) {
      setState(() {
        _categoryMissing = true;
        _error = 'Please select a category for your listing.';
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
      if (_authorSlot != ProfileSlot.shop &&
          AppRuntimeFacade.containsReservedMarketDiscountWord(discountLabel)) {
        setState(() {
          _error =
              'Discount badges cannot include reserved words like Verified, Official, Steward, Admin, or Moderator.';
          _errorTraceId = 'mkt-discount-guard';
        });
        return;
      }
    }

    final String rawPickup = _pickupAreaController.text.trim();
    final String? pickupArea = rawPickup.isEmpty ? null : rawPickup;
    if (pickupArea != null && pickupArea.runes.length > 48) {
      setState(() {
        _error = 'Pickup neighborhood must be 48 characters or fewer.';
        _errorTraceId = null;
      });
      return;
    }
    final ({List<String> tags, String? error}) parsedTags =
        _parseAndValidateTags();
    if (parsedTags.error != null) {
      setState(() {
        _error = parsedTags.error;
        _errorTraceId = 'mkt-tag-guard';
      });
      return;
    }
    final List<String> tags = parsedTags.tags;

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

    setState(() {
      _isSubmitting = true;
      _error = null;
      _errorTraceId = null;
    });
    late final MarketListingPublishResult res;
    try {
      res = await widget.onPublishListing(
        title: title,
        description: description,
        priceSats: priceSats,
        priceAmountStr: effectiveAmountStr,
        currency: effectiveCurrency,
        category: selectedCategory,
        discountLabel: discountLabel,
        photoBytes: _pickedPhotos.isNotEmpty ? _pickedPhotos.first : null,
        photoBytesList: _pickedPhotos.isNotEmpty
            ? List<Uint8List>.unmodifiable(_pickedPhotos)
            : null,
        retainedImageRefs: widget.initialListing != null
            ? List<String>.unmodifiable(_retainedImageRefs)
            : (_retainedImageRefs.isNotEmpty
                ? List<String>.unmodifiable(_retainedImageRefs)
                : null),
        tags: tags,
        stockMode: _stockMode,
        fulfillmentMode: _fulfillmentMode,
        paymentPreference: _paymentPreference,
        pickupArea: pickupArea,
        authorSlot: _authorSlot,
        listingId: widget.initialListing?.listingId,
      );
    } on Object {
      if (!mounted) return;
      setState(() {
        _isSubmitting = false;
        _error = 'Unable to publish listing right now. Please try again.';
        _errorTraceId = 'market-publish-error';
      });
      return;
    }
    if (!mounted) {
      if (res.success) {
        _zeroizeAndClearPickedPhotos();
      }
      return;
    }
    if (res.success) {
      _zeroizeAndClearPickedPhotos();
      setState(() => _isSubmitting = false);
      Navigator.of(context).maybePop();
      return;
    }
    setState(() {
      _isSubmitting = false;
      _error = res.errorCode != null
          ? '${res.message} (${res.errorCode})'
          : res.message;
      _errorTraceId = res.traceId;
    });
  }

  InputDecoration _softInput({
    String? label,
    String? hint,
  }) {
    return InputDecoration(
      labelText: label,
      hintText: hint,
      filled: true,
      fillColor: KijijiTokens.surfaceEditorialTint,
      isDense: true,
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(14),
        borderSide: BorderSide.none,
      ),
    );
  }

  Widget _buildPostAsOptionCard({
    required Key key,
    required StiftIconId icon,
    required String title,
    required String subtitle,
    required bool selected,
    required Color selectedFill,
    required Color selectedInk,
    required Color selectedSubtitleInk,
    required VoidCallback onTap,
  }) {
    final Color bg = selected ? selectedFill : KijijiTokens.surfacePaper;
    final Color fg = selected ? selectedInk : KijijiTokens.inkPrimary;
    final Color subFg =
        selected ? selectedSubtitleInk : KijijiTokens.inkSecondary;

    return Semantics(
      button: true,
      selected: selected,
      label: '$title, $subtitle',
      child: Material(
        key: key,
        color: bg,
        borderRadius: BorderRadius.circular(16),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          borderRadius: BorderRadius.circular(16),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 56),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 10),
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.center,
                    children: <Widget>[
                      KijijiStiftIcon(
                        icon,
                        size: 17,
                        color: selected ? selectedInk : KijijiTokens.inkSecondary,
                      ),
                      const SizedBox(width: 6),
                      Expanded(
                        child: Text(
                          title,
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 12.5,
                            height: 1.15,
                            fontWeight: FontWeight.w800,
                            color: fg,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 4),
                  Text(
                    subtitle,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w700,
                      color: subFg,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final String unitLabel =
        _isSatsUnit ? 'sats' : widget.snapshot.fiatCurrency;
    final bool canPostAsShop = widget.snapshot.isMerchantOrStaff;
    final List<({String label, String keySuffix})> categoryOptions =
        _resolvedCategoryOptions();
    final String shopSubtitle = widget.snapshot.shopName.trim().isNotEmpty
        ? widget.snapshot.shopName.trim()
        : 'Official storefront';

    return RoundedSheetFrame(
      key: const Key('market_add_product_sheet'),
      title: _isEditMode ? 'Edit Market Listing' : 'Add Market Listing',
      maxHeightFraction: 0.92,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          // Prominent Espresso vs. Sun-Gold 2-column Post As switcher for Verified Merchants
          if (canPostAsShop) ...<Widget>[
            const Text(
              'Post as',
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w800,
                color: KijijiTokens.inkSecondary,
              ),
            ),
            const SizedBox(height: 8),
            IntrinsicHeight(
              child: Row(
                key: const Key('market_post_as_switcher'),
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Expanded(
                    child: _buildPostAsOptionCard(
                      key: const Key('market_post_as_personal'),
                      icon: StiftIconId.person,
                      title: 'Personal (P2P)',
                      subtitle: 'Private neighbor',
                      selected: _authorSlot == ProfileSlot.personal,
                      selectedFill: KijijiTokens.surfaceEspresso,
                      selectedInk: const Color(0xFFFFFFFF),
                      selectedSubtitleInk: KijijiTokens.inkOnEspressoMuted,
                      onTap: () => _selectAuthorSlot(ProfileSlot.personal),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: _buildPostAsOptionCard(
                      key: const Key('market_post_as_shop'),
                      icon: StiftIconId.verified,
                      title: 'My Shop (Verified)',
                      subtitle: shopSubtitle,
                      selected: _authorSlot == ProfileSlot.shop,
                      selectedFill: KijijiTokens.surfaceSunGold,
                      selectedInk: KijijiTokens.surfaceEspresso,
                      selectedSubtitleInk: KijijiTokens.surfaceEspresso,
                      onTap: () => _selectAuthorSlot(ProfileSlot.shop),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 14),
          ],

          // Up to 4 photos horizontal thumbnail strip (existing retained Edit photos + new uploads)
          Wrap(
            spacing: 10,
            runSpacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: <Widget>[
              if (_pickedPhotos.isEmpty && _retainedImageRefs.isEmpty)
                Container(
                  key: const Key('market_compose_photo_preview'),
                  width: 72,
                  height: 72,
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfaceEditorialTint,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  clipBehavior: Clip.antiAlias,
                  alignment: Alignment.center,
                  child: const KijijiStiftIcon(
                    StiftIconId.marketStall,
                    size: 26,
                    color: KijijiTokens.accentBitcoinInk,
                  ),
                )
              else ...<Widget>[
                for (int r = 0; r < _retainedImageRefs.length; r++)
                  Stack(
                    clipBehavior: Clip.none,
                    children: <Widget>[
                      Container(
                        key: (r == 0 && _pickedPhotos.isEmpty)
                            ? const Key('market_compose_photo_preview')
                            : Key('market_compose_existing_photo_$r'),
                        width: 72,
                        height: 72,
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfaceEditorialTint,
                          borderRadius: BorderRadius.circular(14),
                        ),
                        clipBehavior: Clip.antiAlias,
                        child: KijijiBlossomImage(
                          facade: widget.facade,
                          imageUrl: _retainedImageRefs[r],
                          allowedBlossomOriginUrl:
                              widget.facade?.activeBlossomOriginUrl,
                          width: 72,
                          height: 72,
                          fit: BoxFit.cover,
                          fallbackBuilder: (_) => const Center(
                            child: KijijiStiftIcon(
                              StiftIconId.image,
                              size: 22,
                              color: KijijiTokens.inkSecondary,
                            ),
                          ),
                        ),
                      ),
                      Positioned(
                        top: -6,
                        right: -6,
                        child: InkWell(
                          key: Key('market_remove_existing_photo_btn_$r'),
                          onTap: () => _removeRetainedImageRefAt(r),
                          customBorder: const CircleBorder(),
                          child: Container(
                            width: 24,
                            height: 24,
                            decoration: const BoxDecoration(
                              color: KijijiTokens.surfaceEspresso,
                              shape: BoxShape.circle,
                            ),
                            child: const KijijiStiftIcon(
                              StiftIconId.close,
                              size: 12,
                              color: Color(0xFFFFFFFF),
                            ),
                          ),
                        ),
                      ),
                    ],
                  ),
                for (int i = 0; i < _pickedPhotos.length; i++)
                  Stack(
                    clipBehavior: Clip.none,
                    children: <Widget>[
                      Container(
                        key: i == 0
                            ? const Key('market_compose_photo_preview')
                            : Key('market_compose_photo_preview_$i'),
                        width: 72,
                        height: 72,
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfaceEditorialTint,
                          borderRadius: BorderRadius.circular(14),
                        ),
                        clipBehavior: Clip.antiAlias,
                        child: Image.memory(
                          _pickedPhotos[i],
                          width: 72,
                          height: 72,
                          fit: BoxFit.cover,
                          gaplessPlayback: true,
                        ),
                      ),
                      if (i > 0)
                        Positioned(
                          top: -6,
                          right: -6,
                          child: InkWell(
                            key: Key('market_remove_photo_btn_$i'),
                            onTap: () => _removePhotoAt(i),
                            customBorder: const CircleBorder(),
                            child: Container(
                              width: 24,
                              height: 24,
                              decoration: const BoxDecoration(
                                color: KijijiTokens.surfaceEspresso,
                                shape: BoxShape.circle,
                              ),
                              child: const KijijiStiftIcon(
                                StiftIconId.close,
                                size: 12,
                                color: Color(0xFFFFFFFF),
                              ),
                            ),
                          ),
                        ),
                    ],
                  ),
              ],
              OutlinedButton.icon(
                key: const Key('market_upload_photo_btn'),
                onPressed: _isPickingPhoto || _totalPhotoCount >= _kMaxPhotos
                    ? null
                    : _pickPhoto,
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(44, 44),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 10,
                  ),
                ),
                icon: const KijijiStiftIcon(
                  StiftIconId.addPhoto,
                  size: 17,
                ),
                label: Text(
                  _totalPhotoCount == 0
                      ? 'Upload Photo'
                      : 'Add Photo ($_totalPhotoCount/$_kMaxPhotos)',
                ),
              ),
              if (_pickedPhotos.isNotEmpty)
                TextButton(
                  key: const Key('market_remove_photo_btn'),
                  onPressed: () => _removePhotoAt(0),
                  style: TextButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    foregroundColor: KijijiTokens.inkSecondary,
                  ),
                  child: const Text('Remove'),
                ),
            ],
          ),
          const SizedBox(height: 12),

          // Product Name (required, <= 80 chars) (`P1-4` fixed 12px label above)
          _composeFieldLabel('Product Name'),
          TextField(
            key: const Key('market_product_name_input'),
            controller: _nameController,
            maxLength: 80,
            decoration: _softInput(
              hint: 'e.g. Fresh Avocado Crate',
            ),
          ),
          const SizedBox(height: 8),

          // P1-8: Category moved right after Product Name near the top!
          Row(
            children: <Widget>[
              Text(
                'Category (required)',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w800,
                  color: _categoryMissing
                      ? KijijiTokens.statusDanger
                      : KijijiTokens.inkSecondary,
                ),
              ),
              if (_categoryMissing) ...<Widget>[
                const SizedBox(width: 6),
                Container(
                  key: const Key('market_category_required_indicator'),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 7,
                    vertical: 2,
                  ),
                  decoration: BoxDecoration(
                    color: KijijiTokens.statusDangerTint,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: const Text(
                    'Required',
                    style: TextStyle(
                      fontSize: 10.5,
                      fontWeight: FontWeight.w800,
                      color: KijijiTokens.statusDanger,
                    ),
                  ),
                ),
              ],
            ],
          ),
          const SizedBox(height: 6),
          Wrap(
            key: const Key('market_category_chips'),
            spacing: 8,
            runSpacing: 6,
            children: categoryOptions.map((option) {
              final bool selected = _selectedCategory == option.label;
              return ChoiceChip(
                key: Key('market_cat_${option.keySuffix}'),
                label: Text(formatCategoryLabel(option.label)),
                showCheckmark: false,
                selected: selected,
                selectedColor: KijijiTokens.surfaceEspresso,
                labelStyle: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: selected
                      ? const Color(0xFFFFFFFF)
                      : KijijiTokens.inkPrimary,
                ),
                backgroundColor: KijijiTokens.surfacePaper,
                side: BorderSide.none,
                onSelected: (_) => setState(() {
                  _selectedCategory = option.label;
                  _categoryMissing = false;
                  if (_error == 'Please select a category for your listing.') {
                    _error = null;
                    _errorTraceId = null;
                  }
                }),
              );
            }).toList(),
          ),
          const SizedBox(height: 12),

          // Short Description (optional, <= 500 chars + tabular counter)
          _composeFieldLabel('Short Description'),
          TextField(
            key: const Key('market_product_description_input'),
            controller: _descriptionController,
            minLines: 2,
            maxLines: 4,
            maxLength: 500,
            decoration: _softInput(
              hint: 'Size, quality, or pickup details…',
            ),
          ),
          // Opt-in BC-09 Local/Community AI "Improve text" seam (hidden by default)
          if (widget.textPolishService.isEnabled) ...<Widget>[
            const SizedBox(height: 6),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: <Widget>[
                OutlinedButton.icon(
                  key: const Key('market_ai_polish_btn'),
                  onPressed: _isPolishingText ? null : _polishListingText,
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 44),
                    backgroundColor: KijijiTokens.surfacePaper,
                    side: BorderSide.none,
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 10,
                    ),
                  ),
                  icon: const KijijiStiftIcon(
                    StiftIconId.sparkle,
                    size: 16,
                    color: KijijiTokens.accentBitcoinInk,
                  ),
                  label: Text(_isPolishingText ? 'Improving…' : 'Improve text'),
                ),
                if (_canUndoPolish)
                  TextButton.icon(
                    key: const Key('market_ai_polish_undo_btn'),
                    onPressed: _undoPolishText,
                    style: TextButton.styleFrom(
                      minimumSize: const Size(44, 44),
                      foregroundColor: KijijiTokens.inkSecondary,
                    ),
                    icon: const KijijiStiftIcon(
                      StiftIconId.refresh,
                      size: 15,
                      color: KijijiTokens.inkSecondary,
                    ),
                    label: const Text('Undo'),
                  ),
              ],
            ),
          ],
          const SizedBox(height: 8),

          // Price in Local Currency KES <-> sats (`P1-4` fixed 12px label above)
          _composeFieldLabel('Price ($unitLabel)'),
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
                    hint: _isSatsUnit ? 'e.g. 3500' : 'e.g. 350',
                  ),
                ),
              ),
              const SizedBox(width: 8),
              OutlinedButton.icon(
                key: const Key('market_price_unit_toggle_btn'),
                onPressed: _isSatsOnlyLocked ? null : _togglePriceUnit,
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(44, 46),
                  backgroundColor: KijijiTokens.surfacePaper,
                  side: BorderSide.none,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 10,
                  ),
                ),
                icon: const KijijiStiftIcon(StiftIconId.swapHoriz, size: 17),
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
                color: KijijiTokens.inkSecondary,
                fontFeatures: KijijiTokens.tabularFigures,
              ),
            ),
          ),
          if (_isSatsUnit) ...<Widget>[
            const SizedBox(height: 6),
            Container(
              key: const Key('market_sats_volatility_notice'),
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
              decoration: BoxDecoration(
                color: KijijiTokens.surfacePaper,
                borderRadius: BorderRadius.circular(12),
              ),
              child: const Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  KijijiStiftIcon(
                    StiftIconId.info,
                    size: 14,
                    color: KijijiTokens.accentBitcoinInk,
                  ),
                  SizedBox(width: 6),
                  Expanded(
                    child: Text(
                      'Pricing in sats keeps the satoshi amount fixed — the local currency equivalent will move with the Bitcoin exchange rate.',
                      style: TextStyle(
                        fontSize: 11.5,
                        height: 1.35,
                        color: KijijiTokens.inkSecondary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
          if (widget.snapshot.rateFreshness ==
              RateFreshnessBand.staleAmberWarn) ...<Widget>[
            const SizedBox(height: 4),
            const Text(
              'Exchange rate is over 1 hour old',
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.statusCaution,
              ),
            ),
          ] else if (_isSatsOnlyLocked) ...<Widget>[
            const SizedBox(height: 4),
            const Text(
              'Sats-only safety mode (rate > 24h old)',
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w700,
                color: KijijiTokens.statusCaution,
              ),
            ),
          ],
          const SizedBox(height: 12),

          // Stock mode (Single item / In stock)
          const Text(
            'Availability',
            style: TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 6),
          Wrap(
            spacing: 8,
            runSpacing: 6,
            children: MarketStockMode.values.map((MarketStockMode mode) {
              final bool selected = _stockMode == mode;
              return ChoiceChip(
                key: Key('market_stock_${mode.wireName}'),
                label: Text(mode.label),
                showCheckmark: false,
                selected: selected,
                selectedColor: KijijiTokens.surfaceEspresso,
                backgroundColor: KijijiTokens.surfacePaper,
                side: BorderSide.none,
                labelStyle: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: selected
                      ? const Color(0xFFFFFFFF)
                      : KijijiTokens.inkPrimary,
                ),
                onSelected: (_) => setState(() {
                  _stockMode = mode;
                  _userPickedStock = true;
                }),
              );
            }).toList(),
          ),
          const SizedBox(height: 12),

          // Fulfillment mode + optional Zero-GPS neighborhood input
          const Text(
            'Fulfillment',
            style: TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 6),
          Wrap(
            spacing: 8,
            runSpacing: 6,
            children:
                MarketFulfillmentMode.values.map((MarketFulfillmentMode mode) {
              final bool selected = _fulfillmentMode == mode;
              return ChoiceChip(
                key: Key('market_fulfillment_${mode.wireName}'),
                label: Text(mode.label),
                showCheckmark: false,
                selected: selected,
                selectedColor: KijijiTokens.surfaceEspresso,
                backgroundColor: KijijiTokens.surfacePaper,
                side: BorderSide.none,
                labelStyle: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: selected
                      ? const Color(0xFFFFFFFF)
                      : KijijiTokens.inkPrimary,
                ),
                onSelected: (_) => setState(() => _fulfillmentMode = mode),
              );
            }).toList(),
          ),
          const SizedBox(height: 8),
          _composeFieldLabel(
            'Pickup Neighborhood (optional · no exact address)',
          ),
          TextField(
            key: const Key('market_pickup_area_input'),
            controller: _pickupAreaController,
            maxLength: 48,
            decoration: _softInput(
              hint: 'e.g. Market Square, Westlands',
            ),
          ),
          const SizedBox(height: 8),

          // Payment preference
          const Text(
            'Payment Preference',
            style: TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.inkSecondary,
            ),
          ),
          const SizedBox(height: 6),
          Wrap(
            spacing: 8,
            runSpacing: 6,
            children: MarketPaymentPreference.values
                .map((MarketPaymentPreference pref) {
              final bool selected = _paymentPreference == pref;
              return ChoiceChip(
                key: Key('market_payment_${pref.wireName}'),
                label: Text(pref.label),
                showCheckmark: false,
                selected: selected,
                selectedColor: KijijiTokens.surfaceEspresso,
                backgroundColor: KijijiTokens.surfacePaper,
                side: BorderSide.none,
                labelStyle: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: selected
                      ? const Color(0xFFFFFFFF)
                      : KijijiTokens.inkPrimary,
                ),
                onSelected: (_) => setState(() {
                  _paymentPreference = pref;
                  _userPickedPayment = true;
                }),
              );
            }).toList(),
          ),
          const SizedBox(height: 12),

          // Search tags (up to 5) (`P1-4` fixed 12px labels above)
          _composeFieldLabel('Search Tags (optional, up to 5)'),
          TextField(
            key: const Key('market_tags_input'),
            controller: _tagsController,
            maxLength: 100,
            decoration: _softInput(
              hint: 'e.g. #organic, #fresh, #handmade',
            ),
          ),
          const SizedBox(height: 6),

          // Optional Free-Text Discount Badge
          _composeFieldLabel('Discount Badge (optional)'),
          TextField(
            key: const Key('market_product_discount_input'),
            controller: _discountController,
            maxLength: 28,
            decoration: _softInput(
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
                color: KijijiTokens.statusDangerTint,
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
                      color: KijijiTokens.statusDanger,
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
                          color: KijijiTokens.inkSecondary,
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
              onPressed: _isSubmitting ? null : () => _submit().ignore(),
              style: FilledButton.styleFrom(
                minimumSize: const Size(double.infinity, 48),
              ),
              child: Text(
                _isSubmitting
                    ? (_pickedPhotos.isNotEmpty
                        ? 'Uploading photos…'
                        : (_isEditMode ? 'Saving…' : 'Publishing…'))
                    : (_isEditMode ? 'Save Changes' : 'Publish Listing'),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
