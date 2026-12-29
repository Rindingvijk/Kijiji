/// Community Wallet Contacts Bottom Sheet.
///
/// Features:
/// - Saved neighbors & merchants with avatar, role badge & LTR monospace `lud16`
/// - Tapping avatar/name opens `PublicProfileSheet`
/// - 1-tap `Pay` button closes sheet and pre-fills Wallet Send with `contact.lud16`
/// - Collapsible `+ Add Contact` form & `contacts_empty.png` sticker when empty
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `lib/core/security/`, or `rust_ffi_runtime_facade.dart`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

Future<void> showWalletContactsSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required ValueChanged<WalletContactItem> onPayContact,
  required ValueChanged<String> onOpenProfile,
  required VoidCallback onContactsChanged,
}) {
  return showRoundedCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return WalletContactsSheet(
        facade: facade,
        onPayContact: onPayContact,
        onOpenProfile: onOpenProfile,
        onContactsChanged: onContactsChanged,
      );
    },
  );
}

class WalletContactsSheet extends StatefulWidget {
  const WalletContactsSheet({
    super.key,
    required this.facade,
    required this.onPayContact,
    required this.onOpenProfile,
    required this.onContactsChanged,
  });

  final AppRuntimeFacade facade;
  final ValueChanged<WalletContactItem> onPayContact;
  final ValueChanged<String> onOpenProfile;
  final VoidCallback onContactsChanged;

  @override
  State<WalletContactsSheet> createState() => _WalletContactsSheetState();
}

class _WalletContactsSheetState extends State<WalletContactsSheet> {
  static const List<String> _roleOptions = <String>[
    'Neighbor',
    'Verified Merchant',
    'Community Steward',
  ];

  final TextEditingController _nameController = TextEditingController();
  final TextEditingController _lud16Controller = TextEditingController();
  bool _showAddForm = false;
  String _selectedRole = 'Neighbor';
  String? _error;
  String _communityName = '';
  List<CommunityMemberEntry> _neighbors = const <CommunityMemberEntry>[];

  @override
  void initState() {
    super.initState();
    _communityName = widget.facade.loadActiveCommunity().name;
    _loadNeighbors();
  }

  Future<void> _loadNeighbors() async {
    try {
      final CommunityMemberDirectoryResult dir =
          await widget.facade.loadCommunityMemberDirectory();
      if (!mounted) return;
      if (dir.success) {
        setState(() {
          if (dir.communityName.trim().isNotEmpty) {
            _communityName = dir.communityName.trim();
          }
          _neighbors = dir.members;
        });
      }
    } on Object {
      // Non-fatal; external contacts remain accessible.
    }
  }

  @override
  void dispose() {
    _nameController.dispose();
    _lud16Controller.dispose();
    super.dispose();
  }

  static final RegExp _strictLud16Pattern =
      RegExp(r'^[a-z0-9._-]+@[a-z0-9.-]+\.[a-z]{2,}$');
  static final RegExp _forbiddenControlBidiZeroWidthPattern = RegExp(
    r'[\u0000-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]',
  );

  static bool _hasForbiddenMarkupOrControl(String raw) {
    final String lower = raw.toLowerCase();
    return raw.contains('<') ||
        raw.contains('>') ||
        lower.contains('javascript:') ||
        lower.contains('data:text/html') ||
        _forbiddenControlBidiZeroWidthPattern.hasMatch(raw);
  }

  static bool _isValidLud16(String rawInput) {
    if (_hasForbiddenMarkupOrControl(rawInput)) {
      return false;
    }
    final String normalized = rawInput.trim().toLowerCase();
    if (normalized.isEmpty || normalized.contains('..')) {
      return false;
    }
    final List<String> parts = normalized.split('@');
    if (parts.length != 2) {
      return false;
    }
    final String domain = parts[1];
    if (domain.startsWith('.') ||
        domain.startsWith('-') ||
        domain.endsWith('-')) {
      return false;
    }
    return _strictLud16Pattern.hasMatch(normalized);
  }

  void _saveContact() {
    final String rawName = _nameController.text;
    final String name = rawName.trim();
    final String rawLud16 = _lud16Controller.text;
    final String lud16 = rawLud16.trim().toLowerCase();
    if (name.isEmpty) {
      setState(() => _error = 'Enter a neighbor or merchant name.');
      return;
    }
    if (_hasForbiddenMarkupOrControl(rawName)) {
      setState(
        () => _error =
            'Name must not contain HTML markup or hidden control characters.',
      );
      return;
    }
    if (!_isValidLud16(rawLud16)) {
      final String exampleDomain =
          widget.facade.platformLnurlDomain.trim().isNotEmpty
              ? widget.facade.platformLnurlDomain.trim()
              : 'community.example';
      setState(
        () => _error =
            'Enter a valid Lightning Address (e.g. mama@$exampleDomain).',
      );
      return;
    }
    try {
      widget.facade.addWalletContact(
        displayName: name,
        lud16: lud16,
        roleBadge: _selectedRole,
      );
    } on FormatException catch (e) {
      setState(
        () => _error = e.message.trim().isNotEmpty
            ? e.message.trim()
            : 'Could not save contact. Please verify the name and Lightning address.',
      );
      return;
    } on Object {
      setState(
        () => _error =
            'Could not save contact. Please verify the name and Lightning address.',
      );
      return;
    }
    _nameController.clear();
    _lud16Controller.clear();
    setState(() {
      _showAddForm = false;
      _error = null;
    });
    widget.onContactsChanged();
  }

  static String _initialsFor(String name) {
    final List<String> parts = name
        .trim()
        .split(RegExp(r'\s+'))
        .where((String s) => s.isNotEmpty)
        .toList();
    if (parts.isEmpty) return 'NB';
    if (parts.length == 1) {
      return parts.first.length >= 2
          ? parts.first.substring(0, 2).toUpperCase()
          : parts.first.toUpperCase();
    }
    return '${parts.first[0]}${parts[1][0]}'.toUpperCase();
  }

  @override
  Widget build(BuildContext context) {
    final AppLanguage lang = resolveAppLanguage(context);
    final List<WalletContactItem> contacts = widget.facade.loadWalletContacts();
    final List<CommunityMemberEntry> payableNeighbors = _neighbors
        .where((CommunityMemberEntry m) => m.hasPaymentAddress)
        .toList(growable: false);
    final String neighborsHeader = AppStrings.t(lang, 'contacts_neighbors_in')
        .replaceAll(
          '{community}',
          _communityName.isNotEmpty ? _communityName : 'Community',
        );
    final String? blossomOrigin = widget.facade.activeBlossomOriginUrl;

    return RoundedSheetFrame(
      key: const Key('wallet_contacts_sheet'),
      closeButtonKey: const Key('contacts_close_btn'),
      headerContent: Row(
        children: <Widget>[
          Container(
            width: 36,
            height: 36,
            decoration: BoxDecoration(
              color: KijijiTokens.surfaceSunGold,
              borderRadius: BorderRadius.circular(12),
            ),
            child: const KijijiStiftIcon(
              StiftIconId.contacts,
              size: 19,
              color: KijijiTokens.surfaceEspresso,
            ),
          ),
          const SizedBox(width: 10),
          const Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  'Community Contacts',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                Text(
                  '1-tap Bitcoin payments to trusted neighbors',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 11.5,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(width: 6),
          OutlinedButton(
            key: const Key('contacts_toggle_add_btn'),
            onPressed: () => setState(() {
              _showAddForm = !_showAddForm;
              _error = null;
            }),
            style: OutlinedButton.styleFrom(
              minimumSize: const Size(44, 36),
              padding: const EdgeInsets.symmetric(
                horizontal: 10,
                vertical: 4,
              ),
            ),
            child: Text(_showAddForm ? 'Cancel' : '+ Add'),
          ),
        ],
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[

            if (_showAddForm) ...<Widget>[
              Container(
                key: const Key('contacts_add_form'),
                width: double.infinity,
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfaceEditorialTint,
                  borderRadius: BorderRadius.circular(18),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    const Text(
                      'Add Community Contact',
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w800,
                        color: KijijiTokens.inkPrimary,
                      ),
                    ),
                    const SizedBox(height: 10),
                    TextField(
                      key: const Key('contact_name_input'),
                      controller: _nameController,
                      decoration: InputDecoration(
                        labelText: 'Name',
                        hintText: 'e.g. Mama Njeri Bakery',
                        isDense: true,
                        filled: true,
                        fillColor: KijijiTokens.surfaceCardWhite,
                        border: OutlineInputBorder(
                          borderRadius: BorderRadius.circular(12),
                          borderSide: BorderSide.none,
                        ),
                      ),
                    ),
                    const SizedBox(height: 8),
                    Directionality(
                      textDirection: TextDirection.ltr,
                      child: TextField(
                        key: const Key('contact_lud16_input'),
                        controller: _lud16Controller,
                        autocorrect: false,
                        enableSuggestions: false,
                        decoration: InputDecoration(
                          labelText: 'Lightning Address',
                          hintText:
                              'njeri@${widget.facade.platformLnurlDomain.trim().isNotEmpty ? widget.facade.platformLnurlDomain.trim() : 'community.example'}',
                          isDense: true,
                          filled: true,
                          fillColor: KijijiTokens.surfaceCardWhite,
                          border: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(12),
                            borderSide: BorderSide.none,
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(height: 8),
                    Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: _roleOptions.map((String role) {
                        return ChoiceChip(
                          label: Text(role, style: const TextStyle(fontSize: 11)),
                          selected: _selectedRole == role,
                          selectedColor: KijijiTokens.surfaceSunGold,
                          backgroundColor: KijijiTokens.surfacePaper,
                          side: BorderSide.none,
                          onSelected: (_) =>
                              setState(() => _selectedRole = role),
                        );
                      }).toList(),
                    ),
                    if (_error != null) ...<Widget>[
                      const SizedBox(height: 8),
                      Text(
                        _error!,
                        key: const Key('contacts_error_banner'),
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w700,
                          color: KijijiTokens.statusDanger,
                        ),
                      ),
                    ],
                    const SizedBox(height: 10),
                    SizedBox(
                      width: double.infinity,
                      child: FilledButton(
                        key: const Key('contact_save_btn'),
                        onPressed: _saveContact,
                        child: const Text('Save Contact'),
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
            ],

            // Section 1 (`R-03`): Auto-populated Neighbors in `<Community>`
            if (payableNeighbors.isNotEmpty) ...<Widget>[
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Text(
                  neighborsHeader,
                  key: const Key('contacts_neighbors_section'),
                  style: const TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w800,
                    letterSpacing: 0.2,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
              ),
              ...payableNeighbors.map((CommunityMemberEntry member) {
                final String? avatarUrl =
                    AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
                  member.pictureUrl,
                  allowedBlossomOriginUrl: blossomOrigin,
                );
                final String roleLabel = member.isVerifiedMerchant
                    ? 'Verified Merchant'
                    : (member.isCommunitySteward
                        ? 'Community Steward'
                        : 'Neighbor');
                return Container(
                  key: Key('neighbor_row_${member.pubkey}'),
                  margin: const EdgeInsets.only(bottom: 8),
                  padding: const EdgeInsets.all(11),
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfacePaper,
                    borderRadius: BorderRadius.circular(18),
                  ),
                  child: Row(
                    children: <Widget>[
                      Expanded(
                        child: InkWell(
                          key: Key('neighbor_profile_tap_${member.pubkey}'),
                          onTap: () {
                            Navigator.of(context).pop();
                            widget.onOpenProfile(member.pubkey);
                          },
                          borderRadius: BorderRadius.circular(12),
                          child: Row(
                            children: <Widget>[
                              CircleAvatar(
                                radius: 19,
                                backgroundColor: KijijiTokens.surfaceSunGold,
                                child: avatarUrl != null && avatarUrl.isNotEmpty
                                    ? ClipOval(
                                        child: KijijiBlossomImage(
                                          facade: widget.facade,
                                          imageUrl: avatarUrl,
                                          allowedBlossomOriginUrl:
                                              blossomOrigin,
                                          width: 38,
                                          height: 38,
                                          fit: BoxFit.cover,
                                          fallbackBuilder: (_) => Text(
                                            _initialsFor(member.displayName),
                                            style: const TextStyle(
                                              fontSize: 12,
                                              fontWeight: FontWeight.w800,
                                              color:
                                                  KijijiTokens.surfaceEspresso,
                                            ),
                                          ),
                                        ),
                                      )
                                    : Text(
                                        _initialsFor(member.displayName),
                                        style: const TextStyle(
                                          fontSize: 12,
                                          fontWeight: FontWeight.w800,
                                          color: KijijiTokens.surfaceEspresso,
                                        ),
                                      ),
                              ),
                              const SizedBox(width: 10),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: <Widget>[
                                    Text(
                                      member.displayName,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(
                                        fontSize: 13.5,
                                        fontWeight: FontWeight.w800,
                                        color: KijijiTokens.inkPrimary,
                                      ),
                                    ),
                                    Text(
                                      roleLabel,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(
                                        fontSize: 11,
                                        fontWeight: FontWeight.w700,
                                        color: KijijiTokens.inkSecondary,
                                      ),
                                    ),
                                    Directionality(
                                      textDirection: TextDirection.ltr,
                                      child: Text(
                                        member.lud16 ?? '',
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontSize: 11.5,
                                          fontFamily: 'monospace',
                                          color: KijijiTokens.inkMuted,
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                      const SizedBox(width: 6),
                      FilledButton(
                        key: Key('neighbor_pay_btn_${member.pubkey}'),
                        onPressed: () {
                          Navigator.of(context).pop();
                          widget.onPayContact(
                            WalletContactItem(
                              id: 'dir_${member.pubkey}',
                              displayName: member.displayName,
                              lud16: member.lud16!,
                              neighborhoodLabel: _communityName,
                              roleBadge: roleLabel,
                              pubkey: member.pubkey,
                            ),
                          );
                        },
                        style: FilledButton.styleFrom(
                          backgroundColor: KijijiTokens.accentBitcoin,
                          foregroundColor: KijijiTokens.surfaceEspresso,
                          minimumSize: const Size(44, 44),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 6,
                          ),
                        ),
                        child: Text(
                          AppStrings.t(lang, 'pay_action'),
                          maxLines: 1,
                          softWrap: false,
                        ),
                      ),
                    ],
                  ),
                );
              }),
              const SizedBox(height: 12),
            ],

            // Section 2 (`R-03`): Saved External Contacts
            if (contacts.isNotEmpty)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Text(
                  AppStrings.t(lang, 'contacts_external'),
                  key: const Key('contacts_external_section'),
                  style: const TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w800,
                    letterSpacing: 0.2,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
              ),

            if (contacts.isEmpty)
              Center(
                child: EmptyStateStickerView(
                  key: const Key('contacts_empty_view'),
                  assetPath: 'assets/stickers/contacts_empty.png',
                  title: 'No contacts saved yet',
                  subtitle:
                      'Save trusted neighbors and local merchants for 1-tap Bitcoin payments.',
                  ctaLabel: 'Add First Contact',
                  onCtaPressed: () => setState(() => _showAddForm = true),
                  imageSize: payableNeighbors.isEmpty ? 140 : 92,
                ),
              )
            else
              ...contacts.map((WalletContactItem contact) {
                return Container(
                  key: Key('contact_row_${contact.id}'),
                  margin: const EdgeInsets.only(bottom: 8),
                  padding: const EdgeInsets.all(11),
                  decoration: BoxDecoration(
                    color: KijijiTokens.surfacePaper,
                    borderRadius: BorderRadius.circular(18),
                  ),
                  child: Row(
                    children: <Widget>[
                      Expanded(
                        child: InkWell(
                          key: Key('contact_profile_tap_${contact.id}'),
                          onTap: contact.pubkey != null
                              ? () {
                                  Navigator.of(context).pop();
                                  widget.onOpenProfile(contact.pubkey!);
                                }
                              : null,
                          borderRadius: BorderRadius.circular(12),
                          child: Row(
                            children: <Widget>[
                              CircleAvatar(
                                radius: 19,
                                backgroundColor:
                                    KijijiTokens.surfaceCardWhite,
                                child: Text(
                                  _initialsFor(contact.displayName),
                                  style: const TextStyle(
                                    fontSize: 12,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                              ),
                              const SizedBox(width: 10),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: <Widget>[
                                    Text(
                                      contact.displayName,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(
                                        fontSize: 13.5,
                                        fontWeight: FontWeight.w800,
                                        color: KijijiTokens.inkPrimary,
                                      ),
                                    ),
                                    Text(
                                      contact.roleBadge,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(
                                        fontSize: 11,
                                        fontWeight: FontWeight.w700,
                                        color: KijijiTokens.inkSecondary,
                                      ),
                                    ),
                                    Directionality(
                                      textDirection: TextDirection.ltr,
                                      child: Text(
                                        contact.lud16,
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontSize: 11.5,
                                          fontFamily: 'monospace',
                                          color: KijijiTokens.inkMuted,
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                      const SizedBox(width: 6),
                      FilledButton(
                        key: Key('contact_pay_btn_${contact.id}'),
                        onPressed: () {
                          Navigator.of(context).pop();
                          widget.onPayContact(contact);
                        },
                        style: FilledButton.styleFrom(
                          backgroundColor: KijijiTokens.accentBitcoin,
                          foregroundColor: KijijiTokens.surfaceEspresso,
                          minimumSize: const Size(44, 36),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 6,
                          ),
                        ),
                        child: const Text(
                          'Pay',
                          maxLines: 1,
                          softWrap: false,
                        ),
                      ),
                      IconButton(
                        key: Key('contact_remove_btn_${contact.id}'),
                        tooltip: 'Remove contact',
                        constraints: const BoxConstraints(
                          minWidth: 44,
                          minHeight: 44,
                        ),
                        padding: EdgeInsets.zero,
                        icon: const KijijiStiftIcon(
                          StiftIconId.trash,
                          size: 18,
                          color: KijijiTokens.inkMuted,
                        ),
                        onPressed: () {
                          if (widget.facade.removeWalletContact(contact.id)) {
                            widget.onContactsChanged();
                            setState(() {});
                          }
                        },
                      ),
                    ],
                  ),
                );
              }),
        ],
      ),
    );
  }
}
