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
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';

Future<void> showWalletContactsSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required ValueChanged<WalletContactItem> onPayContact,
  required ValueChanged<String> onOpenProfile,
  required VoidCallback onContactsChanged,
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
      setState(
        () => _error = 'Enter a valid Lightning Address (e.g. mama@kijiji.app).',
      );
      return;
    }
    widget.facade.addWalletContact(
      displayName: name,
      lud16: lud16,
      roleBadge: _selectedRole,
    );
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
    final double maxH = MediaQuery.of(context).size.height * 0.88;
    final List<WalletContactItem> contacts = widget.facade.loadWalletContacts();

    return ConstrainedBox(
      key: const Key('wallet_contacts_sheet'),
      constraints: BoxConstraints(maxHeight: maxH),
      child: SingleChildScrollView(
        padding: EdgeInsets.fromLTRB(
          16,
          14,
          16,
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
            Row(
              children: <Widget>[
                Container(
                  width: 36,
                  height: 36,
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.surfaceSunGold,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: const Icon(
                    Icons.contacts_outlined,
                    size: 19,
                    color: BitcoinBabiesTokens.surfaceEspresso,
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
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                      Text(
                        '1-tap Spark payments to trusted neighbors',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 11.5,
                          color: BitcoinBabiesTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
                OutlinedButton(
                  key: const Key('contacts_toggle_add_btn'),
                  onPressed: () => setState(() {
                    _showAddForm = !_showAddForm;
                    _error = null;
                  }),
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(44, 34),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 4,
                    ),
                  ),
                  child: Text(_showAddForm ? 'Cancel' : '+ Add'),
                ),
                IconButton(
                  key: const Key('contacts_close_btn'),
                  tooltip: 'Close',
                  icon: const Icon(Icons.close, size: 20),
                  onPressed: () => Navigator.of(context).pop(),
                ),
              ],
            ),
            const SizedBox(height: 12),

            if (_showAddForm) ...<Widget>[
              Container(
                key: const Key('contacts_add_form'),
                width: double.infinity,
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.surfaceEditorialTint,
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
                        color: BitcoinBabiesTokens.inkPrimary,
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
                        fillColor: BitcoinBabiesTokens.surfaceCardWhite,
                        border: OutlineInputBorder(
                          borderRadius: BorderRadius.circular(12),
                          borderSide: BorderSide.none,
                        ),
                      ),
                    ),
                    const SizedBox(height: 8),
                    TextField(
                      key: const Key('contact_lud16_input'),
                      controller: _lud16Controller,
                      autocorrect: false,
                      enableSuggestions: false,
                      decoration: InputDecoration(
                        labelText: 'Lightning Address (lud16)',
                        hintText: 'njeri@kijiji.app',
                        isDense: true,
                        filled: true,
                        fillColor: BitcoinBabiesTokens.surfaceCardWhite,
                        border: OutlineInputBorder(
                          borderRadius: BorderRadius.circular(12),
                          borderSide: BorderSide.none,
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
                          selectedColor: BitcoinBabiesTokens.surfaceSunGold,
                          backgroundColor: BitcoinBabiesTokens.surfacePaper,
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
                          color: BitcoinBabiesTokens.statusDanger,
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

            if (contacts.isEmpty)
              Center(
                child: EmptyStateStickerView(
                  key: const Key('contacts_empty_view'),
                  assetPath: 'assets/stickers/contacts_empty.png',
                  title: 'No contacts saved yet',
                  subtitle:
                      'Save trusted neighbors and verified Kimbo merchants for 1-tap Spark payments.',
                  ctaLabel: 'Add First Contact',
                  onCtaPressed: () => setState(() => _showAddForm = true),
                  imageSize: 140,
                ),
              )
            else
              ...contacts.map((WalletContactItem contact) {
                return Container(
                  key: Key('contact_row_${contact.id}'),
                  margin: const EdgeInsets.only(bottom: 8),
                  padding: const EdgeInsets.all(11),
                  decoration: BoxDecoration(
                    color: BitcoinBabiesTokens.surfacePaper,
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
                                    BitcoinBabiesTokens.surfaceCardWhite,
                                child: Text(
                                  _initialsFor(contact.displayName),
                                  style: const TextStyle(
                                    fontSize: 12,
                                    fontWeight: FontWeight.w800,
                                    color: BitcoinBabiesTokens.inkPrimary,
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
                                        color: BitcoinBabiesTokens.inkPrimary,
                                      ),
                                    ),
                                    Text(
                                      contact.roleBadge,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(
                                        fontSize: 11,
                                        fontWeight: FontWeight.w700,
                                        color: BitcoinBabiesTokens.inkSecondary,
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
                                          color: BitcoinBabiesTokens.inkMuted,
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
                      const SizedBox(width: 8),
                      FilledButton(
                        key: Key('contact_pay_btn_${contact.id}'),
                        onPressed: () {
                          Navigator.of(context).pop();
                          widget.onPayContact(contact);
                        },
                        style: FilledButton.styleFrom(
                          backgroundColor: BitcoinBabiesTokens.accentBitcoin,
                          foregroundColor: BitcoinBabiesTokens.surfaceEspresso,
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
                    ],
                  ),
                );
              }),
          ],
        ),
      ),
    );
  }
}
