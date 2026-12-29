/// International Public Nostr Profile Search Sheet (`ADR-0006` §14.3).
///
/// Supports direct `npub1...` / 64-hex lookup and bounded NIP-50 text search
/// strictly on public Nostr relays, with fail-closed `nsec1`/`ncryptsec1` rejection,
/// 1-tap isolated public `Follow` / `Following` (`kind:3`), and profile inspection.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`,
/// `lib/core/security/`, or `rust_ffi_runtime_facade.dart` imports. Strictly Stift icons only.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/blossom_image.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

Future<void> showInternationalProfileSearchSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required ValueChanged<String> onOpenProfile,
  required VoidCallback onFollowChanged,
}) {
  return showExpandableCommunitySheet<void>(
    context: context,
    builder: (BuildContext _) {
      return InternationalProfileSearchSheet(
        facade: facade,
        onOpenProfile: onOpenProfile,
        onFollowChanged: onFollowChanged,
      );
    },
  );
}

class InternationalProfileSearchSheet extends StatefulWidget {
  const InternationalProfileSearchSheet({
    super.key,
    required this.facade,
    required this.onOpenProfile,
    required this.onFollowChanged,
  });

  final AppRuntimeFacade facade;
  final ValueChanged<String> onOpenProfile;
  final VoidCallback onFollowChanged;

  @override
  State<InternationalProfileSearchSheet> createState() =>
      _InternationalProfileSearchSheetState();
}

class _InternationalProfileSearchSheetState
    extends State<InternationalProfileSearchSheet> {
  final TextEditingController _queryController = TextEditingController();
  List<InternationalProfileSearchItem> _results =
      const <InternationalProfileSearchItem>[];
  bool _loading = false;
  bool _hasSearched = false;
  String? _errorText;

  @override
  void dispose() {
    _queryController.dispose();
    super.dispose();
  }

  Future<void> _runSearch() async {
    final String query = _queryController.text.trim();
    if (query.isEmpty) {
      setState(() {
        _results = const <InternationalProfileSearchItem>[];
        _hasSearched = false;
        _errorText = null;
      });
      return;
    }
    final String lower = query.toLowerCase();
    if (lower.contains('nsec1') || lower.contains('ncryptsec1')) {
      setState(() {
        _loading = false;
        _hasSearched = true;
        _results = const <InternationalProfileSearchItem>[];
        _errorText = 'Never enter a secret key (nsec) into search.';
      });
      return;
    }
    setState(() {
      _loading = true;
      _errorText = null;
    });
    final InternationalProfileSearchResult res =
        await widget.facade.searchInternationalProfiles(query);
    if (!mounted) return;
    setState(() {
      _loading = false;
      _hasSearched = true;
      if (res.success) {
        _results = res.profiles;
        _errorText = null;
      } else {
        _results = const <InternationalProfileSearchItem>[];
        _errorText = (res.message ?? '').isNotEmpty
            ? res.message!
            : 'Could not search public Nostr profiles right now.';
      }
    });
  }

  void _toggleFollow(InternationalProfileSearchItem item) {
    final bool nowFollowing =
        widget.facade.togglePublicFollowPubkey(item.pubkey);
    setState(() {
      _results = _results
          .map(
            (InternationalProfileSearchItem p) => p.pubkey == item.pubkey
                ? p.copyWith(isFollowing: nowFollowing)
                : p,
          )
          .toList(growable: false);
    });
    widget.onFollowChanged();
  }

  static String _initialsFor(String name, String pubkey) {
    final List<String> parts = name
        .trim()
        .split(RegExp(r'\s+'))
        .where((String s) => s.isNotEmpty)
        .toList();
    if (parts.length >= 2) {
      return '${parts[0][0]}${parts[1][0]}'.toUpperCase();
    }
    if (parts.isNotEmpty && parts[0].isNotEmpty) {
      return parts[0].substring(0, parts[0].length >= 2 ? 2 : 1).toUpperCase();
    }
    return pubkey.length >= 2 ? pubkey.substring(0, 2).toUpperCase() : 'N';
  }

  @override
  Widget build(BuildContext context) {
    final double bottomInset = MediaQuery.viewInsetsOf(context).bottom;
    final double bottomSafe = effectiveBottomSafeInset(context);

    return DraggableScrollableSheet(
      initialChildSize: 0.78,
      minChildSize: 0.48,
      maxChildSize: 0.96,
      expand: false,
      builder: (BuildContext _, ScrollController scrollController) {
        return ClipRRect(
          key: const Key('international_profile_search_sheet'),
          borderRadius: const BorderRadius.vertical(
            top: Radius.circular(KijijiTokens.sheetTopRadius),
          ),
          child: Material(
            color: KijijiTokens.surfaceCardWhite,
            child: Padding(
              padding: EdgeInsets.only(bottom: bottomInset),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  const Padding(
                    padding: EdgeInsets.only(top: 10, bottom: 4),
                    child: Center(
                      child: SizedBox(
                        width: 40,
                        height: 4,
                        child: DecoratedBox(
                          decoration: BoxDecoration(
                            color: KijijiTokens.surfaceCappuccino,
                            borderRadius:
                                BorderRadius.all(Radius.circular(999)),
                          ),
                        ),
                      ),
                    ),
                  ),
                  Padding(
                    padding: const EdgeInsetsDirectional.fromSTEB(18, 4, 8, 8),
                    child: Row(
                      children: <Widget>[
                        const Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Text(
                                'Find People on Nostr',
                                style: TextStyle(
                                  fontSize: 17,
                                  fontWeight: FontWeight.w800,
                                  color: KijijiTokens.inkPrimary,
                                ),
                              ),
                              SizedBox(height: 2),
                              Text(
                                'Search by npub or name on public Nostr relays.',
                                style: TextStyle(
                                  fontSize: 12,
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
                            key: const Key(
                              'international_profile_search_close_btn',
                            ),
                            tooltip: 'Close',
                            onPressed: () => Navigator.of(context).pop(),
                            icon: const KijijiStiftIcon(
                              StiftIconId.close,
                              size: 20,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                  Padding(
                    padding: const EdgeInsetsDirectional.fromSTEB(16, 2, 16, 10),
                    child: Row(
                      children: <Widget>[
                        Expanded(
                          child: TextField(
                            key: const Key(
                              'international_profile_search_input',
                            ),
                            controller: _queryController,
                            textInputAction: TextInputAction.search,
                            autocorrect: false,
                            onSubmitted: (_) => _runSearch(),
                            decoration: InputDecoration(
                              hintText: 'npub1… or display name',
                              filled: true,
                              fillColor: KijijiTokens.surfacePaper,
                              isDense: true,
                              contentPadding: const EdgeInsets.symmetric(
                                horizontal: 14,
                                vertical: 12,
                              ),
                              border: OutlineInputBorder(
                                borderRadius: BorderRadius.circular(16),
                                borderSide: BorderSide.none,
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(width: 8),
                        SizedBox(
                          width: 44,
                          height: 44,
                          child: FilledButton(
                            key: const Key(
                              'international_profile_search_submit_btn',
                            ),
                            onPressed: _loading ? null : _runSearch,
                            style: FilledButton.styleFrom(
                              backgroundColor: KijijiTokens.surfaceEspresso,
                              foregroundColor: const Color(0xFFFFFFFF),
                              padding: EdgeInsets.zero,
                              shape: const CircleBorder(),
                            ),
                            child: const KijijiStiftIcon(
                              StiftIconId.search,
                              size: 18,
                              color: Color(0xFFFFFFFF),
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                  if (_errorText != null)
                    Padding(
                      padding: const EdgeInsetsDirectional.fromSTEB(
                        16,
                        0,
                        16,
                        10,
                      ),
                      child: Container(
                        key: const Key('international_profile_search_error'),
                        padding: const EdgeInsets.all(10),
                        decoration: BoxDecoration(
                          color: KijijiTokens.statusDangerTint,
                          borderRadius: BorderRadius.circular(12),
                        ),
                        child: Text(
                          _errorText!,
                          style: const TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w700,
                            color: KijijiTokens.statusDanger,
                          ),
                        ),
                      ),
                    ),
                  const Divider(height: 1, color: KijijiTokens.surfacePaper),
                  Expanded(
                    child: _loading
                        ? const Center(
                            child: CircularProgressIndicator(
                              color: KijijiTokens.accentBitcoinInk,
                            ),
                          )
                        : _results.isEmpty
                            ? ListView(
                                controller: scrollController,
                                padding: EdgeInsets.fromLTRB(
                                  24,
                                  28,
                                  24,
                                  bottomSafe + 24,
                                ),
                                children: <Widget>[
                                  Text(
                                    _hasSearched
                                        ? 'No matching public Nostr profiles found.'
                                        : 'Paste an npub1… key or type a name to find builders and creators to follow on International.',
                                    textAlign: TextAlign.center,
                                    style: const TextStyle(
                                      fontSize: 13.5,
                                      height: 1.4,
                                      color: KijijiTokens.inkSecondary,
                                    ),
                                  ),
                                ],
                              )
                            : ListView.separated(
                                controller: scrollController,
                                padding: EdgeInsets.fromLTRB(
                                  16,
                                  10,
                                  16,
                                  bottomSafe + 16,
                                ),
                                itemCount: _results.length,
                                separatorBuilder: (_, __) =>
                                    const SizedBox(height: 8),
                                itemBuilder: (_, int i) {
                                  final InternationalProfileSearchItem item =
                                      _results[i];
                                  final bool following = widget.facade
                                      .isFollowingPublicPubkey(item.pubkey);
                                  final String initials = _initialsFor(
                                    item.displayName,
                                    item.pubkey,
                                  );
                                  return Material(
                                    color: KijijiTokens.surfacePaper,
                                    borderRadius: BorderRadius.circular(18),
                                    child: InkWell(
                                      key: Key(
                                        'intl_search_profile_row_${item.pubkey}',
                                      ),
                                      borderRadius: BorderRadius.circular(18),
                                      onTap: () {
                                        Navigator.of(context).pop();
                                        widget.onOpenProfile(item.pubkey);
                                      },
                                      child: Padding(
                                        padding: const EdgeInsets.symmetric(
                                          horizontal: 12,
                                          vertical: 10,
                                        ),
                                        child: Row(
                                          children: <Widget>[
                                            CircleAvatar(
                                              radius: 21,
                                              backgroundColor:
                                                  KijijiTokens.surfaceCardWhite,
                                              child: item.pictureUrl != null
                                                  ? ClipOval(
                                                      child: KijijiBlossomImage(
                                                        facade: widget.facade,
                                                        imageUrl:
                                                            item.pictureUrl,
                                                        isInternational: true,
                                                        showInternationalImages:
                                                            widget.facade
                                                                .showInternationalImages,
                                                        privateCommunityHosts:
                                                            widget.facade
                                                                .privateCommunityHosts,
                                                        allowPublicHttps: true,
                                                        width: 42,
                                                        height: 42,
                                                        fit: BoxFit.cover,
                                                        fallbackBuilder: (_) =>
                                                            Center(
                                                          child: Text(
                                                            initials,
                                                            style:
                                                                const TextStyle(
                                                              fontSize: 13,
                                                              fontWeight:
                                                                  FontWeight
                                                                      .w800,
                                                              color: KijijiTokens
                                                                  .inkPrimary,
                                                            ),
                                                          ),
                                                        ),
                                                      ),
                                                    )
                                                  : Text(
                                                      initials,
                                                      style: const TextStyle(
                                                        fontSize: 13,
                                                        fontWeight:
                                                            FontWeight.w800,
                                                        color: KijijiTokens
                                                            .inkPrimary,
                                                      ),
                                                    ),
                                            ),
                                            const SizedBox(width: 10),
                                            Expanded(
                                              child: Column(
                                                crossAxisAlignment:
                                                    CrossAxisAlignment.start,
                                                children: <Widget>[
                                                  Text(
                                                    item.displayName,
                                                    maxLines: 1,
                                                    overflow:
                                                        TextOverflow.ellipsis,
                                                    style: const TextStyle(
                                                      fontSize: 14,
                                                      fontWeight:
                                                          FontWeight.w800,
                                                      color: KijijiTokens
                                                          .inkPrimary,
                                                    ),
                                                  ),
                                                  if (item.nip05 != null ||
                                                      item.npub.isNotEmpty)
                                                    Text(
                                                      item.nip05 ?? item.npub,
                                                      maxLines: 1,
                                                      overflow:
                                                          TextOverflow.ellipsis,
                                                      style: const TextStyle(
                                                        fontSize: 11.5,
                                                        color: KijijiTokens
                                                            .inkMuted,
                                                      ),
                                                    ),
                                                  if (item.about.isNotEmpty)
                                                    Padding(
                                                      padding:
                                                          const EdgeInsets.only(
                                                        top: 2,
                                                      ),
                                                      child: Text(
                                                        item.about,
                                                        maxLines: 2,
                                                        overflow: TextOverflow
                                                            .ellipsis,
                                                        style: const TextStyle(
                                                          fontSize: 12,
                                                          height: 1.3,
                                                          color: KijijiTokens
                                                              .inkSecondary,
                                                        ),
                                                      ),
                                                    ),
                                                ],
                                              ),
                                            ),
                                            const SizedBox(width: 8),
                                            ConstrainedBox(
                                              constraints: const BoxConstraints(
                                                minHeight: 40,
                                              ),
                                              child: FilledButton(
                                                key: Key(
                                                  'intl_search_follow_btn_${item.pubkey}',
                                                ),
                                                onPressed: () =>
                                                    _toggleFollow(item),
                                                style: FilledButton.styleFrom(
                                                  backgroundColor: following
                                                      ? KijijiTokens
                                                          .surfaceCardWhite
                                                      : KijijiTokens
                                                          .surfaceEspresso,
                                                  foregroundColor: following
                                                      ? KijijiTokens.inkPrimary
                                                      : const Color(0xFFFFFFFF),
                                                  padding: const EdgeInsets
                                                      .symmetric(
                                                    horizontal: 14,
                                                    vertical: 8,
                                                  ),
                                                  shape: RoundedRectangleBorder(
                                                    borderRadius:
                                                        BorderRadius.circular(
                                                      999,
                                                    ),
                                                  ),
                                                ),
                                                child: Text(
                                                  following
                                                      ? 'Following'
                                                      : 'Follow',
                                                  style: const TextStyle(
                                                    fontSize: 12.5,
                                                    fontWeight: FontWeight.w800,
                                                  ),
                                                ),
                                              ),
                                            ),
                                          ],
                                        ),
                                      ),
                                    ),
                                  );
                                },
                              ),
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
  }
}
