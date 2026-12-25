/// Tier-3 Authenticated Class `B-1` Blossom & Scoped Image Widget (`C2`, `SEC-B1-02`, `DAG-03`).
///
/// Renders volatile RAM bytes (`localBytes`), authenticated Class `B-1` Community
/// Blossom images via `AppRuntimeFacade.peekCachedBlossomImageBytes` +
/// `AppRuntimeFacade.fetchAuthenticatedBlossomImage` (preventing `401 Unauthorized`
/// and zero unauthenticated `Image.network` leaks against private Blossom hosts),
/// or opt-in public International `https://` images strictly sanitized by
/// `AppRuntimeFacade.resolveDisplayImageUrl`.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, or `lib/core/security/` imports.

import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';

class KijijiBlossomImage extends StatefulWidget {
  const KijijiBlossomImage({
    super.key,
    required this.facade,
    required this.imageUrl,
    this.localBytes,
    this.isInternational = false,
    this.showInternationalImages = false,
    this.allowPublicHttps = false,
    this.privateCommunityHosts = const <String>{},
    this.allowedBlossomOriginUrl,
    this.width,
    this.height,
    this.fit = BoxFit.cover,
    this.alignment = Alignment.center,
    this.semanticLabel,
    this.excludeFromSemantics = false,
    required this.fallbackBuilder,
  });

  final AppRuntimeFacade? facade;
  final String? imageUrl;
  final Uint8List? localBytes;
  final bool isInternational;
  final bool showInternationalImages;

  /// Opt-in flag (default `false`) permitting validated external `https://`
  /// avatars/banners (e.g., Public Blossom `blossom.primal.net` or imported Nostr
  /// profile images) to render safely via `Image.network` with zero community
  /// auth headers while keeping private community `B-1` hosts strictly pinned.
  final bool allowPublicHttps;
  final Set<String> privateCommunityHosts;
  final String? allowedBlossomOriginUrl;
  final double? width;
  final double? height;
  final BoxFit fit;
  final AlignmentGeometry alignment;
  final String? semanticLabel;
  final bool excludeFromSemantics;
  final WidgetBuilder fallbackBuilder;

  @override
  State<KijijiBlossomImage> createState() => _KijijiBlossomImageState();
}

class _KijijiBlossomImageState extends State<KijijiBlossomImage> {
  String? _inFlightRequestKey;
  String? _settledSuccessKey;
  Uint8List? _fetchedBytes;

  void _replaceFetchedBytes(Uint8List? nextOwnedBytes) {
    final Uint8List? previous = _fetchedBytes;
    if (previous != null && !identical(previous, nextOwnedBytes)) {
      AppRuntimeFacade.zeroizeByteBuffer(previous);
    }
    _fetchedBytes = nextOwnedBytes;
  }

  String? get _effectiveOrigin =>
      widget.allowedBlossomOriginUrl ?? widget.facade?.activeBlossomOriginUrl;

  String? _computeBlossomTarget() {
    if (widget.localBytes != null && widget.localBytes!.isNotEmpty) {
      return null;
    }
    if (widget.isInternational) {
      return null;
    }
    final AppRuntimeFacade? facade = widget.facade;
    final String? raw = widget.imageUrl?.trim();
    if (facade == null || raw == null || raw.isEmpty) {
      return null;
    }
    final String? origin = _effectiveOrigin;
    final String? pinnedUrl = AppRuntimeFacade.sanitizePinnedBlossomImageUrl(
      raw,
      allowedBlossomOriginUrl: origin,
    );
    final String? digest = AppRuntimeFacade.extractPinnedBlossomSha256(
      pinnedUrl ?? raw,
      allowedBlossomOriginUrl: origin,
    );
    if (digest == null) {
      return null;
    }
    return pinnedUrl ?? raw;
  }

  String? _computeRequestKey(String? blossomTarget) {
    if (blossomTarget == null || widget.facade == null) {
      return null;
    }
    final String? digest = AppRuntimeFacade.extractPinnedBlossomSha256(
      blossomTarget,
      allowedBlossomOriginUrl: _effectiveOrigin,
    );
    if (digest == null) {
      return null;
    }
    return '${identityHashCode(widget.facade)}|${_effectiveOrigin ?? ''}|$digest';
  }

  @override
  void initState() {
    super.initState();
    _syncFetchState();
  }

  @override
  void didUpdateWidget(covariant KijijiBlossomImage oldWidget) {
    super.didUpdateWidget(oldWidget);
    _syncFetchState();
  }

  @override
  void dispose() {
    _inFlightRequestKey = null;
    _settledSuccessKey = null;
    _replaceFetchedBytes(null);
    super.dispose();
  }

  void _syncFetchState() {
    final String? blossomTarget = _computeBlossomTarget();
    final String? nextKey = _computeRequestKey(blossomTarget);

    if (nextKey == null) {
      _inFlightRequestKey = null;
      _settledSuccessKey = null;
      _replaceFetchedBytes(null);
      return;
    }

    // Already settled with widget-owned isolated bytes for this exact key
    // (survives LRU cache eviction without re-fetching or zeroed-buffer corruption).
    if (_settledSuccessKey == nextKey &&
        _fetchedBytes != null &&
        _fetchedBytes!.isNotEmpty) {
      return;
    }

    // Check synchronous RAM cache first to guarantee zero flicker across rebuilds.
    final Uint8List? cached =
        widget.facade!.peekCachedBlossomImageBytes(blossomTarget!);
    if (cached != null && cached.isNotEmpty) {
      final Uint8List ownedCopy = Uint8List.fromList(cached);
      _inFlightRequestKey = null;
      _settledSuccessKey = nextKey;
      _replaceFetchedBytes(ownedCopy);
      return;
    }

    // If a fetch for this exact key is already in-flight, do not duplicate it.
    // Note: transient offline `null` failures clear `_inFlightRequestKey` in
    // `finally` and never set `_settledSuccessKey`, so reconnect/rebuild retries cleanly!
    if (_inFlightRequestKey == nextKey) {
      return;
    }

    _settledSuccessKey = null;
    _replaceFetchedBytes(null);
    _inFlightRequestKey = nextKey;
    _fetchAuthenticated(requestKey: nextKey, target: blossomTarget);
  }

  Future<void> _fetchAuthenticated({
    required String requestKey,
    required String target,
  }) async {
    final AppRuntimeFacade? facade = widget.facade;
    if (facade == null) {
      if (_inFlightRequestKey == requestKey) {
        _inFlightRequestKey = null;
      }
      return;
    }
    try {
      final Uint8List? bytes =
          await facade.fetchAuthenticatedBlossomImage(target);
      if (!mounted || _inFlightRequestKey != requestKey) {
        return;
      }
      if (bytes != null && bytes.isNotEmpty) {
        final Uint8List ownedCopy = Uint8List.fromList(bytes);
        setState(() {
          _inFlightRequestKey = null;
          _settledSuccessKey = requestKey;
          _replaceFetchedBytes(ownedCopy);
        });
      }
    } on Object {
      // Fail closed to fallbackBuilder; never leak raw exceptions or fall back to Image.network.
    } finally {
      if (_inFlightRequestKey == requestKey) {
        _inFlightRequestKey = null;
      }
    }
  }

  Widget _buildMemoryImage(BuildContext context, Uint8List bytes) {
    return Image.memory(
      bytes,
      width: widget.width,
      height: widget.height,
      fit: widget.fit,
      alignment: widget.alignment,
      gaplessPlayback: true,
      semanticLabel: widget.semanticLabel,
      excludeFromSemantics: widget.excludeFromSemantics,
      errorBuilder: (BuildContext ctx, Object _, StackTrace? __) =>
          widget.fallbackBuilder(ctx),
    );
  }

  Set<String> _effectiveBlockedHosts() {
    final String? originHost =
        Uri.tryParse(_effectiveOrigin ?? '')?.host.toLowerCase();
    return <String>{
      ...widget.privateCommunityHosts,
      ...?widget.facade?.privateCommunityHosts,
      if (originHost != null && originHost.isNotEmpty) originHost,
    };
  }

  @override
  Widget build(BuildContext context) {
    final Uint8List? local = widget.localBytes;
    if (local != null && local.isNotEmpty) {
      return _buildMemoryImage(context, local);
    }

    if (!widget.isInternational) {
      final String? blossomTarget = _computeBlossomTarget();
      final String? currentKey = _computeRequestKey(blossomTarget);
      if (blossomTarget != null &&
          currentKey != null &&
          widget.facade != null) {
        if (_settledSuccessKey == currentKey &&
            _fetchedBytes != null &&
            _fetchedBytes!.isNotEmpty) {
          return _buildMemoryImage(context, _fetchedBytes!);
        }
        return widget.fallbackBuilder(context);
      }
      if (!widget.allowPublicHttps) {
        return widget.fallbackBuilder(context);
      }
      final Set<String> blockedHosts = _effectiveBlockedHosts();
      final String? safePublicUrl = ExternalMediaLinkSanitizer.sanitizeUrl(
        widget.imageUrl,
        forceImageKind: true,
        blockedHosts: blockedHosts,
      )?.url;
      if (safePublicUrl == null) {
        return widget.fallbackBuilder(context);
      }
      return Image.network(
        safePublicUrl,
        width: widget.width,
        height: widget.height,
        fit: widget.fit,
        alignment: widget.alignment,
        gaplessPlayback: true,
        semanticLabel: widget.semanticLabel,
        excludeFromSemantics: widget.excludeFromSemantics,
        errorBuilder: (BuildContext ctx, Object _, StackTrace? __) =>
            widget.fallbackBuilder(ctx),
      );
    }

    if (!widget.showInternationalImages) {
      return widget.fallbackBuilder(context);
    }

    final Set<String> blockedHosts = _effectiveBlockedHosts();
    final String? safePublicUrl = AppRuntimeFacade.resolveDisplayImageUrl(
      widget.imageUrl,
      isInternational: true,
      showInternationalImages: true,
      allowedBlossomOriginUrl: _effectiveOrigin,
      privateCommunityHosts: blockedHosts,
    );
    if (safePublicUrl == null) {
      return widget.fallbackBuilder(context);
    }
    return Image.network(
      safePublicUrl,
      width: widget.width,
      height: widget.height,
      fit: widget.fit,
      alignment: widget.alignment,
      gaplessPlayback: true,
      semanticLabel: widget.semanticLabel,
      excludeFromSemantics: widget.excludeFromSemantics,
      errorBuilder: (BuildContext ctx, Object _, StackTrace? __) =>
          widget.fallbackBuilder(ctx),
    );
  }
}
