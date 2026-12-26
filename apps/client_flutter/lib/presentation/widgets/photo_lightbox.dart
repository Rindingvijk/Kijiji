/// Shared Tier-3 Fullscreen Photo Lightbox (`ADR-0006` §14.4).
///
/// Reused across Community Group Chat, Townsquare, Market, and Profile avatars:
/// - `InteractiveViewer` (`1.0×..4.0×` pinch-to-zoom & pan)
/// - Calm Deep Espresso (`#1E1512`) backdrop
/// - `>= 44×44 px` accessible `KijijiStiftIcon` close button
/// - Supports authenticated Class `B-1` `KijijiBlossomImage` URLs, opt-in public
///   `https://` images, and local volatile `Uint8List` bytes
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`,
/// `lib/core/security/`, or `rust_ffi_runtime_facade.dart`. Strictly Stift icons only.

import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import 'blossom_image.dart';
import 'stift_icon.dart';

Future<void> showKijijiPhotoLightbox({
  required BuildContext context,
  AppRuntimeFacade? facade,
  String? imageUrl,
  Uint8List? localBytes,
  bool isInternational = false,
  bool showInternationalImages = true,
  bool allowPublicHttps = false,
  String? allowedBlossomOriginUrl,
  Set<String> privateCommunityHosts = const <String>{},
  String? caption,
  Widget? customImage,
  Key dialogKey = const Key('kijiji_photo_lightbox'),
  Key closeButtonKey = const Key('kijiji_photo_lightbox_close_btn'),
}) {
  return showDialog<void>(
    context: context,
    barrierColor: const Color(0xEB1E1512),
    builder: (BuildContext dialogCtx) {
      const Widget fallback = Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          KijijiStiftIcon(
            StiftIconId.image,
            size: 36,
            color: KijijiTokens.inkOnEspressoMuted,
          ),
          SizedBox(height: 8),
          Text(
            'Photo unavailable',
            style: TextStyle(
              fontSize: 13,
              fontWeight: FontWeight.w700,
              color: KijijiTokens.inkOnEspressoMuted,
            ),
          ),
        ],
      );

      final Widget contentImage = customImage ??
          ((localBytes != null && localBytes.isNotEmpty)
              ? Image.memory(
                  localBytes,
                  fit: BoxFit.contain,
                  gaplessPlayback: true,
                  errorBuilder: (_, __, ___) => fallback,
                )
              : KijijiBlossomImage(
                  facade: facade,
                  imageUrl: imageUrl,
                  isInternational: isInternational,
                  showInternationalImages: showInternationalImages,
                  allowPublicHttps: allowPublicHttps,
                  allowedBlossomOriginUrl: allowedBlossomOriginUrl,
                  privateCommunityHosts: privateCommunityHosts,
                  fit: BoxFit.contain,
                  fallbackBuilder: (_) => fallback,
                ));

      final String cleanCaption = (caption ?? '').trim();

      return Dialog(
        key: dialogKey,
        backgroundColor: KijijiTokens.surfaceEspresso,
        insetPadding: const EdgeInsets.all(14),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(22),
        ),
        child: Stack(
          children: <Widget>[
            Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Flexible(
                  child: ConstrainedBox(
                    constraints: BoxConstraints(
                      maxHeight: MediaQuery.sizeOf(dialogCtx).height * 0.78,
                      minHeight: 200,
                    ),
                    child: Padding(
                      padding: const EdgeInsets.all(12),
                      child: InteractiveViewer(
                        key: const Key('kijiji_photo_lightbox_viewer'),
                        minScale: 1.0,
                        maxScale: 4.0,
                        child: Center(child: contentImage),
                      ),
                    ),
                  ),
                ),
                if (cleanCaption.isNotEmpty)
                  Padding(
                    padding: const EdgeInsetsDirectional.fromSTEB(
                      16,
                      0,
                      16,
                      14,
                    ),
                    child: Text(
                      cleanCaption,
                      maxLines: 3,
                      overflow: TextOverflow.ellipsis,
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        fontSize: 13,
                        height: 1.35,
                        color: KijijiTokens.inkOnEspresso,
                      ),
                    ),
                  ),
              ],
            ),
            PositionedDirectional(
              top: 8,
              end: 8,
              child: Semantics(
                button: true,
                label: 'Close photo',
                child: SizedBox(
                  width: 44,
                  height: 44,
                  child: IconButton(
                    key: closeButtonKey,
                    tooltip: 'Close',
                    style: IconButton.styleFrom(
                      backgroundColor: KijijiTokens.surfaceCardWhite,
                      minimumSize: const Size(44, 44),
                    ),
                    onPressed: () => Navigator.of(dialogCtx).pop(),
                    icon: const KijijiStiftIcon(
                      StiftIconId.close,
                      size: 18,
                      color: KijijiTokens.surfaceEspresso,
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
      );
    },
  );
}
