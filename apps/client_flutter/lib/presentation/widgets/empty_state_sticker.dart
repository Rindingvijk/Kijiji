/// Reusable Master-Shell v2 Borderless Card & Transparent Die-Cut Sticker Empty-State View
/// (`docs/design/DESIGN.md` §2 & §4).

import 'package:material_ui/material_ui.dart';

import '../theme.dart';

/// Standard Master-Shell v2 borderless card (`22px` corner radius, soft warm shadow, ZERO black outline).
class BorderlessCard extends StatelessWidget {
  const BorderlessCard({
    super.key,
    required this.child,
    this.color = BitcoinBabiesTokens.surfaceCardWhite,
    this.padding = const EdgeInsets.all(16),
    this.borderRadius = BitcoinBabiesTokens.cardRadius,
    this.clipBehavior = Clip.antiAlias,
  });

  final Widget child;
  final Color color;
  final EdgeInsetsGeometry padding;
  final double borderRadius;
  final Clip clipBehavior;

  @override
  Widget build(BuildContext context) {
    final BorderRadius radius = BorderRadius.circular(borderRadius);
    return DecoratedBox(
      decoration: BoxDecoration(
        borderRadius: radius,
        boxShadow: BitcoinBabiesTokens.cardShadow,
      ),
      child: Material(
        color: color,
        borderRadius: radius,
        clipBehavior: clipBehavior,
        child: Padding(
          padding: padding,
          child: child,
        ),
      ),
    );
  }
}

/// Centered transparent die-cut vinyl sticker floating cleanly on Warm Paper (`#F7F1E8`),
/// paired with title, subtitle, and crisp `#1E1512` Deep Espresso pill CTA.
class EmptyStateStickerView extends StatelessWidget {
  const EmptyStateStickerView({
    super.key,
    required this.assetPath,
    required this.title,
    required this.subtitle,
    this.ctaLabel,
    this.onCtaPressed,
    this.ctaKey,
    this.imageSize = 172.0,
  });

  final String assetPath;
  final String title;
  final String subtitle;
  final String? ctaLabel;
  final VoidCallback? onCtaPressed;
  final Key? ctaKey;
  final double imageSize;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 20),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          DecoratedBox(
            decoration: const BoxDecoration(
              shape: BoxShape.circle,
              boxShadow: <BoxShadow>[
                BoxShadow(
                  color: Color(0x1E1E1512),
                  blurRadius: 24,
                  spreadRadius: -14,
                  offset: Offset(0, 14),
                ),
              ],
            ),
            child: Image.asset(
              assetPath,
              width: imageSize,
              height: imageSize,
              fit: BoxFit.contain,
              filterQuality: FilterQuality.medium,
              semanticLabel: title,
            ),
          ),
          const SizedBox(height: 16),
          Text(
            title,
            textAlign: TextAlign.center,
            style: const TextStyle(
              fontSize: 19,
              fontWeight: FontWeight.w800,
              color: BitcoinBabiesTokens.inkPrimary,
              height: 1.25,
            ),
          ),
          const SizedBox(height: 8),
          ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 320),
            child: Text(
              subtitle,
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontSize: 13.5,
                height: 1.45,
                color: BitcoinBabiesTokens.inkSecondary,
              ),
            ),
          ),
          if (ctaLabel != null && onCtaPressed != null) ...<Widget>[
            const SizedBox(height: 18),
            FilledButton(
              key: ctaKey,
              onPressed: onCtaPressed,
              style: FilledButton.styleFrom(
                backgroundColor: BitcoinBabiesTokens.surfaceEspresso,
                foregroundColor: const Color(0xFFFFFFFF),
                shape: const StadiumBorder(),
                minimumSize: const Size(140, 48),
                padding: const EdgeInsets.symmetric(
                  horizontal: 22,
                  vertical: 12,
                ),
              ),
              child: Text(
                ctaLabel!,
                maxLines: 1,
                softWrap: false,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontWeight: FontWeight.w700,
                  fontSize: 14,
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}
