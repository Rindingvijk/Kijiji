/// Shared Rounded-Corner Modal Sheet Helper & Pinned-Header Frame (`MODAL-CLIP-01`).
///
/// Enforces `clipBehavior: Clip.antiAlias` and top `28px` `ClipRRect` across 100% of
/// modal bottom sheets, separating the pinned drag handle + header from the scrolling
/// body so scrolling cards NEVER clip flat against curved modal corners.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi` or `lib/core/security/` imports.

import 'dart:ui' show FlutterView;

import 'package:material_ui/material_ui.dart';

import '../theme.dart';
import 'stift_icon.dart';

/// Computes the visible bottom system navigation bar inset (excluding any
/// portion already covered by the on-screen keyboard) so modal drawers,
/// sheets, and full-screen pages never scroll content underneath Android 15
/// edge-to-edge 3-button navigation bars.
double effectiveBottomSafeInset(BuildContext context) {
  final MediaQueryData media = MediaQuery.of(context);
  final FlutterView? view = View.maybeOf(context);
  final double viewDpr = (view != null && view.devicePixelRatio > 0)
      ? view.devicePixelRatio
      : (media.devicePixelRatio > 0 ? media.devicePixelRatio : 1.0);
  final double viewBottomLogical = (view?.viewPadding.bottom ?? 0.0) / viewDpr;
  final double viewInsetBottomLogical =
      (view?.viewInsets.bottom ?? 0.0) / viewDpr;
  double rawBottom = media.viewPadding.bottom;
  if (media.padding.bottom > rawBottom) {
    rawBottom = media.padding.bottom;
  }
  if (viewBottomLogical > rawBottom) {
    rawBottom = viewBottomLogical;
  }
  if (rawBottom <= 0.0) {
    return 0.0;
  }
  final double covered = media.viewInsets.bottom > viewInsetBottomLogical
      ? media.viewInsets.bottom
      : viewInsetBottomLogical;
  return (rawBottom - covered).clamp(0.0, rawBottom);
}

/// Canonical modal bottom-sheet launcher enforcing `MODAL-CLIP-01` anti-aliased
/// `28px` top corner clipping and `isScrollControlled: true`.
Future<T?> showRoundedCommunitySheet<T>({
  required BuildContext context,
  required WidgetBuilder builder,
  Color backgroundColor = KijijiTokens.surfaceCardWhite,
  bool isDismissible = true,
  bool enableDrag = true,
}) {
  return showModalBottomSheet<T>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    isDismissible: isDismissible,
    enableDrag: enableDrag,
    clipBehavior: Clip.antiAlias,
    backgroundColor: backgroundColor,
    shape: const RoundedRectangleBorder(
      borderRadius: BorderRadius.vertical(
        top: Radius.circular(KijijiTokens.sheetTopRadius),
      ),
    ),
    builder: (BuildContext sheetContext) {
      return ClipRRect(
        borderRadius: const BorderRadius.vertical(
          top: Radius.circular(KijijiTokens.sheetTopRadius),
        ),
        child: builder(sheetContext),
      );
    },
  );
}

/// Expandable modal bottom-sheet launcher (`useSafeArea: false`, transparent scaffold)
/// for `DraggableScrollableSheet` surfaces (e.g., `PublicProfileSheet`) that smoothly
/// interpolate top corner radius `28px -> 0px` and bleed their cover banner cleanly
/// into the top safe-area inset at `100%` full-screen extent.
Future<T?> showExpandableCommunitySheet<T>({
  required BuildContext context,
  required WidgetBuilder builder,
  bool isDismissible = true,
  bool enableDrag = false,
}) {
  // Capture ambient top/bottom padding as fallback; inside `builder(sheetContext)`,
  // compute `liveTop`/`liveBottom` dynamically so rotations and edge-to-edge
  // 3-button nav bars preserve accurate safe-area insets even with `useSafeArea: false`.
  final double outerPaddingTop = MediaQuery.paddingOf(context).top;
  final double outerViewPaddingBottom = MediaQuery.viewPaddingOf(context).bottom;

  return showModalBottomSheet<T>(
    context: context,
    isScrollControlled: true,
    useSafeArea: false,
    isDismissible: isDismissible,
    enableDrag: enableDrag,
    backgroundColor: Colors.transparent,
    elevation: 0,
    builder: (BuildContext sheetContext) {
      final MediaQueryData sheetMedia = MediaQuery.of(sheetContext);
      final FlutterView? view = View.maybeOf(sheetContext);
      final double viewDpr = (view != null && view.devicePixelRatio > 0)
          ? view.devicePixelRatio
          : (sheetMedia.devicePixelRatio > 0
              ? sheetMedia.devicePixelRatio
              : 1.0);
      final double viewTopLogical = (view?.viewPadding.top ?? 0.0) / viewDpr;
      final double viewBottomLogical =
          (view?.viewPadding.bottom ?? 0.0) / viewDpr;
      final double liveTop = sheetMedia.viewPadding.top > 0.0
          ? sheetMedia.viewPadding.top
          : (viewTopLogical > 0.0 ? viewTopLogical : outerPaddingTop);
      final double liveBottom = sheetMedia.viewPadding.bottom > 0.0
          ? sheetMedia.viewPadding.bottom
          : (viewBottomLogical > 0.0
              ? viewBottomLogical
              : outerViewPaddingBottom);
      final bool needsTop = liveTop > 0.0 && sheetMedia.padding.top < liveTop;
      final bool needsBottom =
          liveBottom > 0.0 && sheetMedia.viewPadding.bottom < liveBottom;
      if (!needsTop && !needsBottom) {
        return builder(sheetContext);
      }
      return MediaQuery(
        data: sheetMedia.copyWith(
          padding: needsTop
              ? sheetMedia.padding.copyWith(top: liveTop)
              : sheetMedia.padding,
          viewPadding: sheetMedia.viewPadding.copyWith(
            top: liveTop > sheetMedia.viewPadding.top
                ? liveTop
                : sheetMedia.viewPadding.top,
            bottom: liveBottom > sheetMedia.viewPadding.bottom
                ? liveBottom
                : sheetMedia.viewPadding.bottom,
          ),
        ),
        child: builder(sheetContext),
      );
    },
  );
}

/// Reusable modal sheet layout frame with:
/// - `ClipRRect` top `28px` rounded corners
/// - `ConstrainedBox(maxHeight: 0.90 * screenH)`
/// - Pinned non-scrolling drag handle + title/header + close button + hairline divider
/// - `Flexible(child: SingleChildScrollView(...))` scrolling body (or custom child)
/// - Optional pinned bottom footer above keyboard insets
class RoundedSheetFrame extends StatelessWidget {
  const RoundedSheetFrame({
    super.key,
    required this.child,
    this.title,
    this.subtitle,
    this.leading,
    this.headerContent,
    this.footer,
    this.backgroundColor = KijijiTokens.surfaceCardWhite,
    this.maxHeightFraction = 0.90,
    this.topRadius = KijijiTokens.sheetTopRadius,
    this.expandBody = false,
    this.showDragHandle = true,
    this.showCloseButton = true,
    this.closeButtonKey,
    this.onClose,
    this.showHeaderDivider = true,
    this.scrollable = true,
    this.bodyPadding,
  });

  final Widget child;
  final String? title;
  final String? subtitle;
  final Widget? leading;

  /// Optional custom widget placed inside the pinned top row (replaces [title]/[subtitle]).
  final Widget? headerContent;

  /// Optional pinned bottom bar rendered below the scrollable body.
  final Widget? footer;
  final Color backgroundColor;
  final double maxHeightFraction;
  final double topRadius;
  final bool expandBody;
  final bool showDragHandle;
  final bool showCloseButton;
  final Key? closeButtonKey;
  final VoidCallback? onClose;
  final bool showHeaderDivider;
  final bool scrollable;
  final EdgeInsetsGeometry? bodyPadding;

  @override
  Widget build(BuildContext context) {
    final double screenH = MediaQuery.sizeOf(context).height;
    final double bottomInset = MediaQuery.viewInsetsOf(context).bottom;
    final double bottomSafe = effectiveBottomSafeInset(context);
    final bool hasHeaderRow =
        headerContent != null || title != null || showCloseButton;

    final EdgeInsetsGeometry resolvedPadding = bodyPadding ??
        EdgeInsets.fromLTRB(
          16,
          12,
          16,
          (footer == null ? bottomInset : 0) + 24,
        );

    return ClipRRect(
      clipBehavior: Clip.antiAlias,
      borderRadius: BorderRadius.vertical(
        top: Radius.circular(topRadius),
      ),
      child: Material(
        color: backgroundColor,
        child: ConstrainedBox(
          constraints: BoxConstraints(maxHeight: screenH * maxHeightFraction),
          child: Column(
            mainAxisSize: expandBody ? MainAxisSize.max : MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              if (showDragHandle)
                Center(
                  child: Container(
                    width: 40,
                    height: 4,
                    margin: const EdgeInsets.only(top: 12, bottom: 8),
                    decoration: BoxDecoration(
                      color: backgroundColor == KijijiTokens.surfaceSunGold
                          ? KijijiTokens.surfaceEspresso.withValues(alpha: 0.35)
                          : KijijiTokens.surfaceCappuccino,
                      borderRadius: BorderRadius.circular(999),
                    ),
                  ),
                ),
              if (hasHeaderRow)
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 2, 8, 10),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.center,
                    children: <Widget>[
                      if (headerContent != null)
                        Expanded(child: headerContent!)
                      else ...<Widget>[
                        if (leading != null) ...<Widget>[
                          leading!,
                          const SizedBox(width: 10),
                        ],
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            mainAxisSize: MainAxisSize.min,
                            children: <Widget>[
                              if (title != null)
                                Text(
                                  title!,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 16.5,
                                    fontWeight: FontWeight.w800,
                                    color: KijijiTokens.inkPrimary,
                                  ),
                                ),
                              if (subtitle != null &&
                                  subtitle!.trim().isNotEmpty)
                                Padding(
                                  padding: const EdgeInsets.only(top: 2),
                                  child: Text(
                                    subtitle!,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontSize: 12,
                                      color: KijijiTokens.inkSecondary,
                                    ),
                                  ),
                                ),
                            ],
                          ),
                        ),
                      ],
                      if (showCloseButton) ...<Widget>[
                        const SizedBox(width: 4),
                        SizedBox(
                          width: 44,
                          height: 44,
                          child: IconButton(
                            key: closeButtonKey,
                            tooltip: 'Close',
                            icon: const KijijiStiftIcon(
                              StiftIconId.close,
                              size: 20,
                              color: KijijiTokens.inkPrimary,
                            ),
                            onPressed:
                                onClose ?? () => Navigator.of(context).pop(),
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
              if (hasHeaderRow && showHeaderDivider)
                const Divider(
                  height: 1,
                  thickness: 1,
                  color: KijijiTokens.hairlineWarm,
                ),
              if (scrollable)
                Flexible(
                  child: SingleChildScrollView(
                    physics: const AlwaysScrollableScrollPhysics(),
                    keyboardDismissBehavior:
                        ScrollViewKeyboardDismissBehavior.onDrag,
                    padding: resolvedPadding,
                    child: child,
                  ),
                )
              else if (expandBody)
                Expanded(child: child)
              else
                Flexible(child: child),
              if (footer != null)
                Container(
                  decoration: const BoxDecoration(
                    color: KijijiTokens.surfaceCardWhite,
                    border: Border(
                      top: BorderSide(
                        color: KijijiTokens.hairlineWarm,
                        width: 1,
                      ),
                    ),
                  ),
                  padding: EdgeInsets.fromLTRB(
                    16,
                    10,
                    16,
                    bottomInset + bottomSafe + 12,
                  ),
                  child: footer,
                )
              else if (bottomSafe > 0)
                SizedBox(
                  key: const Key('rounded_sheet_bottom_safe_inset'),
                  height: bottomSafe,
                ),
            ],
          ),
        ),
      ),
    );
  }
}
