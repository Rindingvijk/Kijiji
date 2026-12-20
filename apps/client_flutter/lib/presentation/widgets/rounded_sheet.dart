/// Shared Rounded-Corner Modal Sheet Helper & Pinned-Header Frame (`MODAL-CLIP-01`).
///
/// Enforces `clipBehavior: Clip.antiAlias` and top `28px` `ClipRRect` across 100% of
/// modal bottom sheets, separating the pinned drag handle + header from the scrolling
/// body so scrolling cards NEVER clip flat against curved modal corners.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi` or `lib/core/security/` imports.

import 'package:material_ui/material_ui.dart';

import '../theme.dart';
import 'stift_icon.dart';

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
  bool enableDrag = true,
}) {
  // Capture ambient top padding as fallback; inside `builder(sheetContext)`,
  // compute `liveTop` dynamically so portrait<->landscape rotations update
  // the status-bar inset cleanly even after `useSafeArea: false` strips top padding.
  final double outerPaddingTop = MediaQuery.paddingOf(context).top;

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
      final double viewTopLogical =
          (View.maybeOf(sheetContext)?.viewPadding.top ?? 0.0) /
              sheetMedia.devicePixelRatio;
      final double liveTop = sheetMedia.viewPadding.top > 0.0
          ? sheetMedia.viewPadding.top
          : (viewTopLogical > 0.0 ? viewTopLogical : outerPaddingTop);
      if (liveTop <= 0.0 || sheetMedia.padding.top >= liveTop) {
        return builder(sheetContext);
      }
      return MediaQuery(
        data: sheetMedia.copyWith(
          padding: sheetMedia.padding.copyWith(top: liveTop),
          viewPadding: sheetMedia.viewPadding.copyWith(
            top: liveTop > sheetMedia.viewPadding.top
                ? liveTop
                : sheetMedia.viewPadding.top,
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
    final double bottomSafe = MediaQuery.viewPaddingOf(context).bottom;
    final bool hasHeaderRow =
        headerContent != null || title != null || showCloseButton;

    final EdgeInsetsGeometry resolvedPadding = bodyPadding ??
        EdgeInsets.fromLTRB(
          16,
          12,
          16,
          (footer == null ? bottomInset + bottomSafe : 0) + 20,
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
                ),
            ],
          ),
        ),
      ),
    );
  }
}
