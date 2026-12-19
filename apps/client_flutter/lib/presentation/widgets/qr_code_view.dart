/// Zero-Dependency High-Contrast Scannable QR Code Widget (`NOSTR_MARKET_LISTINGS_30402.md` §4).
///
/// Renders ISO/IEC 18004:2015 Model 2 QR codes (Versions 1–17, ECC Level M) with a mandatory
/// 4-module pure `#FFFFFF` quiet zone, `#1E1512` crisp snapped rects (`isAntiAlias = false`),
/// and a fail-closed copy-text fallback if the payload is empty or exceeds Version 17 capacity.
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, ZERO `lib/core/security/`, ZERO external packages.

import 'package:material_ui/material_ui.dart';

import '../theme.dart';
import 'qr_code_encoder.dart';
import 'stift_icon.dart';

class QrCodeView extends StatelessWidget {
  const QrCodeView({
    super.key,
    required this.data,
    this.size = 168.0,
    this.foregroundColor = KijijiTokens.qrQuietZoneModules,
    this.backgroundColor = KijijiTokens.qrQuietZoneBackground,
    this.quietZoneModules = 4,
    this.semanticLabel,
  });

  final String data;
  final double size;
  final Color foregroundColor;
  final Color backgroundColor;
  final int quietZoneModules;
  final String? semanticLabel;

  /// Computes a single integer-snapped grid boundary along an axis using consistent
  /// `.roundToDouble()` snapping (`CR-FT2-01`).
  ///
  /// Adjacent dark modules share exact integer edges (`bottom(r) == top(r + 1)` and
  /// `right(c) == left(c + 1)` -> zero sub-pixel hairlines), while every 1-module
  /// white gap preserves `>= 1.0 px` whenever `modulePx >= 1.0`.
  @visibleForTesting
  static double moduleBoundary({
    required double offset,
    required int moduleIndex,
    required int quietZoneModules,
    required double modulePx,
  }) =>
      (offset + (moduleIndex + quietZoneModules) * modulePx).roundToDouble();

  /// Computes the integer-snapped pixel [Rect] for module ([row], [col]) on [canvasSize].
  @visibleForTesting
  static Rect computeModuleRect({
    required Size canvasSize,
    required int matrixSize,
    required int quietZoneModules,
    required int row,
    required int col,
  }) {
    final double side = canvasSize.shortestSide;
    final double offsetX = (canvasSize.width - side) / 2.0;
    final double offsetY = (canvasSize.height - side) / 2.0;
    final int totalModules = matrixSize + quietZoneModules * 2;
    final double modulePx = side / totalModules;
    final double top = moduleBoundary(
      offset: offsetY,
      moduleIndex: row,
      quietZoneModules: quietZoneModules,
      modulePx: modulePx,
    );
    final double bottom = moduleBoundary(
      offset: offsetY,
      moduleIndex: row + 1,
      quietZoneModules: quietZoneModules,
      modulePx: modulePx,
    );
    final double left = moduleBoundary(
      offset: offsetX,
      moduleIndex: col,
      quietZoneModules: quietZoneModules,
      modulePx: modulePx,
    );
    final double right = moduleBoundary(
      offset: offsetX,
      moduleIndex: col + 1,
      quietZoneModules: quietZoneModules,
      modulePx: modulePx,
    );
    return Rect.fromLTRB(left, top, right, bottom);
  }

  @override
  Widget build(BuildContext context) {
    final QrMatrix? matrix = QrCodeEncoder.tryEncode(data);
    if (matrix == null) {
      return Semantics(
        label: semanticLabel ?? 'Payment request text fallback',
        child: Container(
          key: const Key('qr_code_fallback_view'),
          width: size,
          height: size,
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: backgroundColor,
            borderRadius: BorderRadius.circular(14),
          ),
          alignment: Alignment.center,
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: <Widget>[
              KijijiStiftIcon(
                StiftIconId.copy,
                size: 32,
                color: foregroundColor,
              ),
              const SizedBox(height: 8),
              Text(
                'Use Copy below to share this request',
                textAlign: TextAlign.center,
                style: TextStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w700,
                  color: foregroundColor,
                ),
              ),
            ],
          ),
        ),
      );
    }

    return Semantics(
      image: true,
      label: semanticLabel ?? 'Scannable Bitcoin QR code',
      child: SizedBox(
        width: size,
        height: size,
        child: CustomPaint(
          key: const Key('qr_code_custom_paint'),
          size: Size.square(size),
          painter: _QrCodePainter(
            matrix: matrix,
            foregroundColor: foregroundColor,
            backgroundColor: backgroundColor,
            quietZoneModules: quietZoneModules,
          ),
        ),
      ),
    );
  }
}

class _QrCodePainter extends CustomPainter {
  const _QrCodePainter({
    required this.matrix,
    required this.foregroundColor,
    required this.backgroundColor,
    required this.quietZoneModules,
  });

  final QrMatrix matrix;
  final Color foregroundColor;
  final Color backgroundColor;
  final int quietZoneModules;

  @override
  void paint(Canvas canvas, Size size) {
    final double side = size.shortestSide;
    final double offsetX = (size.width - side) / 2.0;
    final double offsetY = (size.height - side) / 2.0;

    final Paint bgPaint = Paint()
      ..color = backgroundColor
      ..style = PaintingStyle.fill
      ..isAntiAlias = false;
    canvas.drawRect(Rect.fromLTWH(0, 0, size.width, size.height), bgPaint);

    final int totalModules = matrix.size + quietZoneModules * 2;
    final double modulePx = side / totalModules;
    final Paint fgPaint = Paint()
      ..color = foregroundColor
      ..style = PaintingStyle.fill
      ..isAntiAlias = false;

    for (int r = 0; r < matrix.size; r++) {
      final double top = QrCodeView.moduleBoundary(
        offset: offsetY,
        moduleIndex: r,
        quietZoneModules: quietZoneModules,
        modulePx: modulePx,
      );
      final double bottom = QrCodeView.moduleBoundary(
        offset: offsetY,
        moduleIndex: r + 1,
        quietZoneModules: quietZoneModules,
        modulePx: modulePx,
      );
      for (int c = 0; c < matrix.size; c++) {
        if (!matrix.isDark(r, c)) continue;
        final double left = QrCodeView.moduleBoundary(
          offset: offsetX,
          moduleIndex: c,
          quietZoneModules: quietZoneModules,
          modulePx: modulePx,
        );
        final double right = QrCodeView.moduleBoundary(
          offset: offsetX,
          moduleIndex: c + 1,
          quietZoneModules: quietZoneModules,
          modulePx: modulePx,
        );
        canvas.drawRect(Rect.fromLTRB(left, top, right, bottom), fgPaint);
      }
    }
  }

  @override
  bool shouldRepaint(covariant _QrCodePainter oldDelegate) {
    return oldDelegate.matrix != matrix ||
        oldDelegate.foregroundColor != foregroundColor ||
        oldDelegate.backgroundColor != backgroundColor ||
        oldDelegate.quietZoneModules != quietZoneModules;
  }
}
