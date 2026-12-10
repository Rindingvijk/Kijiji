/// Custom 24×24 Open Outlined Carpentry Handsaw Icon (`DESIGN.md` v2 §1.B #5).
///
/// Matches Material Outlined (`FILL 0`, `~1.8px` stroke weight) with an open D-handle
/// and crisp zigzag saw teeth. Strictly outlined — never solid filled.

import 'package:material_ui/material_ui.dart';

import '../theme.dart';

class HandsawIcon extends StatelessWidget {
  const HandsawIcon({
    super.key,
    this.size = 22.0,
    this.color = BitcoinBabiesTokens.dockIconInactive,
    this.strokeWidth = 1.8,
  });

  final double size;
  final Color color;
  final double strokeWidth;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: size,
      height: size,
      child: CustomPaint(
        painter: _OpenHandsawPainter(
          color: color,
          strokeWidth: strokeWidth,
        ),
      ),
    );
  }
}

class _OpenHandsawPainter extends CustomPainter {
  const _OpenHandsawPainter({
    required this.color,
    required this.strokeWidth,
  });

  final Color color;
  final double strokeWidth;

  @override
  void paint(Canvas canvas, Size size) {
    final double sx = size.width / 24.0;
    final double sy = size.height / 24.0;
    final double scale = sx < sy ? sx : sy;

    final Paint strokePaint = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = strokeWidth * (scale < 0.8 ? 0.85 : 1.0)
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round
      ..isAntiAlias = true;

    Offset p(double x, double y) => Offset(x * sx, y * sy);

    // 1. Open tapered saw blade: straight top spine + 5 crisp zigzag cutting teeth
    final Path blade = Path()
      ..moveTo(p(7.6, 13.4).dx, p(7.6, 13.4).dy)
      ..lineTo(p(19.4, 3.2).dx, p(19.4, 3.2).dy)
      ..lineTo(p(21.4, 5.4).dx, p(21.4, 5.4).dy)
      ..lineTo(p(20.1, 7.6).dx, p(20.1, 7.6).dy)
      ..lineTo(p(18.5, 7.4).dx, p(18.5, 7.4).dy)
      ..lineTo(p(17.5, 9.7).dx, p(17.5, 9.7).dy)
      ..lineTo(p(15.9, 9.5).dx, p(15.9, 9.5).dy)
      ..lineTo(p(14.9, 11.8).dx, p(14.9, 11.8).dy)
      ..lineTo(p(13.3, 11.6).dx, p(13.3, 11.6).dy)
      ..lineTo(p(12.3, 13.9).dx, p(12.3, 13.9).dy)
      ..lineTo(p(10.7, 13.7).dx, p(10.7, 13.7).dy)
      ..lineTo(p(10.2, 16.4).dx, p(10.2, 16.4).dy)
      ..close();

    // 2. Open ergonomic D-handle outline attached cleanly to blade heel
    final Path handleOuter = Path()
      ..moveTo(p(7.6, 13.4).dx, p(7.6, 13.4).dy)
      ..lineTo(p(3.2, 16.9).dx, p(3.2, 16.9).dy)
      ..quadraticBezierTo(
        p(2.3, 17.8).dx,
        p(2.3, 17.8).dy,
        p(3.3, 19.0).dx,
        p(3.3, 19.0).dy,
      )
      ..lineTo(p(5.8, 21.1).dx, p(5.8, 21.1).dy)
      ..quadraticBezierTo(
        p(6.9, 21.8).dx,
        p(6.9, 21.8).dy,
        p(8.0, 20.6).dx,
        p(8.0, 20.6).dy,
      )
      ..lineTo(p(10.2, 16.4).dx, p(10.2, 16.4).dy);

    // 3. Inner open finger grip hole inside D-handle
    final Path handleHole = Path()
      ..moveTo(p(5.2, 17.7).dx, p(5.2, 17.7).dy)
      ..lineTo(p(7.2, 16.1).dx, p(7.2, 16.1).dy)
      ..lineTo(p(8.1, 17.2).dx, p(8.1, 17.2).dy)
      ..lineTo(p(6.4, 19.0).dx, p(6.4, 19.0).dy)
      ..close();

    canvas.drawPath(blade, strokePaint);
    canvas.drawPath(handleOuter, strokePaint);
    canvas.drawPath(handleHole, strokePaint);
  }

  @override
  bool shouldRepaint(covariant _OpenHandsawPainter oldDelegate) =>
      oldDelegate.color != color || oldDelegate.strokeWidth != strokeWidth;
}
