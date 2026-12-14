/// Custom 24×24 Open Outlined Rain Cloud Icon (`FINETUNE_ROUND_1_UX_SPEC.md` §2).
///
/// Matches Material Outlined (`FILL 0`, `1.75px` rounded stroke) and `HandsawIcon`:
/// rounded fluffy cloud silhouette with 3 crisp angled diagonal raindrops underneath
/// (never a lonely water droplet!).

import 'package:material_ui/material_ui.dart';

import '../theme.dart';

class RainCloudIcon extends StatelessWidget {
  const RainCloudIcon({
    super.key,
    this.size = 20.0,
    this.color = BitcoinBabiesTokens.accentBitcoin,
    this.strokeWidth = 1.75,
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
        painter: _OpenRainCloudPainter(
          color: color,
          strokeWidth: strokeWidth,
        ),
      ),
    );
  }
}

class _OpenRainCloudPainter extends CustomPainter {
  const _OpenRainCloudPainter({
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
      ..strokeWidth = strokeWidth * (scale < 0.8 ? 0.9 : 1.0)
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round
      ..isAntiAlias = true;

    Offset p(double x, double y) => Offset(x * sx, y * sy);

    // 1. Fluffy open-line cloud outline (y: ~4.8..14.0) with flat base x: 6.0..18.0
    final Path cloud = Path()
      ..moveTo(p(6.0, 14.0).dx, p(6.0, 14.0).dy)
      ..cubicTo(
        p(3.2, 14.0).dx,
        p(3.2, 14.0).dy,
        p(2.7, 10.6).dx,
        p(2.7, 10.6).dy,
        p(4.7, 9.0).dx,
        p(4.7, 9.0).dy,
      )
      ..cubicTo(
        p(5.5, 8.3).dx,
        p(5.5, 8.3).dy,
        p(6.6, 8.2).dx,
        p(6.6, 8.2).dy,
        p(7.5, 8.4).dx,
        p(7.5, 8.4).dy,
      )
      ..cubicTo(
        p(8.4, 4.9).dx,
        p(8.4, 4.9).dy,
        p(14.7, 4.4).dx,
        p(14.7, 4.4).dy,
        p(16.4, 8.2).dx,
        p(16.4, 8.2).dy,
      )
      ..cubicTo(
        p(19.5, 8.1).dx,
        p(19.5, 8.1).dy,
        p(21.1, 10.6).dx,
        p(21.1, 10.6).dy,
        p(20.1, 12.8).dx,
        p(20.1, 12.8).dy,
      )
      ..cubicTo(
        p(19.6, 13.7).dx,
        p(19.6, 13.7).dy,
        p(18.8, 14.0).dx,
        p(18.8, 14.0).dy,
        p(18.0, 14.0).dx,
        p(18.0, 14.0).dy,
      )
      ..close();

    canvas.drawPath(cloud, strokePaint);

    // 2. Three crisp parallel angled diagonal raindrops underneath the cloud base
    canvas.drawLine(p(8.5, 16.8), p(7.3, 20.2), strokePaint);
    canvas.drawLine(p(12.5, 16.8), p(11.3, 20.8), strokePaint);
    canvas.drawLine(p(16.5, 16.8), p(15.3, 20.2), strokePaint);
  }

  @override
  bool shouldRepaint(covariant _OpenRainCloudPainter oldDelegate) =>
      oldDelegate.color != color || oldDelegate.strokeWidth != strokeWidth;
}
