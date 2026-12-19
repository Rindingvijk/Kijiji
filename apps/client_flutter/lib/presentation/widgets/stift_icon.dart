/// Canonical Kijiji hand-drawn "stift" (marker) icon widget (`docs/design/DESIGN.md`).
///
/// Renders filled vector shapes from the 48×48 `moodboard/icons/svg-stift/` canon
/// directly onto a Flutter [Canvas] with zero external package dependencies and
/// synchronous frame-1 painting (lazy per-icon [Path] decoding + caching).

import 'dart:convert';
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../theme.dart';
import 'stift_icons_data.dart';

export 'stift_icons_data.dart' show StiftIconId;

/// Renders a canonical Kijiji hand-drawn stift icon at [size] with [color].
///
/// When [size] or [color] is omitted, inherits from the enclosing [IconTheme]
/// (matching Flutter [Icon] ergonomics inside buttons, chips, and icon buttons),
/// falling back to `24.0` and [KijijiTokens.dockIconInactive].
class KijijiStiftIcon extends StatelessWidget {
  const KijijiStiftIcon(
    this.icon, {
    super.key,
    this.size,
    this.color,
    this.semanticLabel,
  });

  final StiftIconId icon;
  final double? size;
  final Color? color;
  final String? semanticLabel;

  static const double _canonicalViewBox = 48.0;
  static final Map<StiftIconId, Path> _pathCache = <StiftIconId, Path>{};

  static int _readInt16LE(Uint8List bytes, int offset) {
    final int u = bytes[offset] | (bytes[offset + 1] << 8);
    return u >= 32768 ? u - 65536 : u;
  }

  static int _readUint16LE(Uint8List bytes, int offset) {
    return bytes[offset] | (bytes[offset + 1] << 8);
  }

  /// Decodes and caches the canonical `48×48` [Path] for [icon].
  static Path resolvePath(StiftIconId icon) {
    final Path? cached = _pathCache[icon];
    if (cached != null) {
      return cached;
    }

    final Uint8List bytes = base64Decode(icon.encodedGeometry);
    final Path path = Path()..fillType = PathFillType.nonZero;
    int pos = 0;
    final int pathCount = bytes[pos++];
    final int circleCount = bytes[pos++];

    for (int p = 0; p < pathCount; p++) {
      final int pointCount = _readUint16LE(bytes, pos);
      pos += 2;
      int x = _readInt16LE(bytes, pos);
      pos += 2;
      int y = _readInt16LE(bytes, pos);
      pos += 2;
      path.moveTo(x / 10.0, y / 10.0);
      for (int i = 1; i < pointCount; i++) {
        final int b0 = bytes[pos++];
        if (b0 == 0x80) {
          x = _readInt16LE(bytes, pos);
          pos += 2;
          y = _readInt16LE(bytes, pos);
          pos += 2;
        } else {
          final int dx = b0 >= 128 ? b0 - 256 : b0;
          final int b1 = bytes[pos++];
          final int dy = b1 >= 128 ? b1 - 256 : b1;
          x += dx;
          y += dy;
        }
        path.lineTo(x / 10.0, y / 10.0);
      }
      path.close();
    }

    for (int c = 0; c < circleCount; c++) {
      final double cx = _readInt16LE(bytes, pos) / 10.0;
      pos += 2;
      final double cy = _readInt16LE(bytes, pos) / 10.0;
      pos += 2;
      final double r = _readUint16LE(bytes, pos) / 10.0;
      pos += 2;
      path.addOval(Rect.fromCircle(center: Offset(cx, cy), radius: r));
    }

    _pathCache[icon] = path;
    return path;
  }

  @override
  Widget build(BuildContext context) {
    final IconThemeData iconTheme = IconTheme.of(context);
    final double resolvedSize = size ?? iconTheme.size ?? 24.0;
    Color resolvedColor =
        color ?? iconTheme.color ?? KijijiTokens.dockIconInactive;
    if (color == null) {
      final double? opacity = iconTheme.opacity;
      if (opacity != null && opacity != 1.0) {
        resolvedColor =
            resolvedColor.withValues(alpha: resolvedColor.a * opacity);
      }
    }

    final Widget graphic = SizedBox(
      width: resolvedSize,
      height: resolvedSize,
      child: CustomPaint(
        painter: _StiftIconPainter(
          icon: icon,
          color: resolvedColor,
        ),
      ),
    );

    if (semanticLabel != null) {
      return Semantics(
        label: semanticLabel,
        child: ExcludeSemantics(child: graphic),
      );
    }
    return ExcludeSemantics(child: graphic);
  }
}

class _StiftIconPainter extends CustomPainter {
  const _StiftIconPainter({
    required this.icon,
    required this.color,
  });

  final StiftIconId icon;
  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final Path path = KijijiStiftIcon.resolvePath(icon);
    final Paint paint = Paint()
      ..color = color
      ..style = PaintingStyle.fill
      ..isAntiAlias = true;

    canvas.save();
    canvas.scale(
      size.width / KijijiStiftIcon._canonicalViewBox,
      size.height / KijijiStiftIcon._canonicalViewBox,
    );
    canvas.drawPath(path, paint);
    canvas.restore();
  }

  @override
  bool shouldRepaint(covariant _StiftIconPainter oldDelegate) =>
      oldDelegate.icon != icon || oldDelegate.color != color;
}
