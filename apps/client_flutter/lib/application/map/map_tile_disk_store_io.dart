/// Native `dart:io` bounded file-backed tile store (`ADR-0007` §4.1 #3, `QA-ADR07-03`).
///
/// Stores validated PNG tiles strictly under `<cacheDir>/<z>/<x>/<y>.png` using
/// canonical non-negative integers only (zero path-traversal possibility).

import 'dart:io';
import 'dart:typed_data';

import 'map_tile_disk_store_stub.dart' show MapTileDiskStore;

class _IoMapTileDiskStore implements MapTileDiskStore {
  _IoMapTileDiskStore(String cacheDir) : _root = Directory(cacheDir);

  final Directory _root;

  File _tileFile(int z, int x, int y) {
    final String sep = Platform.pathSeparator;
    return File('${_root.path}$sep$z$sep$x$sep$y.png');
  }

  @override
  Future<Uint8List?> readTile(int z, int x, int y) async {
    if (z < 10 || z > 17 || x < 0 || y < 0) return null;
    try {
      final File file = _tileFile(z, x, y);
      if (!await file.exists()) return null;
      return await file.readAsBytes();
    } on Object {
      return null;
    }
  }

  @override
  Future<void> writeTile(int z, int x, int y, Uint8List bytes) async {
    if (z < 10 || z > 17 || x < 0 || y < 0) return;
    try {
      final File target = _tileFile(z, x, y);
      await target.parent.create(recursive: true);
      final File tmp = File('${target.path}.tmp');
      await tmp.writeAsBytes(bytes, flush: true);
      await tmp.rename(target.path);
    } on Object {
      // Cache write failure degrades cleanly without breaking map rendering.
    }
  }

  @override
  Future<void> deleteTile(int z, int x, int y) async {
    if (z < 10 || z > 17 || x < 0 || y < 0) return;
    try {
      final File target = _tileFile(z, x, y);
      if (await target.exists()) {
        await target.delete();
      }
    } on Object {
      // Ignore cleanup errors on already-removed files.
    }
  }
}

MapTileDiskStore? createPlatformMapTileDiskStore(String? cacheDir) {
  final String trimmed = (cacheDir ?? '').trim();
  if (trimmed.isEmpty) return null;
  return _IoMapTileDiskStore(trimmed);
}
