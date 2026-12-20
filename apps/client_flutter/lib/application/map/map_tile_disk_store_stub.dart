/// Web/non-IO stub for [MapTileDiskStore] (`ADR-0007` §4.1 #3, `DAG-04`).
///
/// Guarantees `0` bytes are ever written to `IndexedDB` or `localStorage` on
/// Web Companion (`kIsWeb`), relying strictly on browser same-origin HTTP cache.

import 'dart:typed_data';

abstract class MapTileDiskStore {
  Future<Uint8List?> readTile(int z, int x, int y);
  Future<void> writeTile(int z, int x, int y, Uint8List bytes);
  Future<void> deleteTile(int z, int x, int y);
}

class _NoOpMapTileDiskStore implements MapTileDiskStore {
  const _NoOpMapTileDiskStore();

  @override
  Future<Uint8List?> readTile(int z, int x, int y) async => null;

  @override
  Future<void> writeTile(int z, int x, int y, Uint8List bytes) async {}

  @override
  Future<void> deleteTile(int z, int x, int y) async {}
}

MapTileDiskStore? createPlatformMapTileDiskStore(String? cacheDir) =>
    const _NoOpMapTileDiskStore();
