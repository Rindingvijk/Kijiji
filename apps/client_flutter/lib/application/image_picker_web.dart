/// Tier-2 Web Platform Implementation for Zero-Dep Profile/Cover/Market Photo Picker
/// with Smart CSP-Safe Client-Side Downscaling & JPEG Compression.
///
/// Uses ONLY built-in `dart:js_interop` + `dart:js_interop_unsafe` (ZERO `dart:html`,
/// ZERO `package:web`, ZERO third-party packages).
///
/// Security, Privacy & CSP Invariants (`SEC-MKT-01`, `SEC-MKT-02`, `CR-MKT-01`, `CR-MKT-02`):
/// - Fail-closed raw file size gate (`fileSize == null || fileSize > 15 MiB`) BEFORE
///   reading bytes into browser RAM.
/// - Single `FileReader.readAsArrayBuffer` read; immediately zeroizes the underlying
///   `JSArrayBuffer` view after copying into an owned Dart `Uint8List`.
/// - Pure-Dart magic-byte sniffing + header-only dimension parsing (`extractImageDimensionsFromHeader`)
///   enforces `<= 16384px` per side AND `<= 100 MP` total pixels BEFORE ever decoding in `<img>`.
/// - Strictly compatible with `apps/client_flutter/web/index.html` CSP
///   (`img-src 'self' data:; style-src 'self'`): constructs `data:$verifiedMime;base64,...`
///   directly from the already-validated `rawBytes` (ZERO second `FileReader` read, ZERO `blob:` URLs)
///   -> offscreen `<canvas>` scaled to `<= 1600px` -> `canvas.toDataURL('image/jpeg', q)`
///   stepping quality (`0.85 -> 0.72 -> 0.58 -> 0.45`) until `<= 2 MiB`.
/// - Race-free DOM cleanup & completer lifecycle; zeroizes all discarded/late buffers
///   and clears offscreen `<img>` / `<canvas>` backing stores in `finally` blocks.

import 'dart:async';
import 'dart:convert' show base64Encode;
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

import 'image_picker_service.dart'
    show
        ImageValidationException,
        areImageDimensionsWithinSafeLimits,
        computeScaledImageDimensions,
        decodeJpegDataUrlBytes,
        detectSupportedImageMime,
        extractImageDimensionsFromHeader,
        maxCompressedImageDimensionPx,
        maxProfileImageBytes,
        maxRawUploadImageBytes,
        webCompressionQualitySteps;

@JS('document')
external JSObject get _document;

@JS('window')
external JSObject get _window;

@JS('FileReader')
extension type _JsFileReader._(JSObject _) implements JSObject {
  external factory _JsFileReader();
  external void readAsArrayBuffer(JSObject blob);
  external JSAny? get result;
}

void _zeroize(Uint8List bytes) {
  if (bytes.isEmpty) return;
  try {
    bytes.fillRange(0, bytes.length, 0);
  } on UnsupportedError {
    // Ignore unmodifiable views defensively.
  }
}

Future<Uint8List?> _readFileAsBytes(JSObject file) {
  final Completer<Uint8List?> completer = Completer<Uint8List?>();
  final _JsFileReader reader = _JsFileReader();

  void clearHandlers() {
    try {
      reader.setProperty('onload'.toJS, null);
      reader.setProperty('onerror'.toJS, null);
      reader.setProperty('onabort'.toJS, null);
    } catch (_) {
      // Ignore cleanup errors defensively.
    }
  }

  final JSFunction onLoadJs = ((JSAny? _) {
    clearHandlers();
    if (completer.isCompleted) return;
    try {
      final JSAny? rawResult = reader.result;
      if (rawResult != null && rawResult.isA<JSArrayBuffer>()) {
        final Uint8List view =
            (rawResult as JSArrayBuffer).toDart.asUint8List();
        try {
          final Uint8List copy = Uint8List.fromList(view);
          completer.complete(copy);
        } finally {
          // SEC-MKT-02: immediately zeroize the original JSArrayBuffer view.
          _zeroize(view);
        }
      } else {
        completer.complete(null);
      }
    } catch (_) {
      if (!completer.isCompleted) {
        completer.completeError(
          const ImageValidationException(
            'IMAGE_MALFORMED',
            'Could not read this photo safely.',
          ),
        );
      }
    }
  }).toJS;

  final JSFunction onErrorJs = ((JSAny? _) {
    clearHandlers();
    if (!completer.isCompleted) {
      completer.complete(null);
    }
  }).toJS;

  reader.setProperty('onload'.toJS, onLoadJs);
  reader.setProperty('onerror'.toJS, onErrorJs);
  reader.setProperty('onabort'.toJS, onErrorJs);
  try {
    reader.readAsArrayBuffer(file);
  } catch (_) {
    clearHandlers();
    if (!completer.isCompleted) {
      completer.completeError(
        const ImageValidationException(
          'IMAGE_MALFORMED',
          'Could not read this photo safely.',
        ),
      );
    }
  }
  return completer.future;
}

Future<JSObject?> _decodeDataUrlImage(String dataUrl) {
  final Completer<JSObject?> completer = Completer<JSObject?>();
  final JSObject img =
      _document.callMethod<JSObject>('createElement'.toJS, 'img'.toJS);

  void clearHandlers() {
    try {
      img.setProperty('onload'.toJS, null);
      img.setProperty('onerror'.toJS, null);
    } catch (_) {
      // Ignore cleanup errors defensively.
    }
  }

  final JSFunction onLoadJs = ((JSAny? _) {
    clearHandlers();
    if (!completer.isCompleted) {
      completer.complete(img);
    }
  }).toJS;

  final JSFunction onErrorJs = ((JSAny? _) {
    clearHandlers();
    try {
      img.setProperty('src'.toJS, ''.toJS);
    } catch (_) {
      // Ignore cleanup errors defensively.
    }
    if (!completer.isCompleted) {
      completer.complete(null);
    }
  }).toJS;

  img.setProperty('onload'.toJS, onLoadJs);
  img.setProperty('onerror'.toJS, onErrorJs);
  try {
    img.setProperty('src'.toJS, dataUrl.toJS);
  } catch (_) {
    clearHandlers();
    if (!completer.isCompleted) {
      completer.complete(null);
    }
  }
  return completer.future;
}

/// Downscales & JPEG-compresses [rawBytes] on an offscreen `<canvas>` using an
/// inline `data:` URL built directly from the already-validated [rawBytes]
/// (eliminating any double file read and staying 100% compatible with
/// `img-src 'self' data:` strict CSP).
Future<Uint8List> _compressValidatedWebImage(
  Uint8List rawBytes,
  String verifiedMime,
) async {
  // SEC-MKT-02: single-read pipeline — encode directly from validated rawBytes.
  final String dataUrl = 'data:$verifiedMime;base64,${base64Encode(rawBytes)}';
  final JSObject? img = await _decodeDataUrlImage(dataUrl);
  if (img == null) {
    throw const ImageValidationException(
      'IMAGE_MALFORMED',
      'Could not decode this photo safely.',
    );
  }

  JSObject? canvas;
  try {
    final int naturalWidth =
        img.getProperty<JSNumber?>('naturalWidth'.toJS)?.toDartInt ?? 0;
    final int naturalHeight =
        img.getProperty<JSNumber?>('naturalHeight'.toJS)?.toDartInt ?? 0;

    if (naturalWidth <= 0 || naturalHeight <= 0) {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'Could not read photo dimensions safely.',
      );
    }
    // Defense-in-depth check after header pre-validation (`SEC-MKT-01`).
    if (!areImageDimensionsWithinSafeLimits(naturalWidth, naturalHeight)) {
      throw const ImageValidationException(
        'IMAGE_DIMENSIONS_TOO_LARGE',
        'Photo dimensions are too large to process safely. Please choose a smaller image.',
      );
    }

    final ({int width, int height, bool needsScale}) scaled =
        computeScaledImageDimensions(
      naturalWidth,
      naturalHeight,
      maxEdge: maxCompressedImageDimensionPx,
    );

    canvas = _document.callMethod<JSObject>('createElement'.toJS, 'canvas'.toJS);
    canvas.setProperty('width'.toJS, scaled.width.toJS);
    canvas.setProperty('height'.toJS, scaled.height.toJS);

    final JSObject? ctx = canvas.callMethod<JSObject?>(
      'getContext'.toJS,
      '2d'.toJS,
    );
    if (ctx == null) {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'Browser canvas is unavailable to compress this photo.',
      );
    }

    // Solid white backdrop before JPEG encoding so transparent PNG/WebP areas never turn black.
    ctx.setProperty('fillStyle'.toJS, '#FFFFFF'.toJS);
    ctx.callMethod<JSAny?>(
      'fillRect'.toJS,
      0.toJS,
      0.toJS,
      scaled.width.toJS,
      scaled.height.toJS,
    );
    ctx.setProperty('imageSmoothingEnabled'.toJS, true.toJS);
    ctx.setProperty('imageSmoothingQuality'.toJS, 'high'.toJS);
    ctx.callMethodVarArgs<JSAny?>(
      'drawImage'.toJS,
      <JSAny?>[img, 0.toJS, 0.toJS, scaled.width.toJS, scaled.height.toJS],
    );

    for (final double quality in webCompressionQualitySteps) {
      final JSString? exported = canvas.callMethod<JSString?>(
        'toDataURL'.toJS,
        'image/jpeg'.toJS,
        quality.toJS,
      );
      if (exported == null) {
        continue;
      }
      final Uint8List? candidate = decodeJpegDataUrlBytes(exported.toDart);
      if (candidate == null || candidate.isEmpty) {
        continue;
      }
      if (candidate.length <= maxProfileImageBytes) {
        return candidate;
      }
      _zeroize(candidate);
    }

    throw const ImageValidationException(
      'IMAGE_TOO_LARGE',
      'Photo is too large even after compression. Please choose a smaller image.',
    );
  } finally {
    try {
      img.setProperty('onload'.toJS, null);
      img.setProperty('onerror'.toJS, null);
      img.setProperty('src'.toJS, ''.toJS);
    } catch (_) {
      // Ignore cleanup errors defensively.
    }
    if (canvas != null) {
      try {
        canvas.setProperty('width'.toJS, 0.toJS);
        canvas.setProperty('height'.toJS, 0.toJS);
      } catch (_) {
        // Ignore cleanup errors defensively.
      }
    }
  }
}

Future<Uint8List?> pickRawImageBytesFromDevice() {
  final Completer<Uint8List?> completer = Completer<Uint8List?>();
  final JSObject input =
      _document.callMethod<JSObject>('createElement'.toJS, 'input'.toJS);
  input.setProperty('type'.toJS, 'file'.toJS);
  input.setProperty('accept'.toJS, 'image/jpeg,image/png,image/webp'.toJS);
  // Strict CSP (`style-src 'self'`): use HTML boolean `hidden` attribute instead of inline styles.
  input.setProperty('hidden'.toJS, true.toJS);

  final JSObject? body = _document.getProperty<JSObject?>('body'.toJS);
  body?.callMethod<JSAny?>('appendChild'.toJS, input);

  bool settled = false;
  bool selectionStarted = false;
  bool domCleaned = false;
  late final JSFunction onChangeJs;
  late final JSFunction onCancelJs;
  late final JSFunction onWindowFocusJs;

  void cleanupDom() {
    if (domCleaned) return;
    domCleaned = true;
    try {
      input.callMethod<JSAny?>(
        'removeEventListener'.toJS,
        'change'.toJS,
        onChangeJs,
      );
      input.callMethod<JSAny?>(
        'removeEventListener'.toJS,
        'cancel'.toJS,
        onCancelJs,
      );
      _window.callMethod<JSAny?>(
        'removeEventListener'.toJS,
        'focus'.toJS,
        onWindowFocusJs,
      );
      input.callMethod<JSAny?>('remove'.toJS);
    } catch (_) {
      // Ignore DOM teardown errors defensively.
    }
  }

  void finish(Uint8List? bytes, {Object? error}) {
    if (settled) {
      // CR-MKT-02: zeroize any late buffer arriving after settlement.
      if (bytes != null) {
        _zeroize(bytes);
      }
      return;
    }
    settled = true;
    cleanupDom();
    if (!completer.isCompleted) {
      if (error != null) {
        if (bytes != null) {
          _zeroize(bytes);
        }
        completer.completeError(error);
      } else {
        completer.complete(bytes);
      }
    } else if (bytes != null) {
      _zeroize(bytes);
    }
  }

  JSObject? selectedFile() {
    try {
      final JSObject? files = input.getProperty<JSObject?>('files'.toJS);
      if (files == null) return null;
      final JSNumber? lenNum = files.getProperty<JSNumber?>('length'.toJS);
      if (lenNum == null || lenNum.toDartInt <= 0) return null;
      return files.callMethod<JSObject?>('item'.toJS, 0.toJS);
    } catch (_) {
      return null;
    }
  }

  Future<void> handleSelectedFile(JSObject file) async {
    Uint8List? rawBytes;
    bool ownershipTransferred = false;
    try {
      // SEC-MKT-01: fail closed when file.size is null OR > 15 MiB BEFORE reading into RAM.
      final int? fileSize = file.getProperty<JSNumber?>('size'.toJS)?.toDartInt;
      if (fileSize == null || fileSize > maxRawUploadImageBytes) {
        finish(
          null,
          error: const ImageValidationException(
            'IMAGE_TOO_LARGE',
            'Photo is too large to process safely (max 15 MB). Please choose a smaller image.',
          ),
        );
        return;
      }
      if (fileSize <= 0) {
        finish(
          null,
          error: const ImageValidationException(
            'IMAGE_EMPTY',
            'That photo file is empty. Please choose a different image.',
          ),
        );
        return;
      }

      rawBytes = await _readFileAsBytes(file);
      if (rawBytes == null) {
        finish(null);
        return;
      }
      if (rawBytes.isEmpty) {
        finish(
          null,
          error: const ImageValidationException(
            'IMAGE_EMPTY',
            'That photo file is empty. Please choose a different image.',
          ),
        );
        return;
      }
      if (rawBytes.length > maxRawUploadImageBytes) {
        finish(
          null,
          error: const ImageValidationException(
            'IMAGE_TOO_LARGE',
            'Photo is too large to process safely (max 15 MB). Please choose a smaller image.',
          ),
        );
        return;
      }

      final String? verifiedMime = detectSupportedImageMime(rawBytes);
      if (verifiedMime == null) {
        finish(
          null,
          error: const ImageValidationException(
            'IMAGE_FORMAT_UNSUPPORTED',
            'Only JPEG, PNG, and WebP photos are supported.',
          ),
        );
        return;
      }

      // SEC-MKT-01: parse container header dimensions & enforce <= 16384px / <= 100 MP
      // BEFORE ever decoding the image in an offscreen `<img>` element!
      final ({int width, int height})? headerDims =
          extractImageDimensionsFromHeader(rawBytes);
      if (headerDims == null ||
          headerDims.width <= 0 ||
          headerDims.height <= 0) {
        finish(
          null,
          error: const ImageValidationException(
            'IMAGE_FORMAT_UNSUPPORTED',
            'Could not verify photo header safely. Only valid JPEG, PNG, and WebP photos are supported.',
          ),
        );
        return;
      }
      if (!areImageDimensionsWithinSafeLimits(
        headerDims.width,
        headerDims.height,
      )) {
        finish(
          null,
          error: const ImageValidationException(
            'IMAGE_DIMENSIONS_TOO_LARGE',
            'Photo dimensions are too large to process safely. Please choose a smaller image.',
          ),
        );
        return;
      }

      final bool needsResize =
          headerDims.width > maxCompressedImageDimensionPx ||
              headerDims.height > maxCompressedImageDimensionPx;
      final bool needsCompression =
          rawBytes.length > maxProfileImageBytes || needsResize;
      if (!needsCompression) {
        // Small (<= 2 MiB, <= 1600px) image passes directly to pure-Dart EXIF stripper.
        final Uint8List passthrough = rawBytes;
        ownershipTransferred = true;
        finish(passthrough);
        return;
      }

      final Uint8List compressed = await _compressValidatedWebImage(
        rawBytes,
        verifiedMime,
      );
      finish(compressed);
    } on ImageValidationException catch (e) {
      finish(null, error: e);
    } catch (_) {
      finish(
        null,
        error: const ImageValidationException(
          'IMAGE_MALFORMED',
          'Could not safely process the selected photo.',
        ),
      );
    } finally {
      if (!ownershipTransferred && rawBytes != null) {
        _zeroize(rawBytes);
      }
    }
  }

  onChangeJs = ((JSAny? _) {
    // CR-MKT-02: lock selection & detach DOM listeners BEFORE async compression
    // so late `cancel` / `focus` events cannot race mid-compression.
    if (settled || selectionStarted) return;
    selectionStarted = true;
    final JSObject? file = selectedFile();
    cleanupDom();
    if (file == null) {
      finish(null);
      return;
    }
    handleSelectedFile(file).ignore();
  }).toJS;

  onCancelJs = ((JSAny? _) {
    if (settled || selectionStarted) return;
    finish(null);
  }).toJS;

  // Fallback for browsers that do not emit the HTML `cancel` event when the
  // native file dialog is dismissed without selecting a file.
  onWindowFocusJs = ((JSAny? _) {
    Future<void>.delayed(const Duration(milliseconds: 500), () {
      if (!settled && !selectionStarted && selectedFile() == null) {
        finish(null);
      }
    });
  }).toJS;

  input.callMethod<JSAny?>('addEventListener'.toJS, 'change'.toJS, onChangeJs);
  input.callMethod<JSAny?>('addEventListener'.toJS, 'cancel'.toJS, onCancelJs);
  _window.callMethod<JSAny?>(
    'addEventListener'.toJS,
    'focus'.toJS,
    onWindowFocusJs,
  );

  try {
    input.callMethod<JSAny?>('click'.toJS);
  } catch (_) {
    finish(null);
  }
  return completer.future;
}
