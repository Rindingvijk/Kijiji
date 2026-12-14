/// Tier-2 Web Platform Implementation for Zero-Dep Profile/Cover Photo Picker.
///
/// Uses ONLY built-in `dart:js_interop` + `dart:js_interop_unsafe` (ZERO `dart:html`,
/// ZERO `package:web`, ZERO third-party packages) to open a hidden file input restricted
/// to JPEG/PNG/WebP and read raw bytes via `FileReader.readAsArrayBuffer`.
/// Handles cancel cleanly without hanging the returned `Future`.

import 'dart:async';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

import 'image_picker_service.dart'
    show ImageValidationException, maxProfileImageBytes;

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
  late final JSFunction onChangeJs;
  late final JSFunction onCancelJs;
  late final JSFunction onWindowFocusJs;

  void cleanupDom() {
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
  }

  void finish(Uint8List? bytes, {Object? error}) {
    if (settled) return;
    settled = true;
    cleanupDom();
    if (!completer.isCompleted) {
      if (error != null) {
        completer.completeError(error);
      } else {
        completer.complete(bytes);
      }
    }
  }

  JSObject? selectedFile() {
    final JSObject? files = input.getProperty<JSObject?>('files'.toJS);
    if (files == null) return null;
    final JSNumber? lenNum = files.getProperty<JSNumber?>('length'.toJS);
    if (lenNum == null || lenNum.toDartInt <= 0) return null;
    return files.callMethod<JSObject?>('item'.toJS, 0.toJS);
  }

  onChangeJs = ((JSAny? _) {
    final JSObject? file = selectedFile();
    if (file == null) {
      finish(null);
      return;
    }
    // Enforce 2 MiB ceiling BEFORE loading file bytes into browser RAM (`SEC-FT1-03`).
    final int? fileSize = file.getProperty<JSNumber?>('size'.toJS)?.toDartInt;
    if (fileSize != null && fileSize > maxProfileImageBytes) {
      finish(
        null,
        error: const ImageValidationException(
          'IMAGE_TOO_LARGE',
          'Photo is too large. Please choose a JPEG, PNG, or WebP image under 2 MB.',
        ),
      );
      return;
    }

    final _JsFileReader reader = _JsFileReader();
    void clearReaderHandlers() {
      reader.setProperty('onload'.toJS, null);
      reader.setProperty('onerror'.toJS, null);
      reader.setProperty('onabort'.toJS, null);
    }

    final JSFunction onLoadJs = ((JSAny? _) {
      clearReaderHandlers();
      final JSAny? rawResult = reader.result;
      if (rawResult != null && rawResult.isA<JSArrayBuffer>()) {
        final Uint8List bytes = Uint8List.fromList(
          (rawResult as JSArrayBuffer).toDart.asUint8List(),
        );
        finish(bytes);
      } else {
        finish(null);
      }
    }).toJS;

    final JSFunction onErrorJs = ((JSAny? _) {
      clearReaderHandlers();
      finish(null);
    }).toJS;

    reader.setProperty('onload'.toJS, onLoadJs);
    reader.setProperty('onerror'.toJS, onErrorJs);
    reader.setProperty('onabort'.toJS, onErrorJs);
    try {
      reader.readAsArrayBuffer(file);
    } catch (_) {
      clearReaderHandlers();
      finish(null);
    }
  }).toJS;

  onCancelJs = ((JSAny? _) {
    finish(null);
  }).toJS;

  // Fallback for browsers that do not emit the HTML `cancel` event when the
  // native file dialog is dismissed without selecting a file.
  onWindowFocusJs = ((JSAny? _) {
    Future<void>.delayed(const Duration(milliseconds: 500), () {
      if (!settled && selectedFile() == null) {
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
