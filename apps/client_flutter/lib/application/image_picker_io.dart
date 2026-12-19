/// Tier-2 Native IO Platform Implementation for Zero-Dep Profile/Cover Photo Picker.
///
/// Uses Android's standard Photo Picker via `MethodChannel('org.kijiji.community/media_picker')`
/// (`MediaPickerBridge.kt`) — requiring ZERO storage permissions and ZERO third-party packages.
/// On desktop or headless VM tests where the platform channel is absent, `MissingPluginException`
/// is caught cleanly and returns `null`.

import 'dart:typed_data';

import 'package:flutter/services.dart'
    show MethodChannel, MissingPluginException, PlatformException;

import 'image_picker_service.dart' show ImageValidationException;

const MethodChannel _mediaPickerChannel =
    MethodChannel('org.kijiji.community/media_picker');

Future<Uint8List?> pickRawImageBytesFromDevice() async {
  try {
    final Uint8List? raw =
        await _mediaPickerChannel.invokeMethod<Uint8List>('pickImage');
    if (raw == null) {
      return null;
    }
    // Always return a mutable copy so `ProfileImagePicker.pickImage` can safely
    // zeroize raw input bytes in its `finally` block even when StandardMethodCodec
    // returns an unmodifiable buffer view.
    return Uint8List.fromList(raw);
  } on MissingPluginException {
    return null;
  } on PlatformException catch (ex) {
    switch (ex.code) {
      case 'IMAGE_EMPTY':
      case 'IMAGE_TOO_LARGE':
      case 'IMAGE_FORMAT_UNSUPPORTED':
      case 'IMAGE_MALFORMED':
        throw ImageValidationException(
          ex.code,
          ex.message ?? 'Could not read this photo safely.',
        );
      default:
        return null;
    }
  }
}
