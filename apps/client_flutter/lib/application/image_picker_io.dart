/// Tier-2 Native IO Platform Implementation for Zero-Dep Profile/Cover Photo Picker.
///
/// Uses Android's standard Photo Picker via `MethodChannel('org.kijiji.community/media_picker')`
/// (`MediaPickerBridge.kt`) — requiring ZERO storage permissions and ZERO third-party packages.
/// On desktop or headless VM tests where the platform channel is absent, `MissingPluginException`
/// is caught cleanly and returns `null`.

import 'dart:typed_data';

import 'package:flutter/services.dart'
    show MethodChannel, MissingPluginException, PlatformException;

import 'image_picker_service.dart' show ImagePickerException;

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
    final String code = ex.code.trim().toUpperCase();
    switch (code) {
      case 'PICKER_CANCELLED':
      case 'CANCELLED':
        return null;
      case 'IMAGE_EMPTY':
        throw const ImagePickerException(
          'IMAGE_EMPTY',
          'That photo file is empty. Please choose a different image.',
        );
      case 'IMAGE_TOO_LARGE':
        throw const ImagePickerException(
          'IMAGE_TOO_LARGE',
          'That photo is too large. Please choose a smaller JPEG, PNG, or WebP photo.',
        );
      case 'IMAGE_FORMAT_UNSUPPORTED':
      case 'IMAGE_INVALID_FORMAT':
        throw ImagePickerException(
          code,
          "That photo format or file couldn't be opened — try a standard JPEG or PNG photo.",
        );
      case 'IMAGE_MALFORMED':
        throw const ImagePickerException(
          'IMAGE_MALFORMED',
          "That photo format or file couldn't be opened — try a standard JPEG or PNG photo.",
        );
      case 'IMAGE_URI_REJECTED':
        throw const ImagePickerException(
          'IMAGE_URI_REJECTED',
          "That photo couldn't be opened from that location — try choosing a photo from your gallery.",
        );
      case 'PICKER_BUSY':
        throw const ImagePickerException(
          'PICKER_BUSY',
          'The photo picker is already open — close it and try again.',
        );
      case 'PICKER_UNAVAILABLE':
        throw const ImagePickerException(
          'PICKER_UNAVAILABLE',
          'No compatible photo picker is available on this device.',
        );
      case 'PICKER_LAUNCH_FAILED':
        throw const ImagePickerException(
          'PICKER_LAUNCH_FAILED',
          "Couldn't open the photo picker right now — please try again.",
        );
      default:
        throw ImagePickerException(
          code.isEmpty ? 'PICKER_ERROR' : code,
          "That photo format or file couldn't be opened — try a standard JPEG or PNG photo.",
        );
    }
  }
}
