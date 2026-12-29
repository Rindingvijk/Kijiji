/// Tier-2 Hardware-Backed `BIOMETRIC_STRONG` Spend-PIN Bridge
/// (`org.kijiji.community/biometric_auth`, `ADR-0002` Sprint J Addendum, `SEC-SJ-01`, `DC-SJ-01`).
///
/// Decouples Tier-3 Presentation (`lib/presentation/**`) from Tier-1
/// `lib/core/security/native_security_channels.dart` (`DAG-03`).
///
/// Security invariants (`SEC-SJ-01`):
/// - Requires live Rust Spend PIN verification BEFORE enrolling biometrics.
/// - Transports unwrapped PIN strictly as mutable `Uint8List` UTF-8 bytes directly
///   into `facade.unlockSpendPinBytes(...)` (`dispatchUtf8Bytes`) with unconditional
///   `finally { AppRuntimeFacade.zeroizeByteBuffer(bytes); }` — ZERO immutable Dart
///   `String` PIN copies over the biometric unlock path!
/// - Immediately wipes the slot's biometric PIN blob on `BIOMETRIC_INVALIDATED`,
///   Rust rejection (`PIN_LOCKED_COOLDOWN` / PIN mismatch), `ChangeSpendPin`, or opt-out.

import 'dart:convert' show utf8;
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show visibleForTesting;

import '../core/security/native_security_channels.dart'
    show
        BiometricAuthChannel,
        BiometricUnlockChannelPayload,
        safeZeroizeBytes;
import 'app_runtime_facade.dart';

/// Typed outcome of a biometric unlock or enrollment operation.
class BiometricActionResult {
  const BiometricActionResult({
    required this.success,
    required this.message,
    this.cancelled = false,
    this.invalidated = false,
    this.errorCode,
  });

  final bool success;
  final String message;
  final bool cancelled;
  final bool invalidated;
  final String? errorCode;
}

/// Replaceable transport for deterministic offline biometric tests.
abstract class BiometricAuthTransport {
  Future<bool> isBiometricAvailable();
  Future<bool> hasEnrolledBiometricPin({required String slot});
  Future<({bool success, String? errorCode})> enrollBiometricPin({
    required String slot,
    required Uint8List pinBytes,
  });
  Future<BiometricUnlockChannelPayload> unlockBiometricPin({
    required String slot,
  });
  Future<bool> wipeBiometricPin({required String slot});
}

class _ChannelBiometricAuthTransport implements BiometricAuthTransport {
  const _ChannelBiometricAuthTransport();

  static const BiometricAuthChannel _channel = BiometricAuthChannel();

  @override
  Future<bool> isBiometricAvailable() => _channel.isBiometricAvailable();

  @override
  Future<bool> hasEnrolledBiometricPin({required String slot}) =>
      _channel.hasEnrolledBiometricPin(slot: slot);

  @override
  Future<({bool success, String? errorCode})> enrollBiometricPin({
    required String slot,
    required Uint8List pinBytes,
  }) =>
      _channel.enrollBiometricPin(slot: slot, pinBytes: pinBytes);

  @override
  Future<BiometricUnlockChannelPayload> unlockBiometricPin({
    required String slot,
  }) =>
      _channel.unlockBiometricPin(slot: slot);

  @override
  Future<bool> wipeBiometricPin({required String slot}) =>
      _channel.wipeBiometricPin(slot: slot);
}

/// Tier-2 Biometric Auth Bridge coordinating hardware-attested biometric unlock
/// with Rust Spend PIN verification and automatic invalidation wipe (`SEC-SJ-01`).
class BiometricAuthBridge {
  BiometricAuthBridge({BiometricAuthTransport? transport})
      : _transport = transport ?? const _ChannelBiometricAuthTransport();

  static final BiometricAuthBridge shared = BiometricAuthBridge();

  @visibleForTesting
  static BiometricAuthTransport? testTransportOverride;

  final BiometricAuthTransport _transport;
  final Set<ProfileSlot> _invalidatedNoticeSlots = <ProfileSlot>{};

  BiometricAuthTransport get _activeTransport =>
      testTransportOverride ?? _transport;

  /// True if the slot's biometric key was recently invalidated (e.g. new fingerprint
  /// enrolled on Android) so Settings / PIN sheet can show a calm re-enrollment notice.
  bool hasInvalidationNotice(ProfileSlot slot) =>
      _invalidatedNoticeSlots.contains(slot);

  void clearInvalidationNotice(ProfileSlot slot) {
    _invalidatedNoticeSlots.remove(slot);
  }

  Future<bool> isBiometricAvailable({required bool isWebSurface}) async {
    if (isWebSurface) return false;
    return _activeTransport.isBiometricAvailable();
  }

  Future<bool> hasEnrolledBiometricPin({
    required ProfileSlot slot,
    required bool isWebSurface,
  }) async {
    if (isWebSurface) return false;
    return _activeTransport.hasEnrolledBiometricPin(slot: slot.wireName);
  }

  /// Enrolls [pinDigits] for [slot] strictly AFTER live Rust Spend PIN verification
  /// succeeds (`SEC-SJ-01`). Wipes all transient byte copies in `finally`.
  Future<BiometricActionResult> enrollWithLivePinVerification({
    required AppRuntimeFacade facade,
    required ProfileSlot slot,
    required Uint8List pinBytes,
  }) async {
    if (facade.isWebSurface) {
      safeZeroizeBytes(pinBytes);
      return const BiometricActionResult(
        success: false,
        errorCode: 'BIOMETRIC_UNAVAILABLE',
        message: 'Biometrics are only available on the mobile app.',
      );
    }

    final Uint8List verifyCopy = Uint8List.fromList(pinBytes);
    final Uint8List enrollCopy = Uint8List.fromList(pinBytes);
    try {
      // 1. Live Rust Spend PIN verification BEFORE touching Android Keystore!
      final WalletOperationResult pinVerify = facade.unlockSpendPinBytes(
        verifyCopy,
        slot: slot,
      );
      if (!pinVerify.success) {
        return BiometricActionResult(
          success: false,
          errorCode: pinVerify.errorCode ?? 'PIN_LOCKED_COOLDOWN',
          message: pinVerify.message,
        );
      }

      // 2. Hardware BIOMETRIC_STRONG + CryptoObject(ENCRYPT_MODE) wrap.
      final ({bool success, String? errorCode}) enrolled =
          await _activeTransport.enrollBiometricPin(
        slot: slot.wireName,
        pinBytes: enrollCopy,
      );
      if (!enrolled.success) {
        final String code =
            (enrolled.errorCode ?? 'BIOMETRIC_UNAVAILABLE').trim().toUpperCase();
        if (code == 'BIOMETRIC_CANCELED' ||
            code == 'BIOMETRIC_CANCELLED' ||
            code == 'USER_CANCELED' ||
            code == 'USER_CANCELLED') {
          return const BiometricActionResult(
            success: false,
            cancelled: true,
            errorCode: 'BIOMETRIC_CANCELED',
            message: 'Biometric setup cancelled.',
          );
        }
        return BiometricActionResult(
          success: false,
          errorCode: code,
          message: 'Biometric unlock could not be set up on this device.',
        );
      }

      _invalidatedNoticeSlots.remove(slot);
      return const BiometricActionResult(
        success: true,
        message: 'Biometric unlock enabled.',
      );
    } finally {
      safeZeroizeBytes(verifyCopy);
      safeZeroizeBytes(enrollCopy);
      safeZeroizeBytes(pinBytes);
    }
  }

  /// Authenticates with `BIOMETRIC_STRONG`, unwraps the slot PIN strictly as
  /// wipeable [Uint8List] bytes, passes it directly to [onUnlockPinBytes]
  /// (which verifies via Rust `dispatchUtf8Bytes`), and wipes the buffer
  /// unconditionally in `finally` (`SEC-SJ-01`).
  ///
  /// Used by both in-app Spend PIN unlock ([unlockSlotWithBiometrics]) and the
  /// cold-start / auto-lock Lock Screen (`KijijiLockedSessionScreen`).
  Future<BiometricActionResult> unlockWithPinBytesCallback({
    required ProfileSlot slot,
    required Future<WalletOperationResult> Function(Uint8List pinBytes)
        onUnlockPinBytes,
    bool isWebSurface = false,
  }) async {
    if (isWebSurface) {
      return const BiometricActionResult(
        success: false,
        errorCode: 'BIOMETRIC_UNAVAILABLE',
        message: 'Biometrics are only available on the mobile app.',
      );
    }

    final BiometricUnlockChannelPayload unwrapped =
        await _activeTransport.unlockBiometricPin(slot: slot.wireName);
    try {
      if (unwrapped.cancelled) {
        return const BiometricActionResult(
          success: false,
          cancelled: true,
          errorCode: 'BIOMETRIC_CANCELLED',
          message: 'Use your Spend PIN to continue.',
        );
      }

      if (unwrapped.errorCode == 'BIOMETRIC_INVALIDATED') {
        await _activeTransport.wipeBiometricPin(slot: slot.wireName);
        _invalidatedNoticeSlots.add(slot);
        return const BiometricActionResult(
          success: false,
          invalidated: true,
          errorCode: 'BIOMETRIC_INVALIDATED',
          message:
              'Your device biometrics changed. Enter your Spend PIN and re-enable biometrics in Settings.',
        );
      }

      final Uint8List? pinBytes = unwrapped.pinBytes;
      if (!unwrapped.success || pinBytes == null || pinBytes.isEmpty) {
        return BiometricActionResult(
          success: false,
          errorCode: unwrapped.errorCode ?? 'BIOMETRIC_UNAVAILABLE',
          message: 'Biometric unlock unavailable. Please use your Spend PIN.',
        );
      }

      final WalletOperationResult rustUnlock = await onUnlockPinBytes(pinBytes);
      if (!rustUnlock.success) {
        final String code =
            (rustUnlock.errorCode ?? '').trim().toUpperCase();
        // Immediate fail-closed wipe on Rust PIN rejection (`SEC-SJ-01`).
        // Do not wipe biometric enrollment if storage itself transiently failed to open.
        if (code != 'KEYSTORE_UNAVAILABLE') {
          await _activeTransport.wipeBiometricPin(slot: slot.wireName);
          _invalidatedNoticeSlots.add(slot);
          return BiometricActionResult(
            success: false,
            invalidated: true,
            errorCode: rustUnlock.errorCode ?? 'PIN_LOCKED_COOLDOWN',
            message:
                'Your Spend PIN changed or could not be verified. Please enter your Spend PIN.',
          );
        }
        return BiometricActionResult(
          success: false,
          errorCode: rustUnlock.errorCode ?? 'KEYSTORE_UNAVAILABLE',
          message: rustUnlock.message,
        );
      }

      _invalidatedNoticeSlots.remove(slot);
      return const BiometricActionResult(
        success: true,
        message: 'Unlocked with biometrics.',
      );
    } finally {
      unwrapped.wipePinBytes();
    }
  }

  /// Authenticates with `BIOMETRIC_STRONG`, unwraps the slot PIN strictly as
  /// wipeable [Uint8List] bytes, verifies it directly against Rust `dispatchUtf8Bytes`,
  /// and wipes the buffer unconditionally in `finally` (`SEC-SJ-01`).
  ///
  /// On `BIOMETRIC_INVALIDATED` OR any Rust PIN rejection, immediately wipes the
  /// stored biometric blob for [slot] and records an invalidation notice so the UI
  /// prompts calm PIN fallback & re-enrollment.
  Future<BiometricActionResult> unlockSlotWithBiometrics({
    required AppRuntimeFacade facade,
    required ProfileSlot slot,
  }) {
    return unlockWithPinBytesCallback(
      slot: slot,
      isWebSurface: facade.isWebSurface,
      onUnlockPinBytes: (Uint8List pinBytes) async =>
          facade.unlockSpendPinBytes(pinBytes, slot: slot),
    );
  }

  /// Wipes enrolled biometric PIN blob + Keystore alias for [slot] (called on
  /// `ChangeSpendPin`, opt-out, invalidation, or reset).
  Future<bool> wipeBiometricPin(ProfileSlot slot) async {
    _invalidatedNoticeSlots.remove(slot);
    return _activeTransport.wipeBiometricPin(slot: slot.wireName);
  }

  /// Wipes both Personal and Shop biometric enrollments (called on full reset).
  Future<void> wipeAllSlots() async {
    await wipeBiometricPin(ProfileSlot.personal);
    await wipeBiometricPin(ProfileSlot.shop);
  }

  /// Helper encoding ASCII digit chars directly into a mutable [Uint8List]
  /// (used by PIN numpad enrollment before wiping immediately in `finally`).
  static Uint8List encodePinDigitsToBytes(List<int> asciiDigits) {
    return Uint8List.fromList(asciiDigits);
  }

  /// Helper encoding an ASCII digit string into a mutable [Uint8List].
  static Uint8List encodePinStringToBytes(String pin) {
    return Uint8List.fromList(utf8.encode(pin.trim()));
  }
}
