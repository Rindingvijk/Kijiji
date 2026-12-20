/// Tier-2 Isolated Zero-GPS Receipt Printer Seam (`ARCH-M2S3-001` §4.3, `ADR-0006` §4.5 #2).
///
/// Targets strictly OS-paired Classic Bluetooth SPP/RFCOMM ESC/POS thermal printers
/// with ZERO `BLUETOOTH_SCAN`, ZERO `ACCESS_FINE_LOCATION`, and ZERO `ACCESS_COARSE_LOCATION`
/// permissions (`INV-M23-05`).
///
/// Security & reliability invariants:
/// - Always validates and formats receipts through `AppRuntimeFacade.formatEscposReceipt`
///   (Tier-1 control-byte + `RECEIPT_PII_VIOLATION` guard) before touching any transport.
/// - On Web (`kIsWeb`) or when no Classic BT SPP printer is paired, returns a calm,
///   non-blocking fallback outcome.
/// - Printer faults (`BluetoothDisabled`, `PrinterDisconnected`, `PaperOut`, `WriteTimeout`)
///   NEVER throw unhandled exceptions and NEVER roll back settled payments.

import 'dart:typed_data';

import 'package:flutter/foundation.dart' show kIsWeb;

import '../app_runtime_facade.dart';

/// Deterministic outcome classification for a receipt print attempt.
enum ReceiptPrintStatus {
  printed,
  unpairedFallback,
  webUnsupported,
  validationBlocked,
  printerFault,
}

/// Calm, non-secret result returned by [ReceiptPrinterService.printReceipt].
class ReceiptPrintOutcome {
  const ReceiptPrintOutcome({
    required this.status,
    required this.message,
    this.errorCode,
    this.byteLen = 0,
  });

  final ReceiptPrintStatus status;
  final String message;
  final String? errorCode;
  final int byteLen;

  bool get succeeded => status == ReceiptPrintStatus.printed;
}

/// Pluggable Classic BT SPP/RFCOMM transport seam (`BC-03` client adapter).
abstract class ReceiptPrinterTransport {
  bool get isPrinterPaired;

  Future<ReceiptPrintOutcome> sendEscposBytes(Uint8List bytes);
}

/// Default zero-permission transport returning calm unpaired/Web guidance until
/// a user pairs an ESC/POS Classic BT printer in Android Bluetooth settings.
class DefaultReceiptPrinterTransport implements ReceiptPrinterTransport {
  const DefaultReceiptPrinterTransport();

  @override
  bool get isPrinterPaired => false;

  @override
  Future<ReceiptPrintOutcome> sendEscposBytes(Uint8List bytes) async {
    return ReceiptPrintOutcome(
      status: ReceiptPrintStatus.unpairedFallback,
      message:
          'No Bluetooth receipt printer paired. Pair an ESC/POS printer in Android Bluetooth settings.',
      byteLen: bytes.length,
    );
  }
}

/// Isolated Tier-2 receipt printing service consumed by `WalletReceiptSheet`.
class ReceiptPrinterService {
  ReceiptPrinterService({
    required this.facade,
    ReceiptPrinterTransport? transport,
    bool? isWebOverride,
  })  : _transport = transport ?? const DefaultReceiptPrinterTransport(),
        _isWeb = isWebOverride ?? kIsWeb;

  final AppRuntimeFacade facade;
  final ReceiptPrinterTransport _transport;
  final bool _isWeb;

  /// Returns `true` only on native mobile when an OS-paired Classic BT printer is ready.
  bool get isPrinterPaired => !_isWeb && _transport.isPrinterPaired;

  /// Formats [receipt] via Tier-1 zero-PII ESC/POS validation and dispatches bytes
  /// to the paired Classic BT SPP printer, returning a calm non-blocking status.
  Future<ReceiptPrintOutcome> printReceipt(ReceiptDocumentModel receipt) async {
    if (_isWeb) {
      return const ReceiptPrintOutcome(
        status: ReceiptPrintStatus.webUnsupported,
        message: 'Receipt printing is available on Android.',
      );
    }

    final FormattedEscposReceiptResult formatted =
        facade.formatEscposReceipt(receipt);
    if (!formatted.success || formatted.escposBytes == null) {
      return ReceiptPrintOutcome(
        status: ReceiptPrintStatus.validationBlocked,
        errorCode: formatted.errorCode ?? 'RECEIPT_PII_VIOLATION',
        message: formatted.message.isNotEmpty
            ? formatted.message
            : 'Receipt could not be prepared for printing.',
      );
    }

    if (!_transport.isPrinterPaired) {
      return ReceiptPrintOutcome(
        status: ReceiptPrintStatus.unpairedFallback,
        message:
            'No Bluetooth receipt printer paired. Pair an ESC/POS printer in Android Bluetooth settings.',
        byteLen: formatted.byteLen,
      );
    }

    try {
      return await _transport.sendEscposBytes(formatted.escposBytes!);
    } on Object {
      // Printer faults NEVER crash or roll back a settled payment (`ARCH-M2S3-001` §4.3).
      return ReceiptPrintOutcome(
        status: ReceiptPrintStatus.printerFault,
        errorCode: 'PRINTER_WRITE_FAILED',
        message:
            'Could not reach your receipt printer right now. Your payment is unaffected.',
        byteLen: formatted.byteLen,
      );
    }
  }
}
