/// Tier-2 Replaceable Local/Community AI "Improve Text" Seam (`BC-09`).
///
/// Disabled by default (`DisabledTextPolishAdapter`) until a community or local
/// on-device AI connector is explicitly enabled.
///
/// Security & Privacy Invariants (`BC-09`):
/// - Strictly opt-in: NEVER runs automatically in the background; executes ONLY
///   when the member explicitly taps the "Improve text" action button.
/// - Minimal explicit payload: transmits ONLY the single active listing draft's
///   `title` (<= 80 chars) and `description` (<= 500 chars) — NEVER private DMs,
///   Nostr secret keys, wallet seeds/balances, Spend PINs, or member PII.
/// - Safe output bounds: strips ASCII control characters and clamps returned
///   `title` (<= 80 chars) and `description` (<= 500 chars) before applying.
/// - Reversible UX: callers preserve the exact pre-polish draft for 1-tap Undo.

/// Result returned by [TextPolishService.polishListingText].
class TextPolishResult {
  const TextPolishResult({
    required this.success,
    required this.title,
    required this.description,
    this.errorCode,
    this.errorMessage,
  });

  final bool success;
  final String title;
  final String description;
  final String? errorCode;
  final String? errorMessage;
}

/// Abstract replaceable adapter boundary for future local or community AI text polish (`BC-09`).
abstract class TextPolishAdapter {
  const TextPolishAdapter();

  /// Whether this connector is currently enabled. Defaults to `false`.
  bool get isEnabled;

  /// Polishes ONLY the explicit active listing draft [title] and [description].
  Future<TextPolishResult> polishListingText({
    required String title,
    required String description,
  });
}

/// Default fail-closed disabled adapter (`isEnabled == false`).
class DisabledTextPolishAdapter extends TextPolishAdapter {
  const DisabledTextPolishAdapter();

  @override
  bool get isEnabled => false;

  @override
  Future<TextPolishResult> polishListingText({
    required String title,
    required String description,
  }) async {
    return TextPolishResult(
      success: false,
      title: title,
      description: description,
      errorCode: 'TEXT_POLISH_DISABLED',
      errorMessage: 'Text improvement is not enabled for this community.',
    );
  }
}

/// Isolated BC-09 service guarding all calls to an optional [TextPolishAdapter].
class TextPolishService {
  const TextPolishService({
    TextPolishAdapter adapter = const DisabledTextPolishAdapter(),
  }) : _adapter = adapter;

  /// Canonical disabled-by-default singleton.
  static const TextPolishService disabled = TextPolishService();

  static const int maxTitleRunes = 80;
  static const int maxDescriptionRunes = 500;

  static final RegExp _singleLineWhitespace = RegExp(r'[\r\n\t]+');

  /// Strips ALL C0 (`0x00..=0x1F`) & C1 (`0x7F..=0x9F`) controls, angle brackets (`<`/`>`),
  /// and Unicode BiDi/invisible spoofing codepoints (`SEC-MKT-03`, matching Rust `commerce.rs`).
  static final RegExp _forbiddenSingleLineChars = RegExp(
    r'[\u0000-\u001F\u007F-\u009F<>\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF\u061C\u2060\u00AD]',
  );

  /// Strips C0 (except `\n` for multiline descriptions) & C1 (`0x7F..=0x9F`) controls,
  /// angle brackets (`<`/`>`), and Unicode BiDi/invisible spoofing codepoints (`SEC-MKT-03`).
  static final RegExp _forbiddenMultiLineChars = RegExp(
    r'[\u0000-\u0009\u000B-\u001F\u007F-\u009F<>\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF\u061C\u2060\u00AD]',
  );

  final TextPolishAdapter _adapter;

  /// True only when an explicit local or community AI adapter is enabled.
  bool get isEnabled => _adapter.isEnabled;

  /// Polishes ONLY the single explicit listing draft [title] and [description].
  ///
  /// Enforces fail-closed disabled check, empty-draft check, and strict output
  /// sanitization/length bounds (`<= 80` single-line title runes, `<= 500` description runes).
  Future<TextPolishResult> polishListingText({
    required String title,
    required String description,
  }) async {
    if (!isEnabled) {
      return TextPolishResult(
        success: false,
        title: title,
        description: description,
        errorCode: 'TEXT_POLISH_DISABLED',
        errorMessage: 'Text improvement is not enabled for this community.',
      );
    }

    final String cleanTitle =
        _sanitizeBounded(title, maxTitleRunes, singleLine: true);
    final String cleanDescription =
        _sanitizeBounded(description, maxDescriptionRunes, singleLine: false);

    if (cleanTitle.isEmpty && cleanDescription.isEmpty) {
      return TextPolishResult(
        success: false,
        title: title,
        description: description,
        errorCode: 'TEXT_POLISH_EMPTY_DRAFT',
        errorMessage: 'Enter a product name or description first.',
      );
    }

    try {
      final TextPolishResult raw = await _adapter.polishListingText(
        title: cleanTitle,
        description: cleanDescription,
      );
      if (!raw.success) {
        return TextPolishResult(
          success: false,
          title: title,
          description: description,
          errorCode: raw.errorCode ?? 'TEXT_POLISH_FAILED',
          errorMessage: raw.errorMessage ??
              'Could not improve text right now. Your draft was kept unchanged.',
        );
      }
      return TextPolishResult(
        success: true,
        title: _sanitizeBounded(raw.title, maxTitleRunes, singleLine: true),
        description: _sanitizeBounded(
          raw.description,
          maxDescriptionRunes,
          singleLine: false,
        ),
      );
    } on Object {
      return TextPolishResult(
        success: false,
        title: title,
        description: description,
        errorCode: 'TEXT_POLISH_UNAVAILABLE',
        errorMessage:
            'Could not improve text right now. Your draft was kept unchanged.',
      );
    }
  }

  static String _sanitizeBounded(
    String raw,
    int maxRunes, {
    required bool singleLine,
  }) {
    final String normalized = singleLine
        ? raw
            .replaceAll(_singleLineWhitespace, ' ')
            .replaceAll(_forbiddenSingleLineChars, '')
            .trim()
        : raw
            .replaceAll('\r\n', '\n')
            .replaceAll('\r', '\n')
            .replaceAll('\t', ' ')
            .replaceAll(_forbiddenMultiLineChars, '')
            .trim();
    if (normalized.runes.length <= maxRunes) {
      return normalized;
    }
    return String.fromCharCodes(normalized.runes.take(maxRunes)).trimRight();
  }
}
