/// Interactive 2-Step Sovereign Backup Kit, 3-Word Quiz (Decision A2) & NIP-49 Export Sheet.
///
/// Works seamlessly across BOTH `FakeAppRuntimeFacade` and live Rust `RustFfiRuntimeFacade`
/// strictly via Tier-2 `AppRuntimeFacade` (`DAG-03`: ZERO `dart:ffi` or `lib/core/security/`).

import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';

Future<void> showSovereignBackupSheet({
  required BuildContext context,
  required AppRuntimeFacade facade,
  required bool initiallyUnlocked,
  required VoidCallback onWalletUnlocked,
}) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    backgroundColor: BitcoinBabiesTokens.surfaceCardWhite,
    shape: const RoundedRectangleBorder(
      borderRadius: BorderRadius.vertical(
        top: Radius.circular(BitcoinBabiesTokens.sheetTopRadius),
      ),
    ),
    builder: (BuildContext sheetContext) {
      return SovereignBackupSheet(
        facade: facade,
        initiallyUnlocked: initiallyUnlocked,
        onWalletUnlocked: onWalletUnlocked,
      );
    },
  );
}

class SovereignBackupSheet extends StatefulWidget {
  const SovereignBackupSheet({
    super.key,
    required this.facade,
    required this.initiallyUnlocked,
    required this.onWalletUnlocked,
  });

  final AppRuntimeFacade facade;
  final bool initiallyUnlocked;
  final VoidCallback onWalletUnlocked;

  @override
  State<SovereignBackupSheet> createState() => _SovereignBackupSheetState();
}

class _SovereignBackupSheetState extends State<SovereignBackupSheet> {
  late bool _isUnlocked = widget.initiallyUnlocked;
  late bool _showSpendPinField = !widget.facade.supportsDemoBackupUnlock;
  int _step = 0; // 0 = 12 words display, 1 = 3-word quiz
  BackupWordsResult? _wordsResult;
  List<int> _quizIndices = const <int>[1, 5, 10];
  String? _quizError;
  String? _quizErrorTraceId;
  String? _nip49Card;
  String? _nip49Error;
  String? _nip49ErrorTraceId;
  bool _copiedNip49 = false;

  final List<TextEditingController> _quizControllers = <TextEditingController>[
    TextEditingController(),
    TextEditingController(),
    TextEditingController(),
  ];
  final TextEditingController _pinController = TextEditingController();
  final TextEditingController _passphraseController = TextEditingController();

  @override
  void initState() {
    super.initState();
    if (!_isUnlocked) {
      _wordsResult = widget.facade.fetchBackupWords();
    }
  }

  @override
  void dispose() {
    _wordsResult = null;
    _nip49Card = null;
    for (final TextEditingController ctrl in _quizControllers) {
      ctrl.clear();
      ctrl.dispose();
    }
    _pinController.clear();
    _pinController.dispose();
    _passphraseController.clear();
    _passphraseController.dispose();
    super.dispose();
  }

  static Widget _buildTraceIdLine(String? traceId, {Key? key}) {
    if (traceId == null || traceId.isEmpty) {
      return const SizedBox.shrink();
    }
    return Padding(
      padding: const EdgeInsets.only(top: 4),
      child: Directionality(
        textDirection: TextDirection.ltr,
        child: Text(
          'trace_id: $traceId',
          key: key,
          style: const TextStyle(
            fontSize: 11,
            fontFamily: 'monospace',
            color: BitcoinBabiesTokens.inkSecondary,
          ),
        ),
      ),
    );
  }

  void _startQuiz() {
    try {
      final List<int> indices = widget.facade.generateBackupQuizIndices();
      setState(() {
        _quizIndices = indices;
        _quizError = null;
        _quizErrorTraceId = null;
        for (final TextEditingController ctrl in _quizControllers) {
          ctrl.clear();
        }
        _step = 1;
      });
    } on Object catch (err) {
      final String raw = '$err';
      final RegExpMatch? traceMatch =
          RegExp(r'trace_id=([^\s\]]+)').firstMatch(raw);
      setState(() {
        _quizError = 'Unable to start backup quiz: $raw';
        _quizErrorTraceId = traceMatch?.group(1);
      });
    }
  }

  void _submitQuiz() {
    final List<String> answers = _quizControllers
        .map((TextEditingController c) => c.text.trim().toLowerCase())
        .toList(growable: false);
    final WalletOperationResult res =
        widget.facade.submitBackupQuiz(_quizIndices, answers);
    if (res.success) {
      for (final TextEditingController ctrl in _quizControllers) {
        ctrl.clear();
      }
      setState(() {
        _wordsResult = null;
        _isUnlocked = true;
        _quizError = null;
        _quizErrorTraceId = null;
      });
      widget.onWalletUnlocked();
      return;
    }
    setState(() {
      _quizError = res.errorCode != null
          ? '${res.message} (${res.errorCode})'
          : res.message;
      _quizErrorTraceId = res.traceId;
    });
  }

  void _exportNip49() {
    final String pin = _pinController.text.trim();
    if (pin.isNotEmpty) {
      final WalletOperationResult pinRes = widget.facade.unlockSpendPin(pin);
      _pinController.clear();
      if (!pinRes.success) {
        setState(() {
          _nip49Card = null;
          _nip49Error = pinRes.errorCode != null
              ? '${pinRes.message} (${pinRes.errorCode})'
              : pinRes.message;
          _nip49ErrorTraceId = pinRes.traceId;
        });
        return;
      }
    }

    final String pass = _passphraseController.text;
    final WalletOperationResult res =
        widget.facade.exportNostrBackupCard(pass);
    if (res.success && res.invoiceOrReceipt != null) {
      _passphraseController.clear();
      setState(() {
        _nip49Card = res.invoiceOrReceipt;
        _nip49Error = null;
        _nip49ErrorTraceId = null;
        _copiedNip49 = false;
      });
      return;
    }
    setState(() {
      _nip49Card = null;
      if (res.errorCode == 'PIN_LOCKED_COOLDOWN') {
        _showSpendPinField = true;
      }
      _nip49Error = res.errorCode != null
          ? '${res.message} (${res.errorCode})'
          : res.message;
      _nip49ErrorTraceId = res.traceId;
    });
  }

  @override
  Widget build(BuildContext context) {
    final double maxSheetHeight = MediaQuery.of(context).size.height * 0.88;
    return ConstrainedBox(
      key: const Key('sovereign_backup_sheet'),
      constraints: BoxConstraints(maxHeight: maxSheetHeight),
      child: SingleChildScrollView(
        padding: EdgeInsets.fromLTRB(
          18,
          16,
          18,
          MediaQuery.of(context).viewInsets.bottom + 24,
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Center(
              child: Container(
                width: 40,
                height: 4,
                margin: const EdgeInsets.only(bottom: 14),
                decoration: BoxDecoration(
                  color: BitcoinBabiesTokens.surfaceCappuccino,
                  borderRadius: BorderRadius.circular(999),
                ),
              ),
            ),
            Row(
              children: <Widget>[
                Container(
                  width: 36,
                  height: 36,
                  decoration: BoxDecoration(
                    color: _isUnlocked
                        ? BitcoinBabiesTokens.statusPositiveTint
                        : BitcoinBabiesTokens.surfaceSunGold,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Icon(
                    _isUnlocked
                        ? Icons.verified_user_outlined
                        : Icons.vpn_key_outlined,
                    size: 19,
                    color: _isUnlocked
                        ? BitcoinBabiesTokens.statusPositive
                        : BitcoinBabiesTokens.surfaceEspresso,
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        _isUnlocked
                            ? 'Sovereign Backup Verified'
                            : (_step == 0
                                ? 'Step 1 of 2 · Write Your 12 Words'
                                : 'Step 2 of 2 · 3-Word Quiz'),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w800,
                          color: BitcoinBabiesTokens.inkPrimary,
                        ),
                      ),
                      const Text(
                        'Decision A2 Self-Custody · Zero Cloud Copies',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 11.5,
                          color: BitcoinBabiesTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
                IconButton(
                  key: const Key('backup_sheet_close_btn'),
                  tooltip: 'Close',
                  icon: const Icon(Icons.close, size: 20),
                  onPressed: () => Navigator.of(context).pop(),
                ),
              ],
            ),
            const SizedBox(height: 14),
            if (_isUnlocked)
              _buildVerifiedAndNip49Body()
            else if (_step == 0)
              _buildStepOneWords()
            else
              _buildStepTwoQuiz(),
          ],
        ),
      ),
    );
  }

  Widget _buildStepOneWords() {
    final BackupWordsResult? res = _wordsResult;
    if (res == null || !res.success || res.words.length < 12) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Container(
            key: const Key('backup_words_error_banner'),
            width: double.infinity,
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.statusDangerTint,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  res != null
                      ? '${res.message} (${res.errorCode ?? 'LOCKED'})'
                      : 'Unable to load 12 recovery words.',
                  style: const TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w700,
                    color: BitcoinBabiesTokens.statusDanger,
                  ),
                ),
                _buildTraceIdLine(
                  res?.traceId,
                  key: const Key('backup_words_error_trace_id'),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          SizedBox(
            width: double.infinity,
            child: FilledButton(
              onPressed: () => Navigator.of(context).pop(),
              child: const Text('Close'),
            ),
          ),
        ],
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Container(
          width: double.infinity,
          padding: const EdgeInsets.all(11),
          decoration: BoxDecoration(
            color: BitcoinBabiesTokens.statusCautionTint,
            borderRadius: BorderRadius.circular(14),
          ),
          child: const Row(
            children: <Widget>[
              Icon(
                Icons.shield_outlined,
                size: 18,
                color: BitcoinBabiesTokens.statusCaution,
              ),
              SizedBox(width: 8),
              Expanded(
                child: Text(
                  'Write all 12 words in ink on paper. Never screenshot or paste them online.',
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: BitcoinBabiesTokens.statusCaution,
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        Directionality(
          textDirection: TextDirection.ltr,
          child: LayoutBuilder(
            builder: (BuildContext context, BoxConstraints constraints) {
              final int cols = constraints.maxWidth < 310 ? 2 : 3;
              const double gap = 8.0;
              final double itemW =
                  (constraints.maxWidth - gap * (cols - 1)) / cols;
              return Wrap(
                spacing: gap,
                runSpacing: gap,
                children: List<Widget>.generate(12, (int idx) {
                  return Container(
                    key: Key('backup_word_$idx'),
                    width: itemW,
                    padding: const EdgeInsets.symmetric(
                      horizontal: 9,
                      vertical: 8,
                    ),
                    decoration: BoxDecoration(
                      color: BitcoinBabiesTokens.surfacePaper,
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Text(
                      '${idx + 1}. ${res.words[idx]}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w800,
                        fontFamily: 'monospace',
                        color: BitcoinBabiesTokens.inkPrimary,
                        fontFeatures: BitcoinBabiesTokens.tabularFigures,
                      ),
                    ),
                  );
                }),
              );
            },
          ),
        ),
        if (_quizError != null) ...<Widget>[
          const SizedBox(height: 10),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.statusDangerTint,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  _quizError!,
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: BitcoinBabiesTokens.statusDanger,
                  ),
                ),
                _buildTraceIdLine(
                  _quizErrorTraceId,
                  key: const Key('backup_start_error_trace_id'),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 16),
        SizedBox(
          width: double.infinity,
          child: FilledButton(
            key: const Key('backup_proceed_quiz_btn'),
            onPressed: _startQuiz,
            child: const Text('I Wrote All 12 Words · Start 3-Word Quiz'),
          ),
        ),
      ],
    );
  }

  Widget _buildStepTwoQuiz() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        const Text(
          'Confirm 3 words from your paper backup to activate instant Spark Receive & Send.',
          style: TextStyle(
            fontSize: 13,
            color: BitcoinBabiesTokens.inkSecondary,
          ),
        ),
        const SizedBox(height: 12),
        if (_quizError != null) ...<Widget>[
          Container(
            key: const Key('backup_quiz_error_banner'),
            width: double.infinity,
            margin: const EdgeInsets.only(bottom: 12),
            padding: const EdgeInsets.all(11),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.statusDangerTint,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  _quizError!,
                  style: const TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w700,
                    color: BitcoinBabiesTokens.statusDanger,
                  ),
                ),
                _buildTraceIdLine(
                  _quizErrorTraceId,
                  key: const Key('backup_quiz_error_trace_id'),
                ),
              ],
            ),
          ),
        ],
        for (int i = 0; i < 3; i++) ...<Widget>[
          TextField(
            key: Key('backup_quiz_input_$i'),
            controller: _quizControllers[i],
            autocorrect: false,
            enableSuggestions: false,
            textInputAction: i < 2 ? TextInputAction.next : TextInputAction.done,
            decoration: InputDecoration(
              labelText: 'Word #${_quizIndices[i] + 1}',
              hintText: 'Enter word #${_quizIndices[i] + 1}',
              filled: true,
              fillColor: BitcoinBabiesTokens.surfaceEditorialTint,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(14),
                borderSide: BorderSide.none,
              ),
            ),
          ),
          const SizedBox(height: 10),
        ],
        const SizedBox(height: 6),
        Row(
          children: <Widget>[
            OutlinedButton(
              key: const Key('backup_quiz_back_btn'),
              onPressed: () => setState(() {
                _step = 0;
                _quizError = null;
                _quizErrorTraceId = null;
              }),
              child: const Text('Back'),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: FilledButton(
                key: const Key('backup_quiz_submit_btn'),
                onPressed: _submitQuiz,
                child: const Text('Verify & Unlock Wallet'),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildVerifiedAndNip49Body() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Container(
          key: const Key('backup_quiz_success_banner'),
          width: double.infinity,
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: BitcoinBabiesTokens.statusPositiveTint,
            borderRadius: BorderRadius.circular(14),
          ),
          child: const Row(
            children: <Widget>[
              Icon(
                Icons.check_circle_outline,
                color: BitcoinBabiesTokens.statusPositive,
                size: 20,
              ),
              SizedBox(width: 8),
              Expanded(
                child: Text(
                  'Spark Wallet is Active! Receive & Send are now unlocked.',
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w800,
                    color: BitcoinBabiesTokens.statusPositive,
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 14),
        const Text(
          'Optional · Encrypted Nostr Backup Card (NIP-49)',
          style: TextStyle(
            fontSize: 13.5,
            fontWeight: FontWeight.w800,
            color: BitcoinBabiesTokens.inkPrimary,
          ),
        ),
        const SizedBox(height: 4),
        const Text(
          'Encrypt your Nostr identity key with a passphrase (ncryptsec1…) for safe offline storage.',
          style: TextStyle(
            fontSize: 12,
            color: BitcoinBabiesTokens.inkSecondary,
          ),
        ),
        const SizedBox(height: 10),
        if (_showSpendPinField) ...<Widget>[
          TextField(
            key: const Key('nip49_spend_pin_input'),
            controller: _pinController,
            obscureText: true,
            keyboardType: TextInputType.number,
            autocorrect: false,
            enableSuggestions: false,
            decoration: InputDecoration(
              labelText: 'Spend PIN (authorizes encrypted export)',
              filled: true,
              fillColor: BitcoinBabiesTokens.surfaceEditorialTint,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(14),
                borderSide: BorderSide.none,
              ),
            ),
          ),
          const SizedBox(height: 10),
        ],
        TextField(
          key: const Key('nip49_passphrase_input'),
          controller: _passphraseController,
          obscureText: true,
          autocorrect: false,
          enableSuggestions: false,
          decoration: InputDecoration(
            labelText: 'Backup Passphrase (min 8 chars)',
            filled: true,
            fillColor: BitcoinBabiesTokens.surfaceEditorialTint,
            border: OutlineInputBorder(
              borderRadius: BorderRadius.circular(14),
              borderSide: BorderSide.none,
            ),
          ),
        ),
        const SizedBox(height: 10),
        SizedBox(
          width: double.infinity,
          child: OutlinedButton(
            key: const Key('nip49_export_btn'),
            onPressed: _exportNip49,
            child: const Text('Export Encrypted Nostr Card'),
          ),
        ),
        if (_nip49Error != null) ...<Widget>[
          const SizedBox(height: 8),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.statusDangerTint,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  _nip49Error!,
                  key: const Key('nip49_export_error'),
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: BitcoinBabiesTokens.statusDanger,
                  ),
                ),
                _buildTraceIdLine(
                  _nip49ErrorTraceId,
                  key: const Key('nip49_export_error_trace_id'),
                ),
              ],
            ),
          ),
        ],
        if (_nip49Card != null) ...<Widget>[
          const SizedBox(height: 10),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: BitcoinBabiesTokens.surfacePaper,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Directionality(
                  textDirection: TextDirection.ltr,
                  child: Text(
                    _nip49Card!,
                    key: const Key('nip49_exported_card_text'),
                    style: const TextStyle(
                      fontSize: 11.5,
                      fontFamily: 'monospace',
                      color: BitcoinBabiesTokens.inkPrimary,
                    ),
                  ),
                ),
                const SizedBox(height: 6),
                Align(
                  alignment: AlignmentDirectional.centerEnd,
                  child: TextButton.icon(
                    onPressed: () {
                      Clipboard.setData(ClipboardData(text: _nip49Card!))
                          .ignore();
                      setState(() => _copiedNip49 = true);
                    },
                    icon: const Icon(Icons.copy_outlined, size: 16),
                    label: Text(_copiedNip49 ? 'Copied' : 'Copy ncryptsec'),
                  ),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 12),
        SizedBox(
          width: double.infinity,
          child: FilledButton(
            onPressed: () => Navigator.of(context).pop(),
            child: const Text('Done'),
          ),
        ),
      ],
    );
  }
}
