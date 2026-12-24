/// Master-Shell v2 Notifications Empty-State Screen (`docs/design/DESIGN.md` §1.A & §4).
///
/// Shares the exact Deep Espresso (`#1E1512`) header curving into `#F7F1E8` Warm Paper,
/// featuring the transparent die-cut `assets/stickers/notifications_empty.png` sticker.

import 'package:flutter/services.dart' show SystemUiOverlayStyle;
import 'package:material_ui/material_ui.dart';

import '../../l10n/app_strings.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

class NotificationsScreen extends StatelessWidget {
  const NotificationsScreen({
    super.key,
    required this.language,
    required this.communityShortName,
    required this.onExploreTownsquare,
  });

  final AppLanguage language;
  final String communityShortName;
  final VoidCallback onExploreTownsquare;

  @override
  Widget build(BuildContext context) {
    final double bottomSafe = effectiveBottomSafeInset(context);
    return Directionality(
      textDirection: language.textDirection,
      child: AnnotatedRegion<SystemUiOverlayStyle>(
        value: KijijiTokens.darkHeaderOverlayStyle,
        child: Scaffold(
          key: const Key('notifications_screen'),
        backgroundColor: KijijiTokens.surfaceEspresso,
        body: Column(
          children: <Widget>[
            SafeArea(
              bottom: false,
              child: Padding(
                padding: const EdgeInsets.fromLTRB(8, 8, 16, 16),
                child: Row(
                  children: <Widget>[
                    IconButton(
                      key: const Key('notifications_back_btn'),
                      tooltip: 'Back',
                      icon: const KijijiStiftIcon(
                        StiftIconId.arrowLeft,
                        color: Color(0xFFFFFFFF),
                      ),
                      onPressed: () => Navigator.of(context).pop(),
                    ),
                    const SizedBox(width: 4),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        mainAxisSize: MainAxisSize.min,
                        children: <Widget>[
                          Text(
                            AppStrings.tabLabel(language, 'notifications'),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 18,
                              fontWeight: FontWeight.w800,
                              color: Color(0xFFFFFFFF),
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            '$communityShortName · Private notifications',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 12,
                              color: KijijiTokens.inkOnEspressoMuted,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ),
            Expanded(
              child: ClipRRect(
                borderRadius: const BorderRadius.vertical(
                  top: Radius.circular(KijijiTokens.sheetTopRadius),
                ),
                child: ColoredBox(
                  color: KijijiTokens.surfacePaper,
                  child: Center(
                    child: SingleChildScrollView(
                      padding: EdgeInsets.fromLTRB(0, 24, 0, 24 + bottomSafe),
                      child: EmptyStateStickerView(
                        key: const Key('notifications_empty_sticker_view'),
                        assetPath: 'assets/stickers/notifications_empty.png',
                        title: 'All caught up',
                        subtitle:
                            'Private alerts for Bitcoin payments, local deals, and community events appear here — no message text ever leaves your community.',
                        ctaLabel: 'Explore Townsquare',
                        ctaKey: const Key('notifications_explore_townsquare_btn'),
                        onCtaPressed: () {
                          Navigator.of(context).pop();
                          onExploreTownsquare();
                        },
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
        ),
      ),
    );
  }
}
