/// Classroom Tab Body (`docs/design/DESIGN.md` v2 — Slice 4 Offline Lesson Reader).
///
/// Featured editorial guide (`Alignment.topCenter` framing) + tappable offline Nostr `kind 30023` tracks.
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/` or `dart:ffi`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/stift_icon.dart';

class ClassroomTabBody extends StatelessWidget {
  const ClassroomTabBody({
    super.key,
    required this.tracks,
    required this.onOpenTrack,
  });

  final List<ClassroomTrackItem> tracks;
  final ValueChanged<ClassroomTrackItem> onOpenTrack;

  @override
  Widget build(BuildContext context) {
    final ClassroomTrackItem? featuredTrack = tracks.cast<ClassroomTrackItem?>().firstWhere(
          (ClassroomTrackItem? t) =>
              t != null && !t.isCompleted && !t.isDripLocked,
          orElse: () => tracks.isNotEmpty ? tracks.first : null,
        );

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 116),
      children: <Widget>[
        BorderlessCard(
          key: const Key('classroom_featured_card'),
          padding: const EdgeInsets.all(12),
          child: InkWell(
            onTap: featuredTrack != null ? () => onOpenTrack(featuredTrack) : null,
            borderRadius: BorderRadius.circular(16),
            child: Row(
              children: <Widget>[
                ClipRRect(
                  borderRadius: BorderRadius.circular(16),
                  child: SizedBox(
                    width: 82,
                    height: 82,
                    child: ColoredBox(
                      color: KijijiTokens.surfaceEditorialTint,
                      child: Image.asset(
                        'assets/illustrations/classroom_savings.jpg',
                        width: 82,
                        height: 82,
                        fit: BoxFit.cover,
                        alignment: Alignment.topCenter,
                        semanticLabel: 'Weekly Sats Savings Track',
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 12),
                const Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        'FEATURED TRACK · OFFLINE READY',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 10.5,
                          fontWeight: FontWeight.w800,
                          letterSpacing: 0.6,
                          color: KijijiTokens.accentBitcoin,
                        ),
                      ),
                      SizedBox(height: 4),
                      Text(
                        'Weekly Sats Savings',
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.inkPrimary,
                        ),
                      ),
                      SizedBox(height: 4),
                      Text(
                        'Offline Community Lesson · Quick mastery check',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12,
                          color: KijijiTokens.inkSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                Container(
                  width: 34,
                  height: 34,
                  decoration: const BoxDecoration(
                    color: KijijiTokens.surfaceEspresso,
                    shape: BoxShape.circle,
                  ),
                  alignment: Alignment.center,
                  child: const KijijiStiftIcon(
                    StiftIconId.arrowRight,
                    size: 16,
                    color: Color(0xFFFFFFFF),
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        ...tracks.map(
          (ClassroomTrackItem lesson) => Padding(
            padding: const EdgeInsets.only(bottom: 10),
            child: BorderlessCard(
              key: Key('classroom_track_${lesson.id}'),
              padding: EdgeInsets.zero,
              child: InkWell(
                onTap: () => onOpenTrack(lesson),
                borderRadius:
                    BorderRadius.circular(KijijiTokens.cardRadius),
                child: Padding(
                  padding: const EdgeInsets.all(15),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Container(
                        width: 40,
                        height: 40,
                        decoration: BoxDecoration(
                          color: lesson.isCompleted
                              ? KijijiTokens.statusPositiveTint
                              : lesson.isDripLocked
                                  ? KijijiTokens.surfacePaper
                                  : KijijiTokens.statusCautionTint,
                          borderRadius: BorderRadius.circular(12),
                        ),
                        child: KijijiStiftIcon(
                          lesson.isCompleted
                              ? StiftIconId.checkCircle
                              : lesson.isDripLocked
                                  ? StiftIconId.clock
                                  : StiftIconId.play,
                          size: 21,
                          color: lesson.isCompleted
                              ? KijijiTokens.statusPositive
                              : lesson.isDripLocked
                                  ? KijijiTokens.inkMuted
                                  : KijijiTokens.accentBitcoin,
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              lesson.title,
                              style: const TextStyle(
                                fontSize: 14.5,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.inkPrimary,
                              ),
                            ),
                            const SizedBox(height: 3),
                            Text(
                              lesson.summary,
                              style: const TextStyle(
                                fontSize: 12.5,
                                color: KijijiTokens.inkSecondary,
                              ),
                            ),
                            const SizedBox(height: 6),
                            Wrap(
                              spacing: 8,
                              runSpacing: 4,
                              children: <Widget>[
                                Text(
                                  lesson.durationLabel,
                                  style: const TextStyle(
                                    fontSize: 11.5,
                                    fontWeight: FontWeight.w700,
                                    color: KijijiTokens.inkMuted,
                                    fontFeatures:
                                        KijijiTokens.tabularFigures,
                                  ),
                                ),
                                Text(
                                  '· ${lesson.statusLabel}',
                                  key: Key('classroom_status_${lesson.id}'),
                                  style: TextStyle(
                                    fontSize: 11.5,
                                    fontWeight: FontWeight.w800,
                                    color: lesson.isCompleted
                                        ? KijijiTokens.statusPositive
                                        : KijijiTokens.inkSecondary,
                                  ),
                                ),
                              ],
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(width: 4),
                      const Padding(
                        padding: EdgeInsets.only(top: 8),
                        child: KijijiStiftIcon(
                          StiftIconId.chevronRight,
                          size: 18,
                          color: KijijiTokens.inkMuted,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      ],
    );
  }
}
