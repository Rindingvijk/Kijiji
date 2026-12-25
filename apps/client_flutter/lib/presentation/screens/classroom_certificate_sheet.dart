/// Classroom Course Completion Celebration (Kijiji Sun-Gold WCAG AAA) & `NIP-58` My Certificates Gallery (`ADR-0006` §9.3).
///
/// Accessibility invariant:
/// - Kijiji Sun-Gold (`#F9C53D`) surfaces strictly pair with dark Espresso (`#1E1512`, `> 10:1` WCAG AAA)
///   text & icons — NEVER white text on `#F9C53D`.
/// - Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, `dart:io`, `dart:js_interop`, or `lib/core/security/`.
/// - Strictly `KijijiStiftIcon` only.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/rounded_sheet.dart';
import '../widgets/stift_icon.dart';

/// Resolves deterministic human copy for Learn & Earn reward status pills.
String classroomRewardStatusCopy(
  ClassroomRewardStatus status,
  int rewardSats,
) {
  final String formatted = formatGroupedInt(rewardSats);
  switch (status) {
    case ClassroomRewardStatus.pendingEducatorApproval:
      return rewardSats > 0
          ? 'Pending educator approval · +$formatted sats'
          : 'Pending educator approval';
    case ClassroomRewardStatus.paid:
      return rewardSats > 0
          ? 'Reward paid (+$formatted sats)'
          : 'Reward paid';
    case ClassroomRewardStatus.spotsFilled:
      return 'All reward spots filled — certificate still available';
    case ClassroomRewardStatus.none:
      return '';
  }
}

Future<void> showClassroomCompletionCelebrationSheet({
  required BuildContext context,
  required ClassroomCertificateModel certificate,
  required bool Function(String certificateId, bool showOnProfile)
      onToggleShowOnProfile,
  required ValueChanged<ClassroomCertificateModel> onShareToTownsquare,
}) {
  return showRoundedCommunitySheet<void>(
    context: context,
    backgroundColor: KijijiTokens.surfaceSunGold,
    builder: (BuildContext sheetContext) {
      return ClassroomCompletionCelebrationSheet(
        certificate: certificate,
        onToggleShowOnProfile: onToggleShowOnProfile,
        onShareToTownsquare: onShareToTownsquare,
      );
    },
  );
}

class ClassroomCompletionCelebrationSheet extends StatefulWidget {
  const ClassroomCompletionCelebrationSheet({
    super.key,
    required this.certificate,
    required this.onToggleShowOnProfile,
    required this.onShareToTownsquare,
  });

  final ClassroomCertificateModel certificate;
  final bool Function(String certificateId, bool showOnProfile)
      onToggleShowOnProfile;
  final ValueChanged<ClassroomCertificateModel> onShareToTownsquare;

  @override
  State<ClassroomCompletionCelebrationSheet> createState() =>
      _ClassroomCompletionCelebrationSheetState();
}

class _ClassroomCompletionCelebrationSheetState
    extends State<ClassroomCompletionCelebrationSheet> {
  late bool _showOnProfile = widget.certificate.showOnProfile;
  bool _shared = false;

  @override
  Widget build(BuildContext context) {
    final ClassroomCertificateModel cert = widget.certificate;
    final String rewardCopy =
        classroomRewardStatusCopy(cert.rewardStatus, cert.rewardSats);

    return RoundedSheetFrame(
      key: const Key('classroom_completion_celebration_sheet'),
      backgroundColor: KijijiTokens.surfaceSunGold,
      showHeaderDivider: false,
      headerContent: const Row(
        children: <Widget>[
          KijijiStiftIcon(
            StiftIconId.trophy,
            size: 18,
            color: KijijiTokens.surfaceEspresso,
          ),
          SizedBox(width: 8),
          Expanded(
            child: Text(
              'COURSE COMPLETE',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w900,
                letterSpacing: 0.8,
                color: KijijiTokens.surfaceEspresso,
              ),
            ),
          ),
        ],
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Center(
            child: Container(
              width: 72,
              height: 72,
              decoration: BoxDecoration(
                color: KijijiTokens.surfaceEspresso,
                borderRadius: BorderRadius.circular(24),
              ),
              alignment: Alignment.center,
              child: const KijijiStiftIcon(
                StiftIconId.certificate,
                size: 38,
                color: KijijiTokens.surfaceSunGold,
              ),
            ),
          ),
          const SizedBox(height: 14),
          const Text(
            'Certificate Unlocked!',
            textAlign: TextAlign.center,
            style: TextStyle(
              fontSize: 22,
              fontWeight: FontWeight.w900,
              color: KijijiTokens.surfaceEspresso,
              height: 1.2,
            ),
          ),
          const SizedBox(height: 6),
          Text(
            cert.courseTitle,
            textAlign: TextAlign.center,
            style: const TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.w800,
              color: KijijiTokens.surfaceEspresso,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            '${cert.communityName} · Verified by ${cert.educatorName}',
            textAlign: TextAlign.center,
            style: const TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w700,
              color: KijijiTokens.surfaceEspresso,
            ),
          ),
          if (rewardCopy.isNotEmpty) ...<Widget>[
            const SizedBox(height: 14),
            Center(
              child: Container(
                key: const Key('classroom_reward_status_pill'),
                padding: const EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: 8,
                ),
                decoration: BoxDecoration(
                  color: KijijiTokens.surfaceCardWhite,
                  borderRadius: BorderRadius.circular(14),
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    KijijiStiftIcon(
                      cert.rewardStatus == ClassroomRewardStatus.paid
                          ? StiftIconId.checkCircle
                          : cert.rewardStatus ==
                                  ClassroomRewardStatus.spotsFilled
                              ? StiftIconId.info
                              : StiftIconId.coins,
                      size: 16,
                      color: cert.rewardStatus == ClassroomRewardStatus.paid
                          ? KijijiTokens.statusPaidCelebration
                          : KijijiTokens.surfaceEspresso,
                    ),
                    const SizedBox(width: 8),
                    Flexible(
                      child: Text(
                        rewardCopy,
                        style: const TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w800,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
          const SizedBox(height: 16),
          Material(
            color: KijijiTokens.surfaceCardWhite,
            borderRadius: BorderRadius.circular(18),
            clipBehavior: Clip.antiAlias,
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
              child: SwitchListTile.adaptive(
                key: const Key('certificate_profile_badge_toggle'),
                contentPadding: EdgeInsets.zero,
                activeTrackColor: KijijiTokens.surfaceEspresso,
                activeThumbColor: KijijiTokens.surfaceSunGold,
                title: const Text(
                  'Show badge on my profile',
                  style: TextStyle(
                    fontSize: 13.5,
                    fontWeight: FontWeight.w800,
                    color: KijijiTokens.surfaceEspresso,
                  ),
                ),
                subtitle: const Text(
                  'Displays your verified course badge on your community profile',
                  style: TextStyle(
                    fontSize: 11.5,
                    color: KijijiTokens.inkSecondary,
                  ),
                ),
                value: _showOnProfile,
                onChanged: (bool next) {
                  final bool ok =
                      widget.onToggleShowOnProfile(cert.certificateId, next);
                  if (ok) {
                    setState(() => _showOnProfile = next);
                  }
                },
              ),
            ),
          ),
          const SizedBox(height: 14),
          FilledButton.icon(
            key: const Key('certificate_share_townsquare_btn'),
            style: FilledButton.styleFrom(
              backgroundColor: KijijiTokens.surfaceEspresso,
              foregroundColor: KijijiTokens.surfaceSunGold,
              disabledBackgroundColor: KijijiTokens.surfaceEspressoElevated,
              disabledForegroundColor: KijijiTokens.surfaceSunGold,
              minimumSize: const Size(double.infinity, 48),
            ),
            onPressed: _shared
                ? null
                : () {
                    setState(() => _shared = true);
                    widget.onShareToTownsquare(
                      cert.copyWith(showOnProfile: _showOnProfile),
                    );
                  },
            icon: KijijiStiftIcon(
              _shared ? StiftIconId.checkCircle : StiftIconId.share,
              size: 18,
            ),
            label: Text(
              _shared ? 'Shared in Townsquare' : 'Share in Townsquare',
              style: const TextStyle(
                fontWeight: FontWeight.w800,
                fontSize: 14,
              ),
            ),
          ),
          const SizedBox(height: 8),
          TextButton(
            key: const Key('certificate_celebration_done_btn'),
            style: TextButton.styleFrom(
              foregroundColor: KijijiTokens.surfaceEspresso,
              minimumSize: const Size(double.infinity, 44),
            ),
            onPressed: () => Navigator.of(context).pop(),
            child: const Text(
              'Done',
              style: TextStyle(
                fontWeight: FontWeight.w800,
                fontSize: 14,
                color: KijijiTokens.surfaceEspresso,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

Future<void> showClassroomCertificatesGallerySheet({
  required BuildContext context,
  required List<ClassroomCertificateModel> Function() loadCertificates,
  required bool Function(String certificateId, bool showOnProfile)
      onToggleShowOnProfile,
  required ValueChanged<ClassroomCertificateModel> onShareToTownsquare,
}) {
  return showRoundedCommunitySheet<void>(
    context: context,
    builder: (BuildContext sheetContext) {
      return ClassroomCertificatesGallerySheet(
        loadCertificates: loadCertificates,
        onToggleShowOnProfile: onToggleShowOnProfile,
        onShareToTownsquare: onShareToTownsquare,
      );
    },
  );
}

class ClassroomCertificatesGallerySheet extends StatefulWidget {
  const ClassroomCertificatesGallerySheet({
    super.key,
    required this.loadCertificates,
    required this.onToggleShowOnProfile,
    required this.onShareToTownsquare,
  });

  final List<ClassroomCertificateModel> Function() loadCertificates;
  final bool Function(String certificateId, bool showOnProfile)
      onToggleShowOnProfile;
  final ValueChanged<ClassroomCertificateModel> onShareToTownsquare;

  @override
  State<ClassroomCertificatesGallerySheet> createState() =>
      _ClassroomCertificatesGallerySheetState();
}

class _ClassroomCertificatesGallerySheetState
    extends State<ClassroomCertificatesGallerySheet> {
  final Set<String> _sharedCertIds = <String>{};

  @override
  Widget build(BuildContext context) {
    final List<ClassroomCertificateModel> certificates =
        widget.loadCertificates();

    return RoundedSheetFrame(
      key: const Key('classroom_certificates_sheet'),
      title: 'My Certificates',
      subtitle: certificates.isEmpty
          ? 'Complete a course to unlock your first verified badge'
          : '${certificates.length} earned ${certificates.length == 1 ? 'certificate' : 'certificates'}',
      leading: Container(
        width: 36,
        height: 36,
        decoration: BoxDecoration(
          color: KijijiTokens.surfaceSunGold,
          borderRadius: BorderRadius.circular(12),
        ),
        alignment: Alignment.center,
        child: const KijijiStiftIcon(
          StiftIconId.certificate,
          size: 20,
          color: KijijiTokens.surfaceEspresso,
        ),
      ),
      child: certificates.isEmpty
          ? const Padding(
              padding: EdgeInsets.symmetric(vertical: 12),
              child: EmptyStateStickerView(
                assetPath: 'assets/stickers/classroom_empty.png',
                title: 'No certificates yet',
                subtitle:
                    'Finish all lessons in any community course to earn your verified digital certificate.',
                imageSize: 132,
              ),
            )
          : Column(
              mainAxisSize: MainAxisSize.min,
              children: certificates.map((ClassroomCertificateModel cert) {
                final String rewardCopy = classroomRewardStatusCopy(
                  cert.rewardStatus,
                  cert.rewardSats,
                );
                final bool isShared =
                    _sharedCertIds.contains(cert.certificateId);
                return Padding(
                  padding: const EdgeInsets.only(bottom: 12),
                  child: Material(
                    key: Key('classroom_certificate_card_${cert.certificateId}'),
                    color: KijijiTokens.surfaceEditorialTint,
                    borderRadius: BorderRadius.circular(18),
                    clipBehavior: Clip.antiAlias,
                    child: Padding(
                      padding: const EdgeInsets.all(14),
                      child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Container(
                              width: 42,
                              height: 42,
                              decoration: BoxDecoration(
                                color: KijijiTokens.surfaceSunGold,
                                borderRadius: BorderRadius.circular(13),
                              ),
                              alignment: Alignment.center,
                              child: const KijijiStiftIcon(
                                StiftIconId.medal,
                                size: 22,
                                color: KijijiTokens.surfaceEspresso,
                              ),
                            ),
                            const SizedBox(width: 12),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: <Widget>[
                                  Text(
                                    cert.courseTitle,
                                    style: const TextStyle(
                                      fontSize: 14.5,
                                      fontWeight: FontWeight.w800,
                                      color: KijijiTokens.inkPrimary,
                                    ),
                                  ),
                                  const SizedBox(height: 2),
                                  Text(
                                    '${cert.communityName} · ${cert.educatorName}',
                                    style: const TextStyle(
                                      fontSize: 12,
                                      color: KijijiTokens.inkSecondary,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ],
                        ),
                        if (rewardCopy.isNotEmpty) ...<Widget>[
                          const SizedBox(height: 10),
                          Container(
                            key: Key(
                              'certificate_reward_status_${cert.certificateId}',
                            ),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 10,
                              vertical: 5,
                            ),
                            decoration: BoxDecoration(
                              color: KijijiTokens.surfaceSunGold,
                              borderRadius: BorderRadius.circular(999),
                            ),
                            child: Text(
                              rewardCopy,
                              style: const TextStyle(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w800,
                                color: KijijiTokens.surfaceEspresso,
                              ),
                            ),
                          ),
                        ],
                        const SizedBox(height: 8),
                        SwitchListTile.adaptive(
                          key: Key(
                            'certificate_gallery_toggle_${cert.certificateId}',
                          ),
                          contentPadding: EdgeInsets.zero,
                          activeTrackColor: KijijiTokens.surfaceEspresso,
                          activeThumbColor: KijijiTokens.surfaceSunGold,
                          title: const Text(
                            'Show badge on my profile',
                            style: TextStyle(
                              fontSize: 13,
                              fontWeight: FontWeight.w700,
                              color: KijijiTokens.inkPrimary,
                            ),
                          ),
                          value: cert.showOnProfile,
                          onChanged: (bool next) {
                            widget.onToggleShowOnProfile(
                              cert.certificateId,
                              next,
                            );
                            setState(() {});
                          },
                        ),
                        const SizedBox(height: 4),
                        SizedBox(
                          width: double.infinity,
                          child: OutlinedButton.icon(
                            key: Key(
                              'certificate_gallery_share_${cert.certificateId}',
                            ),
                            onPressed: isShared
                                ? null
                                : () {
                                    setState(
                                      () => _sharedCertIds
                                          .add(cert.certificateId),
                                    );
                                    widget.onShareToTownsquare(cert);
                                  },
                            icon: KijijiStiftIcon(
                              isShared
                                  ? StiftIconId.checkCircle
                                  : StiftIconId.share,
                              size: 16,
                              color: KijijiTokens.surfaceEspresso,
                            ),
                            label: Text(
                              isShared
                                  ? 'Shared in Townsquare'
                                  : 'Share in Townsquare',
                            ),
                          ),
                        ),
                      ],
                    ),
                    ),
                  ),
                );
              }).toList(growable: false),
            ),
    );
  }
}
