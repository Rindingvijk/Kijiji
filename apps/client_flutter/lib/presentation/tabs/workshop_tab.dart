/// Tab 5: Workshop — Role-Gated Community Toolbox (`ADR-0006` §11.1).
///
/// Renders a clean 2-column role-gated tile grid (falling back to 1 column below `300px`),
/// using strictly canonical `KijijiStiftIcon` vectors (`0` `Icons.*` / `CupertinoIcons.*`),
/// zero POS/exchange clutter, and zero demo data in empty live communities.
///
/// Strictly Tier 3 (`DAG-03`): ZERO imports of `lib/core/security/`, `dart:ffi`, `dart:io`,
/// or `rust_ffi_runtime_facade.dart`.

import 'package:material_ui/material_ui.dart';

import '../../application/app_runtime_facade.dart';
import '../theme.dart';
import '../widgets/empty_state_sticker.dart';
import '../widgets/stift_icon.dart';

/// Maps a canonical Workshop `iconId` string to a valid [StiftIconId] (safe fallback `wrench`).
StiftIconId resolveWorkshopStiftIcon(String iconId) {
  final String normalized =
      iconId.trim().toLowerCase().replaceAll(RegExp(r'[\-_]'), '');
  switch (normalized) {
    case 'qrcode':
    case 'qr':
    case 'invite':
      return StiftIconId.qrCode;
    case 'sparkle':
    case 'ai':
    case 'robot':
      return StiftIconId.sparkle;
    case 'info':
    case 'communityinfo':
      return StiftIconId.info;
    case 'bitcoin':
    case 'btc':
    case 'exchange':
      return StiftIconId.bitcoin;
    case 'shield':
    case 'shieldcheck':
    case 'safety':
      return StiftIconId.shield;
    case 'book':
    case 'bookopen':
    case 'guide':
      return StiftIconId.book;
    case 'compass':
    case 'map':
      return StiftIconId.compass;
    case 'people':
    case 'users':
    case 'stewards':
      return StiftIconId.people;
    case 'handshake':
      return StiftIconId.handshake;
    case 'globe':
    case 'web':
      return StiftIconId.globe;
    case 'link':
      return StiftIconId.link;
    case 'megaphone':
      return StiftIconId.megaphone;
    case 'calendar':
      return StiftIconId.calendar;
    case 'bolt':
      return StiftIconId.bolt;
    case 'calculator':
      return StiftIconId.calculator;
    case 'graduationcap':
      return StiftIconId.graduationCap;
    case 'heart':
      return StiftIconId.heart;
    case 'helpcircle':
      return StiftIconId.helpCircle;
    case 'marketstall':
    case 'storefront':
      return StiftIconId.marketStall;
    case 'wrench':
    default:
      return StiftIconId.wrench;
  }
}

class WorkshopTabBody extends StatelessWidget {
  const WorkshopTabBody({
    super.key,
    required this.snapshot,
    required this.onOpenTool,
    this.canIssueAdminRemoteInvites = false,
    this.onOpenAdminInvite,
    this.canReviewConfidentialReports = false,
    this.onOpenConfidentialReports,
  });

  final WorkshopSnapshot snapshot;
  final ValueChanged<WorkshopToolItem> onOpenTool;
  final bool canIssueAdminRemoteInvites;
  final VoidCallback? onOpenAdminInvite;
  final bool canReviewConfidentialReports;
  final VoidCallback? onOpenConfidentialReports;

  @override
  Widget build(BuildContext context) {
    final List<WorkshopToolItem> effectiveTools = <WorkshopToolItem>[
      ...snapshot.tools,
      if (canIssueAdminRemoteInvites &&
          onOpenAdminInvite != null &&
          !snapshot.tools.any(
            (WorkshopToolItem t) => t.id == 'builtin_admin_remote_invite',
          ))
        const WorkshopToolItem(
          id: 'builtin_admin_remote_invite',
          title: 'Generate Admin Invite Code',
          subtitle: 'Single-use remote invite link for a verified role',
          iconId: 'shield',
          kind: WorkshopToolKind.builtinDrawer,
          drawerType: 'admin_remote_invite',
          allowedRoles: <String>['owner', 'board_admin', 'moderator'],
        ),
      if (canReviewConfidentialReports &&
          onOpenConfidentialReports != null &&
          !snapshot.tools.any(
            (WorkshopToolItem t) => t.id == 'builtin_confidential_reports',
          ))
        const WorkshopToolItem(
          id: 'builtin_confidential_reports',
          title: 'Confidential Reports',
          subtitle: 'Review private member safety reports',
          iconId: 'shield',
          kind: WorkshopToolKind.builtinDrawer,
          drawerType: 'confidential_reports',
          allowedRoles: <String>['owner', 'board_admin', 'moderator'],
        ),
    ];

    if (effectiveTools.isEmpty) {
      return ListView(
        padding: const EdgeInsets.fromLTRB(16, 20, 16, 116),
        children: const <Widget>[
          EmptyStateStickerView(
            key: Key('workshop_empty_sticker'),
            assetPath: 'assets/stickers/workshop_empty.png',
            title: 'No community tools yet',
            subtitle:
                'Role-scoped community tools published by your stewards will appear here automatically.',
            imageSize: 152,
          ),
        ],
      );
    }

    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final int crossAxisCount = constraints.maxWidth < 300 ? 1 : 2;
        final double textScale =
            MediaQuery.textScalerOf(context).scale(14.0) / 14.0;
        final double tileExtent =
            (158.0 + (textScale > 1.05 ? (textScale - 1.0) * 64.0 : 0.0))
                .clamp(158.0, 240.0);
        return GridView.builder(
          key: const Key('workshop_tools_grid'),
          padding: const EdgeInsetsDirectional.fromSTEB(16, 16, 16, 116),
          gridDelegate: SliverGridDelegateWithFixedCrossAxisCount(
            crossAxisCount: crossAxisCount,
            crossAxisSpacing: 12,
            mainAxisSpacing: 12,
            mainAxisExtent: tileExtent,
          ),
          itemCount: effectiveTools.length,
          itemBuilder: (BuildContext context, int index) {
            final WorkshopToolItem tool = effectiveTools[index];
            return _WorkshopToolTile(
              tool: tool,
              onTap: () {
                if (tool.drawerType == 'admin_remote_invite' &&
                    onOpenAdminInvite != null) {
                  onOpenAdminInvite!();
                  return;
                }
                if (tool.drawerType == 'confidential_reports' &&
                    onOpenConfidentialReports != null) {
                  onOpenConfidentialReports!();
                  return;
                }
                onOpenTool(tool);
              },
            );
          },
        );
      },
    );
  }
}

class _WorkshopToolTile extends StatelessWidget {
  const _WorkshopToolTile({
    required this.tool,
    required this.onTap,
  });

  final WorkshopToolItem tool;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final bool isExternal = tool.kind == WorkshopToolKind.externalLink;
    final StiftIconId icon = resolveWorkshopStiftIcon(tool.iconId);

    return BorderlessCard(
      padding: EdgeInsets.zero,
      child: InkWell(
        key: Key('workshop_tool_tile_${tool.id}'),
        onTap: onTap,
        borderRadius: BorderRadius.circular(KijijiTokens.cardRadius),
        child: ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 44, minHeight: 44),
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Container(
                      width: 40,
                      height: 40,
                      decoration: BoxDecoration(
                        color: isExternal
                            ? KijijiTokens.surfacePaper
                            : KijijiTokens.surfaceSunGold,
                        borderRadius: BorderRadius.circular(13),
                      ),
                      child: Center(
                        child: KijijiStiftIcon(
                          icon,
                          size: 20,
                          color: KijijiTokens.surfaceEspresso,
                        ),
                      ),
                    ),
                    const Spacer(),
                    if (isExternal)
                      Container(
                        key: Key('workshop_tool_external_badge_${tool.id}'),
                        width: 24,
                        height: 24,
                        decoration: BoxDecoration(
                          color: KijijiTokens.surfacePaper,
                          borderRadius: BorderRadius.circular(8),
                        ),
                        child: const Center(
                          child: KijijiStiftIcon(
                            StiftIconId.externalLink,
                            size: 13,
                            color: KijijiTokens.inkMuted,
                          ),
                        ),
                      ),
                  ],
                ),
                const SizedBox(height: 14),
                Text(
                  tool.title,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 13.5,
                    fontWeight: FontWeight.w800,
                    height: 1.2,
                    color: KijijiTokens.inkPrimary,
                  ),
                ),
                const SizedBox(height: 4),
                Flexible(
                  child: Text(
                    tool.subtitle,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 11.5,
                      height: 1.3,
                      color: KijijiTokens.inkSecondary,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
