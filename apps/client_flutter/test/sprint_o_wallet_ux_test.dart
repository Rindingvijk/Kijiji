// Deterministic Verification Suite for Sprint O — Wallet UI & UX Overhaul
// (Pillar 1: Balance ⇅ unit toggle + 3 equal Send/Pay/Receive buttons;
//  Pillar 2: Strict Personal | Shop separation + Delegated CashierPos SunGold view;
//  Pillar 3: Horizontal Recent People avatars + `+` Add Contact + Q5 external copy;
//  Pillar 4: 1-Screen Instant Receive strictly targeting Kijiji wallet + Other ways;
//  Pillar 5: 2-Step Send + Clipboard Suggestion + pure-Dart lnurl1... recognition + jargon-free fees;
//  Pillar 6: Complete 4-locale en/fr/sw/ur coverage).
//
// Zero network, zero real keys/PII, zero new packages, strictly Tier-3 clean.

import 'dart:async' show Completer;

import 'package:flutter/services.dart' show MethodCall, SystemChannels;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:project_communty_app/application/app_runtime_facade.dart';
import 'package:project_communty_app/l10n/app_strings.dart';
import 'package:project_communty_app/presentation/app_shell.dart';
import 'package:project_communty_app/presentation/screens/bitcoin_amount_sheet.dart';
import 'package:project_communty_app/presentation/screens/customer_pos_display_screen.dart';
import 'package:project_communty_app/presentation/tabs/wallet_tab.dart';
import 'package:project_communty_app/presentation/theme.dart';
import 'package:project_communty_app/presentation/widgets/qr_code_view.dart';
import 'package:project_communty_app/presentation/widgets/wallet_counterparty_resolver.dart';

class _SprintOQuoteFacade extends FakeAppRuntimeFacade {
  _SprintOQuoteFacade({
    required this.quoteBuilder,
    super.hasShopVault = false,
  }) : super(walletBackupState: WalletBackupState.active);

  final PaymentQuoteModel Function(String target, int sats) quoteBuilder;
  final List<String> requestedReceiveRails = <String>[];
  Future<LnurlPayPreviewResult> Function(String target)? lnurlPreviewOverride;
  final List<String> classifiedTargets = <String>[];
  final List<({String shopPubkey, String actorRole, String? staffPubkey, int amountSats})>
      posInvoiceCalls =
      <({String shopPubkey, String actorRole, String? staffPubkey, int amountSats})>[];

  @override
  SmartSendClassificationResult classifyPaymentTarget(String target) {
    classifiedTargets.add(target);
    return super.classifyPaymentTarget(target);
  }

  @override
  Future<LnurlPayPreviewResult> resolveLnurlPayPreview(String target) {
    if (lnurlPreviewOverride != null) {
      return lnurlPreviewOverride!(target);
    }
    return super.resolveLnurlPayPreview(target);
  }

  @override
  WalletOperationResult createMerchantPosInvoice({
    required String shopPubkey,
    String actorRole = 'merchant_owner',
    String? staffPubkey,
    required int amountSats,
  }) {
    posInvoiceCalls.add((
      shopPubkey: shopPubkey,
      actorRole: actorRole,
      staffPubkey: staffPubkey,
      amountSats: amountSats,
    ));
    return super.createMerchantPosInvoice(
      shopPubkey: shopPubkey,
      actorRole: actorRole,
      staffPubkey: staffPubkey,
      amountSats: amountSats,
    );
  }

  @override
  ReceiveAddressResult createReceiveAddress({
    ProfileSlot slot = ProfileSlot.personal,
    required String rail,
  }) {
    requestedReceiveRails.add(rail);
    return super.createReceiveAddress(slot: slot, rail: rail);
  }

  @override
  Future<PaymentQuoteResult> preparePaymentQuote({
    ProfileSlot slot = ProfileSlot.personal,
    required String target,
    int? amountSats,
  }) async {
    return PaymentQuoteResult(
      success: true,
      message: 'Quote ready',
      quote: quoteBuilder(target, amountSats ?? 1000),
      traceId: 'trace-sprint-o-quote',
    );
  }
}

void main() {
  group('Sprint O Pillar 1 — Balance ⇅ Unit Toggle & 3 Equal Primary Buttons', () {
    testWidgets(
      'Wallet header renders ⇅ toggle next to Eye swapping sats <-> fiat, and 3 equal-width Send · Pay · Receive buttons in exact order',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        expect(facade.loadHomeSnapshot().balanceDisplayInFiat, isFalse);

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();

        // Default leads with sats
        final Text initialPrimary = tester.widget<Text>(
          find.byKey(const Key('wallet_tab_balance_ltr')),
        );
        final Text initialSecondary = tester.widget<Text>(
          find.byKey(const Key('wallet_tab_fiat_ltr')),
        );
        expect(initialPrimary.data, endsWith(' sats'));
        expect(initialSecondary.data, startsWith('≈ '));

        // ⇅ unit toggle exists next to Eye icon (>= 44x44)
        final Finder unitToggle =
            find.byKey(const Key('wallet_balance_unit_toggle'));
        final Finder eyeToggle =
            find.byKey(const Key('wallet_hide_balance_toggle'));
        expect(unitToggle, findsOneWidget);
        expect(eyeToggle, findsOneWidget);
        expect(tester.getSize(unitToggle).width, greaterThanOrEqualTo(44));
        expect(tester.getSize(unitToggle).height, greaterThanOrEqualTo(44));
        expect(
          tester.getRect(unitToggle).right,
          lessThanOrEqualTo(tester.getRect(eyeToggle).left + 1),
        );

        // Tap ⇅ -> leads with fiat, subtitle shows ≈ sats, persisted on facade!
        await tester.tap(unitToggle);
        await tester.pumpAndSettle();
        expect(facade.loadHomeSnapshot().balanceDisplayInFiat, isTrue);
        final Text swappedPrimary = tester.widget<Text>(
          find.byKey(const Key('wallet_tab_balance_ltr')),
        );
        final Text swappedSecondary = tester.widget<Text>(
          find.byKey(const Key('wallet_tab_fiat_ltr')),
        );
        expect(swappedPrimary.data, contains('KES'));
        expect(swappedSecondary.data, endsWith(' sats'));

        // Tap ⇅ again -> back to sats
        await tester.tap(unitToggle);
        await tester.pumpAndSettle();
        expect(facade.loadHomeSnapshot().balanceDisplayInFiat, isFalse);

        // 3 equal-width buttons in exact order: Send · Pay · Receive
        final Finder sendBtn = find.byKey(const Key('wallet_action_send_btn'));
        final Finder payBtn = find.byKey(const Key('wallet_action_qr_btn'));
        final Finder recvBtn =
            find.byKey(const Key('wallet_action_receive_btn'));
        expect(sendBtn, findsOneWidget);
        expect(payBtn, findsOneWidget);
        expect(recvBtn, findsOneWidget);
        expect(find.descendant(of: payBtn, matching: find.text('Pay')),
            findsOneWidget);
        expect(find.text('Pay / Scan'), findsNothing);

        final Rect sendRect = tester.getRect(sendBtn);
        final Rect payRect = tester.getRect(payBtn);
        final Rect recvRect = tester.getRect(recvBtn);
        expect(sendRect.left, lessThan(payRect.left));
        expect(payRect.left, lessThan(recvRect.left));
        expect((sendRect.width - payRect.width).abs(), lessThan(2.0));
        expect((payRect.width - recvRect.width).abs(), lessThan(2.0));
      },
    );
  });

  group('Sprint O Pillar 2 — Strict Personal | Shop Wallet Separation', () {
    testWidgets(
      'Single-person Verified Merchant without a 2nd Shop Vault sees NO switcher and NO Shop POS button in Personal Wallet',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          hasShopVault: false,
          isMerchantOrStaff: true,
          activeMemberRoles: const <String>['verified_merchant'],
        );

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('wallet_slot_switcher')), findsNothing);
        expect(find.byKey(const Key('wallet_open_shop_pos_btn')), findsNothing);
      },
    );

    testWidgets(
      'Owner with Shop Vault has NO POS in Personal Wallet; switching to Shop shows SunGold header + Open POS & Manage Shop strip',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          hasShopVault: true,
          isMerchantOrStaff: true,
          shopName: 'Mama Mboga',
          activeMemberRoles: const <String>['verified_merchant'],
        );

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();

        // Personal Wallet: switcher present, ZERO Shop POS button!
        expect(find.byKey(const Key('wallet_slot_switcher')), findsOneWidget);
        expect(find.byKey(const Key('wallet_open_shop_pos_btn')), findsNothing);

        // Switch to Shop Wallet -> SunGold header + Shop Management/POS strip!
        await tester.tap(find.byKey(const Key('wallet_slot_shop_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('wallet_active_shop_badge')),
          findsOneWidget,
        );
        expect(find.textContaining('SHOP WALLET'), findsOneWidget);
        expect(
          find.byKey(const Key('wallet_shop_management_strip')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('wallet_open_shop_pos_btn')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('wallet_manage_shop_btn')),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'Delegated CashierPos employee sees Personal | Shop switcher; Shop shows receive-only SunGold POS header (NO balance, NO Send) + Customer Display',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
          hasShopVault: false,
          isMerchantOrStaff: true,
          shopName: 'Rift Valley Roasters',
          activeMemberRoles: const <String>['cashier_pos'],
        );

        await tester.pumpWidget(SovereignCommunityApp(facade: facade));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();

        // Personal side: switcher present, NO Shop POS in Personal
        expect(find.byKey(const Key('wallet_slot_switcher')), findsOneWidget);
        expect(find.byKey(const Key('wallet_open_shop_pos_btn')), findsNothing);

        // Switch to Shop -> receive-only SunGold Cashier mode!
        await tester.tap(find.byKey(const Key('wallet_slot_shop_btn')));
        await tester.pumpAndSettle();

        expect(find.text('SHOP POS · Rift Valley Roasters'), findsOneWidget);
        expect(find.text('Receive-only cashier mode'), findsOneWidget);
        expect(find.byKey(const Key('wallet_tab_balance_ltr')), findsNothing);
        expect(find.byKey(const Key('wallet_action_send_btn')), findsNothing);
        expect(
          find.byKey(const Key('wallet_cashier_charge_btn')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('wallet_cashier_display_btn')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('wallet_delegated_cashier_card')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('wallet_recent_people_row')), findsNothing);

        // Tap Customer Display -> opens CustomerPosDisplayScreen cleanly
        await tester.tap(find.byKey(const Key('wallet_cashier_display_btn')));
        await tester.pumpAndSettle();
        expect(find.byType(CustomerPosDisplayScreen), findsOneWidget);
      },
    );
  });

  group('Sprint O Pillar 3 — Recent People Avatars Row & Q5 External Clarity', () {
    testWidgets(
      'WalletTabBody renders horizontal recent people avatars + `+` button; tapping a person opens Send directly at Step 2',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        String? tappedTarget;
        String? tappedName;

        const UserProfileModel naomi = UserProfileModel(
          pubkey: FakeAppRuntimeFacade.aminaPubkey,
          isShopProfile: false,
          displayName: 'Naomi Wanjiku',
          lud16: 'naomi@getkijiji.com',
          lud16State: Lud16States.activeSparkBound,
          about: 'Neighbor',
        );
        const UserProfileModel ownWithExternal = UserProfileModel(
          pubkey: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
          isShopProfile: false,
          displayName: 'Grace',
          lud16: 'grace@blink.sv',
          permanentLud16: 'grace@getkijiji.com',
          lud16State: Lud16States.activeByoOverride,
          about: 'Member',
        );
        const WalletActivityItem recentTx = WalletActivityItem(
          id: 'tx_naomi_recent',
          title: 'Paid Naomi',
          counterparty: 'Naomi Wanjiku',
          amountSats: 1200,
          timestampLabel: '2m ago',
          isIncoming: false,
          status: 'SETTLED',
          counterpartyAddress: 'naomi@getkijiji.com',
          counterpartyPubkey: FakeAppRuntimeFacade.aminaPubkey,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: WalletTabBody(
                snapshot: facade.loadHomeSnapshot(),
                language: AppLanguage.en,
                lockCode: null,
                facade: facade,
                personalProfile: ownWithExternal,
                activities: const <WalletActivityItem>[recentTx],
                knownProfiles: const <UserProfileModel>[naomi],
                walletContacts: facade.loadWalletContacts(),
                onGoToBackupKit: () {},
                onOpenReceive: () {},
                onOpenContacts: () {},
                onOpenProfiles: () {},
                onQuickPayPerson: ({
                  required String target,
                  required String displayName,
                  UserProfileModel? profile,
                }) {
                  tappedTarget = target;
                  tappedName = displayName;
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('wallet_recent_people_row')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('wallet_recent_person_0')), findsOneWidget);
        expect(find.text('Naomi'), findsOneWidget);
        expect(
          find.byKey(const Key('wallet_open_contacts_btn')),
          findsOneWidget,
        );

        // External override clarity copy (`Sprint O` Q5)
        expect(
          find.text(
            'Public profile & zaps go to grace@blink.sv — Receive here always adds sats to this Kijiji Wallet.',
          ),
          findsOneWidget,
        );

        await tester.tap(find.byKey(const Key('wallet_recent_person_0')));
        await tester.pump();
        expect(tappedTarget, equals('naomi@getkijiji.com'));
        expect(tappedName, equals('Naomi Wanjiku'));
      },
    );
  });

  group('Sprint O Pillar 4 — Simplified 1-Screen Instant Receive & Q5 Built-in Target', () {
    testWidgets(
      'Receive defaults to 1-screen Instant view targeting built-in Kijiji Wallet (even under ActiveByoOverride), with Other ways -> On-Chain / Spark',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _SprintOQuoteFacade facade = _SprintOQuoteFacade(
          quoteBuilder: (String target, int sats) => PaymentQuoteModel(
            rail: 'spark',
            amountSats: sats,
            estimatedFeeSats: 0,
            feeRatioBps: 0,
            dustExitWarning: false,
            maxFeeSatsDefault: 0,
            l1AddressChunks: const <String>[],
            availableBalanceSats: 50000,
            feeIsUpperBoundEstimate: false,
          ),
        );
        // Activate external BYO override on public profile while keeping permanent @getkijiji.com
        facade.setCustomByoLightningAddress(
          isShop: false,
          lud16: 'grace@blink.sv',
        );
        final UserProfileModel own = facade.loadOwnProfile(isShop: false);
        expect(own.lud16, equals('grace@blink.sv'));
        expect(own.lud16State, equals(Lud16States.activeByoOverride));
        final String? builtIn = resolveBuiltInKijijiWalletAddress(own);
        expect(builtIn, isNotNull);
        expect(builtIn, isNot(equals('grace@blink.sv')));

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: BitcoinAmountSheet(
                mode: BitcoinAmountSheetMode.receive,
                facade: facade,
                snapshot: facade.loadHomeSnapshot(),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // NO 3 top technical tabs!
        expect(
          find.byKey(const Key('receive_mode_lightning_btn')),
          findsNothing,
        );
        expect(find.byKey(const Key('receive_mode_onchain_btn')), findsNothing);
        expect(find.byKey(const Key('receive_mode_spark_btn')), findsNothing);

        // Instant pill + Q5 built-in Kijiji Wallet QR (NEVER grace@blink.sv!)
        expect(find.byKey(const Key('receive_instant_pill')), findsOneWidget);
        expect(find.text('Instant'), findsOneWidget);
        final QrCodeView qr = tester.widget<QrCodeView>(
          find.byType(QrCodeView),
        );
        expect(qr.data, equals('lightning:$builtIn'));
        expect(qr.data, isNot(contains('blink.sv')));
        expect(
          find.textContaining('Public profile & zaps go to grace@blink.sv'),
          findsOneWidget,
        );

        // Tap "Other ways to receive" -> opens clean 2-option On-Chain | Spark subview
        await tester.ensureVisible(
          find.byKey(const Key('receive_other_ways_btn')),
        );
        await tester.tap(find.byKey(const Key('receive_other_ways_btn')));
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('receive_other_ways_view')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('receive_back_to_instant_btn')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('receive_mode_onchain_btn')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('receive_mode_spark_btn')),
          findsOneWidget,
        );
        expect(facade.requestedReceiveRails, contains('bitcoin_l1'));

        await tester.tap(find.byKey(const Key('receive_mode_spark_btn')));
        await tester.pumpAndSettle();
        expect(facade.requestedReceiveRails, contains('spark'));

        // Back to Instant returns cleanly
        await tester.tap(find.byKey(const Key('receive_back_to_instant_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('receive_static_ln_view')), findsOneWidget);
      },
    );
  });

  group('Sprint O Pillar 5 — 2-Step Send, Pure-Dart lnurl1... Recognition & Jargon-Free Fees', () {
    test('Pure-Dart encodeLnurlBech32 / decodeLnurlBech32ToHttpsUrl / extractLud16FromLnurlTarget round-trip & SSRF fail-closed', () {
      const String url = 'https://getkijiji.com/.well-known/lnurlp/amina';
      final String lnurl = encodeLnurlBech32(url);
      expect(lnurl.startsWith('lnurl1'), isTrue);
      expect(decodeLnurlBech32ToHttpsUrl(lnurl), equals(url));
      expect(
        extractLud16FromLnurlTarget(lnurl),
        equals('amina@getkijiji.com'),
      );
      expect(
        extractLud16FromLnurlTarget('lightning:$lnurl'),
        equals('amina@getkijiji.com'),
      );
      expect(
        extractLud16FromLnurlTarget(url),
        equals('amina@getkijiji.com'),
      );
      // Fail-closed on plaintext http, private/loopback host, and corrupted checksum
      expect(
        decodeLnurlBech32ToHttpsUrl(
          encodeLnurlBech32('http://getkijiji.com/.well-known/lnurlp/amina'),
        ),
        isNull,
      );
      expect(
        decodeLnurlBech32ToHttpsUrl(
          encodeLnurlBech32('https://127.0.0.1/.well-known/lnurlp/amina'),
        ),
        isNull,
      );
      final String corrupted =
          '${lnurl.substring(0, lnurl.length - 1)}${lnurl.endsWith('q') ? 'p' : 'q'}';
      expect(decodeLnurlBech32ToHttpsUrl(corrupted), isNull);
    });

    testWidgets(
      'Send opens at Step 1 with community members + clipboard suggestion; pasting lnurl1... matches member profile, prefills fixedAmountSats, & renders jargon-free fees',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final _SprintOQuoteFacade facade = _SprintOQuoteFacade(
          quoteBuilder: (String target, int sats) {
            if (target.startsWith('bc1')) {
              return PaymentQuoteModel(
                rail: 'onchain_l1',
                amountSats: sats,
                estimatedFeeSats: 400,
                feeRatioBps: 400,
                dustExitWarning: false,
                maxFeeSatsDefault: 600,
                l1AddressChunks: const <String>['bc1q', 'w508', 'd6qe'],
                availableBalanceSats: 50000,
                feeIsUpperBoundEstimate: true,
              );
            }
            if (target.contains('blink.sv')) {
              return PaymentQuoteModel(
                rail: 'lightning',
                amountSats: sats,
                estimatedFeeSats: 3,
                feeRatioBps: 3,
                dustExitWarning: false,
                maxFeeSatsDefault: 10,
                l1AddressChunks: const <String>[],
                availableBalanceSats: 50000,
                feeIsUpperBoundEstimate: true,
              );
            }
            return PaymentQuoteModel(
              rail: 'spark',
              amountSats: sats,
              estimatedFeeSats: 0,
              feeRatioBps: 0,
              dustExitWarning: false,
              maxFeeSatsDefault: 0,
              l1AddressChunks: const <String>[],
              availableBalanceSats: 50000,
              feeIsUpperBoundEstimate: false,
            );
          },
        );
        // Find a known community peer with an active @getkijiji.com lud16
        final UserProfileModel peer = facade.loadKnownProfiles().firstWhere(
              (UserProfileModel p) =>
                  p.pubkey != facade.loadOwnProfile(isShop: false).pubkey &&
                  (p.lud16 ?? '').contains('@'),
            );
        final String peerLud16 = peer.lud16!.trim().toLowerCase();
        final List<String> parts = peerLud16.split('@');
        final String peerLnurl = encodeLnurlBech32(
          'https://${parts[1]}/.well-known/lnurlp/${parts[0]}',
        );

        facade.lnurlPayPreviewOverride = (String target) async =>
            LnurlPayPreviewResult(
              success: true,
              canonicalLud16: peerLud16,
              minSendableSats: 2500,
              maxSendableSats: 2500,
              fixedAmountSats: 2500,
            );

        // Mock platform clipboard cleanly for headless VM test (`Clipboard.getData` -> peerLnurl)
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform, (
          MethodCall call,
        ) async {
          if (call.method == 'Clipboard.getData') {
            return <String, dynamic>{'text': peerLnurl};
          }
          return null;
        });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(SystemChannels.platform, null);
        });

        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: BitcoinAmountSheet(
                mode: BitcoinAmountSheetMode.send,
                facade: facade,
                snapshot: facade.loadHomeSnapshot(),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Step 1: "Who are you paying?" + unified directory + automatic Clipboard Suggestion Card!
        expect(
          find.byKey(const Key('send_step1_recipient_picker')),
          findsOneWidget,
        );
        expect(find.text('Who are you paying?'), findsOneWidget);
        expect(
          find.byKey(const Key('send_step1_directory_list')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('send_add_external_contact_btn')),
          findsOneWidget,
        );
        expect(
          find.byKey(const Key('send_clipboard_suggestion_card')),
          findsOneWidget,
        );

        // Tap Clipboard Suggestion -> advances to Step 2, matches peer's display name,
        // pre-fills fixedAmountSats (2500 sats), & displays jargon-free "Instant · Free (0 sats)"!
        await tester.tap(
          find.byKey(const Key('send_clipboard_suggestion_card')),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('send_step2_amount_flow')), findsOneWidget);
        expect(
          find.byKey(const Key('send_step2_recipient_chip')),
          findsOneWidget,
        );
        expect(find.text(peer.displayName), findsOneWidget);
        expect(find.text('Instant · Free (0 sats)'), findsOneWidget);

        // Tap Change -> returns cleanly to Step 1!
        await tester.tap(find.byKey(const Key('send_change_recipient_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('send_step1_recipient_picker')),
          findsOneWidget,
        );

        // Enter external Lightning address (3 sats fee) -> jargon-free "Instant · Fee ~3 sats"
        await tester.enterText(
          find.byKey(const Key('amount_sheet_recipient_input')),
          'alice@blink.sv',
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('send_step1_continue_btn')));
        await tester.pumpAndSettle();
        expect(find.text('Instant · Fee ~3 sats'), findsOneWidget);

        // Test Bitcoin L1 on-chain fee -> jargon-free "Bitcoin network · Fee ~400 sats"
        await tester.tap(find.byKey(const Key('send_change_recipient_btn')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('amount_sheet_recipient_input')),
          'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('send_step1_continue_btn')));
        await tester.pumpAndSettle();
        expect(find.text('Bitcoin network · Fee ~400 sats'), findsOneWidget);
      },
    );
  });

  group('Sprint O Pillar 6 — 4-Locale Localization Coverage', () {
    test('All 29 Sprint O AppStrings keys exist across en/fr/sw/ur', () {
      const List<String> keys = <String>[
        'wallet_balance_unit_toggle_tooltip',
        'wallet_action_pay',
        'wallet_cashier_mode_subtitle',
        'wallet_cashier_charge_cta',
        'wallet_cashier_display_cta',
        'wallet_cashier_card_title',
        'wallet_cashier_card_body',
        'wallet_open_pos_cta',
        'wallet_manage_shop_cta',
        'wallet_recent_add_contact',
        'wallet_external_lud16_note_v2',
        'receive_instant_label',
        'receive_other_ways_btn',
        'receive_back_to_instant',
        'receive_other_onchain_label',
        'receive_other_spark_label',
        'receive_setup_address_hint',
        'receive_setup_kijiji_address_cta',
        'send_step1_title',
        'send_step1_search_hint',
        'send_step1_clipboard_title',
        'send_step1_continue_btn',
        'send_step1_add_external',
        'send_step1_no_matches',
        'send_step2_change_recipient',
        'pos_delegation_unbound_error',
        'fee_instant_free',
        'fee_instant_with_fee',
        'fee_onchain_with_fee',
      ];
      for (final String key in keys) {
        for (final AppLanguage lang in AppLanguage.values) {
          final String val = AppStrings.t(lang, key);
          expect(val, isNot(equals(key)), reason: 'Missing $lang/$key');
          expect(val.trim(), isNotEmpty);
        }
      }
    });
  });

  group('Sprint O Round-2 Security, Concurrency & A11y Hardening', () {
    testWidgets(
      'SEC-SO-01 & LOW-SO-02: Custom-path LNURL spoofed canonicalLud16 never binds neighbor profile, and clipboard nsec1 never crosses classifyPaymentTarget',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // Mock clipboard with a Nostr secret key (`LOW-SO-02`)
        const String fakeSecret =
            'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5';
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform,
                (MethodCall call) async {
          if (call.method == 'Clipboard.getData') {
            return <String, dynamic>{'text': fakeSecret};
          }
          return null;
        });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(SystemChannels.platform, null);
        });

        final _SprintOQuoteFacade facade = _SprintOQuoteFacade(
          quoteBuilder: (String target, int sats) => PaymentQuoteModel(
            rail: 'lightning',
            amountSats: sats,
            estimatedFeeSats: 2,
            feeRatioBps: 2,
            dustExitWarning: false,
            maxFeeSatsDefault: 10,
            l1AddressChunks: const <String>[],
            availableBalanceSats: 50000,
            feeIsUpperBoundEstimate: false,
          ),
        );
        // Custom-path LNURL server trying to spoof Mama Grace's verified lud16!
        final String evilCustomPathLnurl =
            encodeLnurlBech32('https://evil-pos.org/pay/order-99');
        facade.lnurlPreviewOverride = (String target) async =>
            const LnurlPayPreviewResult(
              success: true,
              canonicalLud16: 'grace@getkijiji.com',
              minSendableSats: 500,
              maxSendableSats: 500,
              fixedAmountSats: 500,
            );

        // 1. Opening Step 1 with `nsec1...` in clipboard must NOT send secret to classifyPaymentTarget!
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: BitcoinAmountSheet(
                mode: BitcoinAmountSheetMode.send,
                facade: facade,
                snapshot: facade.loadHomeSnapshot(),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          facade.classifiedTargets.where((String t) => t.startsWith('nsec1')),
          isEmpty,
        );
        expect(find.byKey(const Key('send_clipboard_suggestion_card')), findsNothing);

        // 2. Entering custom-path evil LNURL must NEVER display Mama Grace's profile/name!
        await tester.enterText(
          find.byKey(const Key('amount_sheet_recipient_input')),
          evilCustomPathLnurl,
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('send_step1_continue_btn')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('send_step2_recipient_chip')), findsOneWidget);
        expect(find.textContaining('Mama Grace'), findsNothing);
        // Fixed amount from LNURL preview still pre-fills cleanly (500 sats = 50 KES)
        expect(
          find.textContaining('500 sats'),
          findsAtLeastNWidgets(1),
        );
      },
    );

    testWidgets(
      'CR-SO-B1: Stale in-flight resolveLnurlPayPreview completing after switching to non-LNURL target never overwrites recipient or amount',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final Completer<LnurlPayPreviewResult> staleCompleter =
            Completer<LnurlPayPreviewResult>();
        final _SprintOQuoteFacade facade = _SprintOQuoteFacade(
          quoteBuilder: (String target, int sats) => PaymentQuoteModel(
            rail: target.startsWith('bc1') ? 'onchain_l1' : 'lightning',
            amountSats: sats,
            estimatedFeeSats: target.startsWith('bc1') ? 400 : 1,
            feeRatioBps: 400,
            dustExitWarning: false,
            maxFeeSatsDefault: 600,
            l1AddressChunks: const <String>['bc1q', 'w508', 'd6qe'],
            availableBalanceSats: 50000,
            feeIsUpperBoundEstimate: true,
          ),
        );
        facade.lnurlPreviewOverride = (String target) => staleCompleter.future;

        final String slowLnurl =
            encodeLnurlBech32('https://getkijiji.com/.well-known/lnurlp/grace');
        await tester.pumpWidget(
          MaterialApp(
            theme: buildKijijiTheme(),
            home: Scaffold(
              body: BitcoinAmountSheet(
                mode: BitcoinAmountSheetMode.send,
                facade: facade,
                snapshot: facade.loadHomeSnapshot(),
                recipientTarget: slowLnurl,
              ),
            ),
          ),
        );
        await tester.pump();

        // Tap Change -> recipient input clears cleanly (`CR-SO-NB1`) -> switch to non-LNURL bc1 address
        await tester.tap(find.byKey(const Key('send_change_recipient_btn')));
        await tester.pumpAndSettle();
        final TextField field = tester.widget<TextField>(
          find.byKey(const Key('amount_sheet_recipient_input')),
        );
        expect(field.controller?.text, isEmpty);

        const String onChainTarget = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
        await tester.enterText(
          find.byKey(const Key('amount_sheet_recipient_input')),
          onChainTarget,
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('send_step1_continue_btn')));
        await tester.pumpAndSettle();

        // Now complete the stale LNURL preview -> MUST be ignored completely!
        staleCompleter.complete(
          const LnurlPayPreviewResult(
            success: true,
            canonicalLud16: 'grace@getkijiji.com',
            minSendableSats: 9999,
            maxSendableSats: 9999,
            fixedAmountSats: 9999,
          ),
        );
        await tester.pumpAndSettle();

        expect(find.textContaining('Mama Grace'), findsNothing);
        expect(find.textContaining('9,999'), findsNothing);
        final Text display = tester.widget<Text>(
          find.byKey(const Key('amount_sheet_primary_display')),
        );
        expect(display.data, equals('0 KES'));
      },
    );

    testWidgets(
      'CR-SO-B2: Delegated Cashier POS fails closed when unbound (never merchant_owner/own pubkey) and routes paired merchant shopPubkey + cashier_pos role',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        // 1. Unbound delegated cashier -> MUST fail closed and NEVER call createMerchantPosInvoice!
        final _SprintOQuoteFacade unboundCashier = _SprintOQuoteFacade(
          hasShopVault: false,
          quoteBuilder: (String target, int sats) => PaymentQuoteModel(
            rail: 'spark',
            amountSats: sats,
            estimatedFeeSats: 0,
            feeRatioBps: 0,
            dustExitWarning: false,
            maxFeeSatsDefault: 0,
            l1AddressChunks: const <String>[],
            availableBalanceSats: 50000,
            feeIsUpperBoundEstimate: false,
          ),
        );
        unboundCashier.setActiveMemberRolesForTest(const <String>['cashier_pos']);

        await tester.pumpWidget(SovereignCommunityApp(facade: unboundCashier));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('dock_tab_wallet')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('wallet_slot_shop_btn')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('wallet_cashier_charge_btn')));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('keypad_digit_5')));
        await tester.tap(find.byKey(const Key('keypad_digit_0')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
        await tester.pumpAndSettle();

        expect(unboundCashier.posInvoiceCalls, isEmpty);
        expect(
          find.textContaining('No active shop delegation'),
          findsOneWidget,
        );

        // 2. Properly paired delegated cashier -> routes strictly to merchant shopPubkey with actorRole: 'cashier_pos'
        const String merchantShopPk =
            'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        final String cashierOwnPk =
            unboundCashier.loadOwnProfile(isShop: false).pubkey;
        expect(merchantShopPk, isNot(equals(cashierOwnPk)));
        final StaffPairingResult issued = unboundCashier.issueStaffPairing(
          shopPubkey: merchantShopPk,
          role: 'cashier_pos',
        );
        expect(issued.success, isTrue);
        final StaffPairingResult claimed = unboundCashier.claimStaffPairing(
          pairingCode: issued.pairingCode!,
          staffPubkey: cashierOwnPk,
          displayName: 'Front Counter',
        );
        expect(claimed.success, isTrue);

        // Close sheet & reopen via wallet_cashier_charge_btn so fresh binding resolves
        await tester.tap(find.byKey(const Key('amount_sheet_close_btn')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('wallet_cashier_charge_btn')));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('keypad_digit_5')));
        await tester.tap(find.byKey(const Key('keypad_digit_0')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('amount_sheet_primary_cta')));
        await tester.pumpAndSettle();

        expect(unboundCashier.posInvoiceCalls.length, equals(1));
        expect(
          unboundCashier.posInvoiceCalls.single.actorRole,
          equals('cashier_pos'),
        );
        expect(
          unboundCashier.posInvoiceCalls.single.shopPubkey,
          equals(merchantShopPk),
        );
        expect(
          unboundCashier.posInvoiceCalls.single.staffPubkey,
          equals(cashierOwnPk),
        );
      },
    );

    testWidgets(
      'Design Blockers #2 & #3: 2.0x textScale on wallet_recent_people_row + 320x640 localized Send/Pay/Receive >= 44dp across all 4 locales',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(320, 640);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final FakeAppRuntimeFacade facade = FakeAppRuntimeFacade(
          walletBackupState: WalletBackupState.active,
        );
        // 1. Verify WalletTabBody + wallet_recent_people_row at 2.0x textScale across all 4 locales (en/fr/sw/ur)
        for (final AppLanguage lang in AppLanguage.values) {
          await tester.pumpWidget(
            MediaQuery(
              data: const MediaQueryData(
                size: Size(320, 640),
                textScaler: TextScaler.linear(2.0),
              ),
              child: MaterialApp(
                theme: buildKijijiTheme(),
                home: Directionality(
                  textDirection: lang == AppLanguage.ur
                      ? TextDirection.rtl
                      : TextDirection.ltr,
                  child: Scaffold(
                    body: WalletTabBody(
                      snapshot: facade.loadHomeSnapshot(),
                      language: lang,
                      lockCode: null,
                      facade: facade,
                      activities: facade.loadWalletActivities(),
                      knownProfiles: facade.loadKnownProfiles(),
                      walletContacts: facade.loadWalletContacts(),
                      onGoToBackupKit: () {},
                      onOpenReceive: () {},
                      onOpenContacts: () {},
                    ),
                  ),
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(
            find.byKey(const Key('wallet_recent_people_row')),
            findsOneWidget,
          );
          expect(
            tester.takeException(),
            isNull,
            reason: 'WalletTabBody overflow at 320x640 @ 2.0x in $lang',
          );
        }

        // 2. Verify full Wallet header (localized Send/Pay/Receive + Personal/Shop) at 320x640 across all 4 locales
        for (final AppLanguage lang in AppLanguage.values) {
          await tester.pumpWidget(
            SovereignCommunityApp(
              key: ValueKey<AppLanguage>(lang),
              facade: facade,
              initialLanguage: lang,
            ),
          );
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(const Key('dock_tab_wallet')));
          await tester.pumpAndSettle();

          expect(
            tester.takeException(),
            isNull,
            reason: 'Wallet header overflow at 320x640 in $lang',
          );
          for (final Key k in const <Key>[
            Key('wallet_action_send_btn'),
            Key('wallet_action_qr_btn'),
            Key('wallet_action_receive_btn'),
          ]) {
            final Size sz = tester.getSize(find.byKey(k));
            expect(
              sz.height,
              greaterThanOrEqualTo(44.0),
              reason: '$k height < 44dp in $lang',
            );
          }
        }
      },
    );
  });
}
