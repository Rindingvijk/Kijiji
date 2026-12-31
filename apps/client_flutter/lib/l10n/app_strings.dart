/// Tier-3 Localization Catalog (`en` / `fr` / `sw` / `ur` Urdu RTL — `PHASE_1_UX_AND_FLOWS.md` §4).

import 'package:flutter/widgets.dart';

enum AppLanguage { en, fr, sw, ur }

extension AppLanguageMeta on AppLanguage {
  String get code => name;

  bool get isRtl => this == AppLanguage.ur;

  TextDirection get textDirection =>
      isRtl ? TextDirection.rtl : TextDirection.ltr;

  Locale get locale => Locale(code);
}

class AppStrings {
  const AppStrings._();

  static const Map<String, Map<AppLanguage, String>> _strings =
      <String, Map<AppLanguage, String>>{
    'home': <AppLanguage, String>{
      AppLanguage.en: 'Home',
      AppLanguage.fr: 'Accueil',
      AppLanguage.sw: 'Nyumbani',
      AppLanguage.ur: 'ہوم',
    },
    'market': <AppLanguage, String>{
      AppLanguage.en: 'Market',
      AppLanguage.fr: 'Marché',
      AppLanguage.sw: 'Soko',
      AppLanguage.ur: 'مارکیٹ',
    },
    'classroom': <AppLanguage, String>{
      AppLanguage.en: 'Classroom',
      AppLanguage.fr: 'Classe',
      AppLanguage.sw: 'Darasa',
      AppLanguage.ur: 'کلاس روم',
    },
    'townsquare': <AppLanguage, String>{
      AppLanguage.en: 'Townsquare',
      AppLanguage.fr: 'Place',
      AppLanguage.sw: 'Uwanja',
      AppLanguage.ur: 'ٹاؤن اسکوائر',
    },
    'workshop': <AppLanguage, String>{
      AppLanguage.en: 'Workshop',
      AppLanguage.fr: 'Atelier',
      AppLanguage.sw: 'Warsha',
      AppLanguage.ur: 'ورکشاپ',
    },
    'wallet': <AppLanguage, String>{
      AppLanguage.en: 'Wallet',
      AppLanguage.fr: 'Portefeuille',
      AppLanguage.sw: 'Pochi',
      AppLanguage.ur: 'والٹ',
    },
    'settings': <AppLanguage, String>{
      AppLanguage.en: 'Settings',
      AppLanguage.fr: 'Paramètres',
      AppLanguage.sw: 'Mipangilio',
      AppLanguage.ur: 'ترتیبات',
    },
    'notifications': <AppLanguage, String>{
      AppLanguage.en: 'Notifications',
      AppLanguage.fr: 'Notifications',
      AppLanguage.sw: 'Arifa',
      AppLanguage.ur: 'اطلاعات',
    },
    'wallet_locked': <AppLanguage, String>{
      AppLanguage.en: 'Wallet Locked (Backup Required)',
      AppLanguage.fr: 'Portefeuille verrouillé (Sauvegarde requise)',
      AppLanguage.sw: 'Pochi Imefungwa (Hifadhi Inahitajika)',
      AppLanguage.ur: 'والٹ مقفل ہے (بیک اپ ضروری ہے)',
    },
    'international_banner': <AppLanguage, String>{
      AppLanguage.en: 'International · Public Worldwide',
      AppLanguage.fr: 'International · Public mondial',
      AppLanguage.sw: 'Kimataifa · Hadharani Duniani',
      AppLanguage.ur: 'بین الاقوامی · دنیا بھر میں عوامی',
    },
    'sats_only_24h': <AppLanguage, String>{
      AppLanguage.en: 'Fiat rate > 24h old · Sats-Only safety mode active',
      AppLanguage.fr: 'Taux fiat > 24h · Mode Sats uniquement actif',
      AppLanguage.sw: 'Bei ya sarafu > saa 24 · Hali ya Sats pekee',
      AppLanguage.ur: 'ریٹ 24 گھنٹے سے پرانا ہے · صرف سیٹس موڈ فعال',
    },
    'save': <AppLanguage, String>{
      AppLanguage.en: 'Save',
      AppLanguage.fr: 'Enregistrer',
      AppLanguage.sw: 'Hifadhi',
      AppLanguage.ur: 'محفوظ کریں',
    },
    'cancel': <AppLanguage, String>{
      AppLanguage.en: 'Cancel',
      AppLanguage.fr: 'Annuler',
      AppLanguage.sw: 'Ghairi',
      AppLanguage.ur: 'منسوخ کریں',
    },
    'send': <AppLanguage, String>{
      AppLanguage.en: 'Send',
      AppLanguage.fr: 'Envoyer',
      AppLanguage.sw: 'Tuma',
      AppLanguage.ur: 'بھیجیں',
    },
    'receive': <AppLanguage, String>{
      AppLanguage.en: 'Receive',
      AppLanguage.fr: 'Recevoir',
      AppLanguage.sw: 'Pokea',
      AppLanguage.ur: 'وصول کریں',
    },
    'refresh': <AppLanguage, String>{
      AppLanguage.en: 'Refresh',
      AppLanguage.fr: 'Actualiser',
      AppLanguage.sw: 'Onyesha upya',
      AppLanguage.ur: 'تازہ کریں',
    },
    'back': <AppLanguage, String>{
      AppLanguage.en: 'Back',
      AppLanguage.fr: 'Retour',
      AppLanguage.sw: 'Rudi',
      AppLanguage.ur: 'واپس',
    },
    'close': <AppLanguage, String>{
      AppLanguage.en: 'Close',
      AppLanguage.fr: 'Fermer',
      AppLanguage.sw: 'Funga',
      AppLanguage.ur: 'بند کریں',
    },
    'confirm': <AppLanguage, String>{
      AppLanguage.en: 'Confirm',
      AppLanguage.fr: 'Confirmer',
      AppLanguage.sw: 'Thibitisha',
      AppLanguage.ur: 'تصدیق کریں',
    },
    'copy': <AppLanguage, String>{
      AppLanguage.en: 'Copy',
      AppLanguage.fr: 'Copier',
      AppLanguage.sw: 'Nakili',
      AppLanguage.ur: 'کاپی کریں',
    },
    'open': <AppLanguage, String>{
      AppLanguage.en: 'Open',
      AppLanguage.fr: 'Ouvrir',
      AppLanguage.sw: 'Fungua',
      AppLanguage.ur: 'کھولیں',
    },
    'done': <AppLanguage, String>{
      AppLanguage.en: 'Done',
      AppLanguage.fr: 'Terminé',
      AppLanguage.sw: 'Imekamilika',
      AppLanguage.ur: 'مکمل',
    },
    'retry': <AppLanguage, String>{
      AppLanguage.en: 'Retry',
      AppLanguage.fr: 'Réessayer',
      AppLanguage.sw: 'Jaribu tena',
      AppLanguage.ur: 'دوبارہ کوشش کریں',
    },
    'search': <AppLanguage, String>{
      AppLanguage.en: 'Search',
      AppLanguage.fr: 'Rechercher',
      AppLanguage.sw: 'Tafuta',
      AppLanguage.ur: 'تلاش کریں',
    },
    'explore_townsquare': <AppLanguage, String>{
      AppLanguage.en: 'Explore Townsquare',
      AppLanguage.fr: 'Explorer la Place',
      AppLanguage.sw: 'Gundua Uwanja',
      AppLanguage.ur: 'ٹاؤن اسکوائر دیکھیں',
    },
    'communities': <AppLanguage, String>{
      AppLanguage.en: 'Communities',
      AppLanguage.fr: 'Communautés',
      AppLanguage.sw: 'Jamii',
      AppLanguage.ur: 'کمیونٹیز',
    },
    'connections': <AppLanguage, String>{
      AppLanguage.en: 'Connections',
      AppLanguage.fr: 'Connexions',
      AppLanguage.sw: 'Miunganisho',
      AppLanguage.ur: 'کنکشنز',
    },
    'profile': <AppLanguage, String>{
      AppLanguage.en: 'Profile',
      AppLanguage.fr: 'Profil',
      AppLanguage.sw: 'Wasifu',
      AppLanguage.ur: 'پروفائل',
    },
    'privacy': <AppLanguage, String>{
      AppLanguage.en: 'Privacy & Safety',
      AppLanguage.fr: 'Confidentialité et sécurité',
      AppLanguage.sw: 'Faragha na Usalama',
      AppLanguage.ur: 'رازداری اور حفاظت',
    },
    'app_about': <AppLanguage, String>{
      AppLanguage.en: 'App & About',
      AppLanguage.fr: 'Application et à propos',
      AppLanguage.sw: 'Programu na Kuhusu',
      AppLanguage.ur: 'ایپ اور تعارف',
    },
    'language': <AppLanguage, String>{
      AppLanguage.en: 'Language',
      AppLanguage.fr: 'Langue',
      AppLanguage.sw: 'Lugha',
      AppLanguage.ur: 'زبان',
    },
    'wallet_contacts': <AppLanguage, String>{
      AppLanguage.en: 'Contacts',
      AppLanguage.fr: 'Contacts',
      AppLanguage.sw: 'Anwani',
      AppLanguage.ur: 'رابطے',
    },
    'shop_pos': <AppLanguage, String>{
      AppLanguage.en: 'Shop POS',
      AppLanguage.fr: 'Caisse Boutique',
      AppLanguage.sw: 'POS ya Duka',
      AppLanguage.ur: 'دکان پی او ایس',
    },
    'merchants': <AppLanguage, String>{
      AppLanguage.en: 'Merchants',
      AppLanguage.fr: 'Commerçants',
      AppLanguage.sw: 'Wafanyabiashara',
      AppLanguage.ur: 'تاجر',
    },
    'products': <AppLanguage, String>{
      AppLanguage.en: 'Products',
      AppLanguage.fr: 'Produits',
      AppLanguage.sw: 'Bidhaa',
      AppLanguage.ur: 'مصنوعات',
    },
    'courses': <AppLanguage, String>{
      AppLanguage.en: 'Courses',
      AppLanguage.fr: 'Cours',
      AppLanguage.sw: 'Kozi',
      AppLanguage.ur: 'کورسز',
    },
    'my_certificates': <AppLanguage, String>{
      AppLanguage.en: 'My Certificates',
      AppLanguage.fr: 'Mes certificats',
      AppLanguage.sw: 'Vyeti Vyangu',
      AppLanguage.ur: 'میرے سرٹیفکیٹس',
    },
    'all_caught_up': <AppLanguage, String>{
      AppLanguage.en: 'All caught up',
      AppLanguage.fr: 'Tout est à jour',
      AppLanguage.sw: 'Umekamilisha yote',
      AppLanguage.ur: 'سب کچھ مکمل ہے',
    },
    'preview_wallet_badge': <AppLanguage, String>{
      AppLanguage.en: 'Preview Wallet (Offline)',
      AppLanguage.fr: 'Portefeuille aperçu (Hors ligne)',
      AppLanguage.sw: 'Pochi ya Onyesho (Nje ya Mtandao)',
      AppLanguage.ur: 'پیش نظارہ والٹ (آف لائن)',
    },
    'preview_wallet_badge_semantics': <AppLanguage, String>{
      AppLanguage.en: 'Wallet network: Preview Wallet offline mode',
      AppLanguage.fr: 'Réseau du portefeuille : mode aperçu hors ligne',
      AppLanguage.sw: 'Mtandao wa pochi: hali ya onyesho nje ya mtandao',
      AppLanguage.ur: 'والٹ نیٹ ورک: پیش نظارہ آف لائن موڈ',
    },
    'testnet_wallet_badge': <AppLanguage, String>{
      AppLanguage.en: 'Spark Regtest — Test Sats (No Value)',
      AppLanguage.fr: 'Spark Regtest — Sats de test (Sans valeur)',
      AppLanguage.sw: 'Spark Regtest — Sats za Majaribio (Bila Thamani)',
      AppLanguage.ur: 'اسپارک ریگ ٹیسٹ — ٹیسٹ سیٹس (بے قدر)',
    },
    'testnet_wallet_badge_semantics': <AppLanguage, String>{
      AppLanguage.en: 'Wallet network: Spark Regtest test sats, no monetary value',
      AppLanguage.fr: 'Réseau du portefeuille : Spark Regtest, sats de test sans valeur monétaire',
      AppLanguage.sw: 'Mtandao wa pochi: Spark Regtest, sats za majaribio bila thamani ya kifedha',
      AppLanguage.ur: 'والٹ نیٹ ورک: اسپارک ریگ ٹیسٹ، ٹیسٹ سیٹس جن کی کوئی مالی قدر نہیں',
    },
    'mainnet_wallet_badge': <AppLanguage, String>{
      AppLanguage.en: 'Bitcoin Mainnet',
      AppLanguage.fr: 'Bitcoin Mainnet',
      AppLanguage.sw: 'Bitcoin Mainnet',
      AppLanguage.ur: 'بٹ کوائن مین نیٹ',
    },
    'mainnet_wallet_badge_semantics': <AppLanguage, String>{
      AppLanguage.en: 'Wallet network: Bitcoin Mainnet',
      AppLanguage.fr: 'Réseau du portefeuille : Bitcoin Mainnet',
      AppLanguage.sw: 'Mtandao wa pochi: Bitcoin Mainnet',
      AppLanguage.ur: 'والٹ نیٹ ورک: بٹ کوائن مین نیٹ',
    },
    'wallet_outage_title': <AppLanguage, String>{
      AppLanguage.en: 'Wallet network unreachable',
      AppLanguage.fr: 'Réseau du portefeuille inaccessible',
      AppLanguage.sw: 'Mtandao wa pochi haupatikani',
      AppLanguage.ur: 'والٹ نیٹ ورک تک رسائی نہیں',
    },
    'wallet_outage_body': <AppLanguage, String>{
      AppLanguage.en:
          'Balances and sends are paused until connection returns. Your recovery words and funds remain safe.',
      AppLanguage.fr:
          'Les soldes et envois sont en pause jusqu’au retour de la connexion. Vos mots de récupération et vos fonds restent en sécurité.',
      AppLanguage.sw:
          'Salio na utumaji vimesitishwa hadi muunganisho urejee. Maneno yako ya urejeshaji na fedha zako ziko salama.',
      AppLanguage.ur:
          'کنکشن بحال ہونے تک بیلنس اور ادائیگیاں عارضی طور پر رکی ہوئی ہیں۔ آپ کے ریکوری الفاظ اور فنڈز محفوظ ہیں۔',
    },
    'retrying': <AppLanguage, String>{
      AppLanguage.en: 'Retrying…',
      AppLanguage.fr: 'Nouvelle tentative…',
      AppLanguage.sw: 'Inajaribu tena…',
      AppLanguage.ur: 'دوبارہ کوشش جاری…',
    },
    'balance_paused': <AppLanguage, String>{
      AppLanguage.en: 'Balance paused',
      AppLanguage.fr: 'Solde en pause',
      AppLanguage.sw: 'Salio limesitishwa',
      AppLanguage.ur: 'بیلنس عارضی طور پر رکا ہوا ہے',
    },
    'dismiss_notice': <AppLanguage, String>{
      AppLanguage.en: 'Dismiss notice',
      AppLanguage.fr: "Fermer l'avis",
      AppLanguage.sw: 'Funga taarifa',
      AppLanguage.ur: 'اطلاع بند کریں',
    },
    'estimating_network_fee': <AppLanguage, String>{
      AppLanguage.en: 'Estimating network fee…',
      AppLanguage.fr: 'Estimation des frais réseau…',
      AppLanguage.sw: 'Inakadiria ada ya mtandao…',
      AppLanguage.ur: 'نیٹ ورک فیس کا تخمینہ لگایا جا رہا ہے…',
    },
    'fee_rail_spark': <AppLanguage, String>{
      AppLanguage.en: 'Spark',
      AppLanguage.fr: 'Spark',
      AppLanguage.sw: 'Spark',
      AppLanguage.ur: 'اسپارک',
    },
    'fee_rail_lightning': <AppLanguage, String>{
      AppLanguage.en: 'Lightning',
      AppLanguage.fr: 'Lightning',
      AppLanguage.sw: 'Lightning',
      AppLanguage.ur: 'لائٹننگ',
    },
    'fee_rail_onchain': <AppLanguage, String>{
      AppLanguage.en: 'On-Chain Bitcoin',
      AppLanguage.fr: 'Bitcoin On-Chain',
      AppLanguage.sw: 'Bitcoin On-Chain',
      AppLanguage.ur: 'آن چین بٹ کوائن',
    },
    'receive_rail_onchain': <AppLanguage, String>{
      AppLanguage.en: 'On-Chain',
      AppLanguage.fr: 'On-Chain',
      AppLanguage.sw: 'On-Chain',
      AppLanguage.ur: 'آن چین',
    },
    'receive_spark_title': <AppLanguage, String>{
      AppLanguage.en: 'Spark Address',
      AppLanguage.fr: 'Adresse Spark',
      AppLanguage.sw: 'Anwani ya Spark',
      AppLanguage.ur: 'اسپارک پتہ',
    },
    'receive_spark_fee_note': <AppLanguage, String>{
      AppLanguage.en: 'Instant · 0 sats fee between Spark & Kijiji wallets.',
      AppLanguage.fr:
          'Instantané · 0 sat de frais entre portefeuilles Spark et Kijiji.',
      AppLanguage.sw:
          'Papo hapo · ada ya sats 0 kati ya pochi za Spark na Kijiji.',
      AppLanguage.ur:
          'فوری · اسپارک اور کیجیجی والٹس کے درمیان 0 سیٹس فیس۔',
    },
    'copy_spark_address': <AppLanguage, String>{
      AppLanguage.en: 'Copy Spark Address',
      AppLanguage.fr: 'Copier l’adresse Spark',
      AppLanguage.sw: 'Nakili Anwani ya Spark',
      AppLanguage.ur: 'اسپارک پتہ کاپی کریں',
    },
    'spark_address_copied': <AppLanguage, String>{
      AppLanguage.en: 'Spark Address Copied',
      AppLanguage.fr: 'Adresse Spark copiée',
      AppLanguage.sw: 'Anwani ya Spark Imenakiliwa',
      AppLanguage.ur: 'اسپارک پتہ کاپی ہو گیا',
    },
    'receive_spark_unavailable': <AppLanguage, String>{
      AppLanguage.en:
          'Spark receive address unavailable until live wallet connects.',
      AppLanguage.fr:
          'Adresse Spark indisponible tant que le portefeuille n’est pas connecté.',
      AppLanguage.sw:
          'Anwani ya Spark haipatikani hadi pochi iunganishwe.',
      AppLanguage.ur:
          'لائیو والٹ منسلک ہونے تک اسپارک وصولی پتہ دستیاب نہیں ہے۔',
    },
    'fee_summary_amount': <AppLanguage, String>{
      AppLanguage.en: 'Amount',
      AppLanguage.fr: 'Montant',
      AppLanguage.sw: 'Kiasi',
      AppLanguage.ur: 'رقم',
    },
    'fee_summary_network_fee_max': <AppLanguage, String>{
      AppLanguage.en: 'Network fee (est. max)',
      AppLanguage.fr: 'Frais réseau (max est.)',
      AppLanguage.sw: 'Ada ya mtandao (makadirio ya juu)',
      AppLanguage.ur: 'نیٹ ورک فیس (زیادہ سے زیادہ تخمینہ)',
    },
    'fee_summary_network_fee': <AppLanguage, String>{
      AppLanguage.en: 'Network fee',
      AppLanguage.fr: 'Frais réseau',
      AppLanguage.sw: 'Ada ya mtandao',
      AppLanguage.ur: 'نیٹ ورک فیس',
    },
    'fee_summary_upper_bound_note': <AppLanguage, String>{
      AppLanguage.en: 'Estimated maximum; actual fee may be lower.',
      AppLanguage.fr: 'Maximum estimé ; les frais réels peuvent être inférieurs.',
      AppLanguage.sw: 'Kiwango cha juu cha makadirio; ada halisi inaweza kuwa chini.',
      AppLanguage.ur: 'زیادہ سے زیادہ تخمینہ؛ اصل فیس کم ہو سکتی ہے۔',
    },
    'fee_summary_total': <AppLanguage, String>{
      AppLanguage.en: 'Total',
      AppLanguage.fr: 'Total',
      AppLanguage.sw: 'Jumla',
      AppLanguage.ur: 'کل',
    },
    'fee_summary_cap_protection': <AppLanguage, String>{
      AppLanguage.en: 'Max-fee protection active (cap: {cap} sats)',
      AppLanguage.fr: 'Protection frais max active (plafond : {cap} sats)',
      AppLanguage.sw: 'Ulinzi wa ada ya juu umewashwa (kikomo: sats {cap})',
      AppLanguage.ur: 'زیادہ سے زیادہ فیس کا تحفظ فعال ہے (حد: {cap} سیٹس)',
    },
    'l1_high_fee_title': <AppLanguage, String>{
      AppLanguage.en: 'High On-Chain Fee Warning',
      AppLanguage.fr: 'Avertissement : frais on-chain élevés',
      AppLanguage.sw: 'Onyo la Ada Kubwa ya On-Chain',
      AppLanguage.ur: 'زیادہ آن چین فیس کی تنبیہ',
    },
    'l1_high_fee_body': <AppLanguage, String>{
      AppLanguage.en:
          'This on-chain send carries an estimated network fee of {pct}% of the amount.',
      AppLanguage.fr:
          'Cet envoi on-chain comporte des frais réseau estimés à {pct} % du montant.',
      AppLanguage.sw:
          'Utumaji huu wa on-chain una makadirio ya ada ya mtandao ya {pct}% ya kiasi.',
      AppLanguage.ur:
          'اس آن چین ادائیگی پر نیٹ ورک فیس رقم کا تقریباً {pct}% ہے۔',
    },
    'l1_dust_floor_note': <AppLanguage, String>{
      AppLanguage.en:
          'Bitcoin on-chain transactions require outputs above the 546-sat dust floor. Confirm this fee before continuing.',
      AppLanguage.fr:
          'Les transactions Bitcoin on-chain exigent des sorties supérieures au seuil de 546 sats. Confirmez ces frais avant de continuer.',
      AppLanguage.sw:
          'Miamala ya Bitcoin on-chain inahitaji kiwango zaidi ya kizingiti cha sats 546. Thibitisha ada hii kabla ya kuendelea.',
      AppLanguage.ur:
          'آن چین بٹ کوائن لین دین کے لیے 546 سیٹس کی کم از کم حد سے اوپر رقم ضروری ہے۔ آگے بڑھنے سے پہلے اس فیس کی تصدیق کریں۔',
    },
    'l1_destination_label': <AppLanguage, String>{
      AppLanguage.en: 'Destination Bitcoin address',
      AppLanguage.fr: 'Adresse Bitcoin de destination',
      AppLanguage.sw: 'Anwani ya Bitcoin ya mpokeaji',
      AppLanguage.ur: 'وصول کنندہ کا بٹ کوائن پتہ',
    },
    'l1_high_fee_checkbox': <AppLanguage, String>{
      AppLanguage.en:
          'I accept the high on-chain fee and verified the destination address.',
      AppLanguage.fr:
          "J'accepte les frais on-chain élevés et j'ai vérifié l'adresse de destination.",
      AppLanguage.sw:
          'Ninakubali ada kubwa ya on-chain na nimekagua anwani ya mpokeaji.',
      AppLanguage.ur:
          'میں زیادہ آن چین فیس قبول کرتا/کرتی ہوں اور وصول کنندہ کے پتے کی تصدیق کر لی ہے۔',
    },
    'confirm_and_continue': <AppLanguage, String>{
      AppLanguage.en: 'Confirm & Continue',
      AppLanguage.fr: 'Confirmer et continuer',
      AppLanguage.sw: 'Thibitisha na Endelea',
      AppLanguage.ur: 'تصدیق کریں اور جاری رکھیں',
    },
    'permanent_kijiji_addr_chip': <AppLanguage, String>{
      AppLanguage.en: 'Permanent Kijiji Address · @{domain}',
      AppLanguage.fr: 'Adresse Kijiji permanente · @{domain}',
      AppLanguage.sw: 'Anwani ya Kudumu ya Kijiji · @{domain}',
      AppLanguage.ur: 'مستقل کیجیجی پتہ · @{domain}',
    },
    'community_alias_chip': <AppLanguage, String>{
      AppLanguage.en: 'Community Alias · @{domain}',
      AppLanguage.fr: 'Alias de communauté · @{domain}',
      AppLanguage.sw: 'Jina Mbadala la Jamii · @{domain}',
      AppLanguage.ur: 'کمیونٹی عرفیت · @{domain}',
    },
    'external_addr_active_pill': <AppLanguage, String>{
      AppLanguage.en: 'External Address Active',
      AppLanguage.fr: 'Adresse externe active',
      AppLanguage.sw: 'Anwani ya Nje Imewashwa',
      AppLanguage.ur: 'بیرونی پتہ فعال ہے',
    },
    'public_nip05_badge_title': <AppLanguage, String>{
      AppLanguage.en: 'Public Kijiji verification badge (@{domain})',
      AppLanguage.fr: 'Badge public de vérification Kijiji (@{domain})',
      AppLanguage.sw: 'Beji ya uthibitishaji wa umma ya Kijiji (@{domain})',
      AppLanguage.ur: 'عوامی کیجیجی تصدیقی بیج (@{domain})',
    },
    'public_nip05_badge_subtitle': <AppLanguage, String>{
      AppLanguage.en:
          'Off by default. Lets Nostr apps verify your @{domain} handle publicly without listing other members.',
      AppLanguage.fr:
          'Désactivé par défaut. Permet aux apps Nostr de vérifier votre identifiant @{domain} publiquement sans lister les autres membres.',
      AppLanguage.sw:
          'Imezimwa kwa chaguomsingi. Huruhusu programu za Nostr kuthibitisha jina lako la @{domain} hadharani bila kuorodhesha wanachama wengine.',
      AppLanguage.ur:
          'پہلے سے بند ہے۔ نوسٹر ایپس کو دیگر اراکین کی فہرست ظاہر کیے بغیر آپ کے @{domain} ہینڈل کی عوامی تصدیق کی اجازت دیتا ہے۔',
    },
    'public_nip05_backup_gate': <AppLanguage, String>{
      AppLanguage.en:
          'Complete your 12-word wallet backup first to enable public verification.',
      AppLanguage.fr:
          'Complétez d’abord votre sauvegarde de 12 mots pour activer la vérification publique.',
      AppLanguage.sw:
          'Kamilisha kwanza hifadhi yako ya maneno 12 ili kuwasha uthibitishaji wa umma.',
      AppLanguage.ur:
          'عوامی تصدیق فعال کرنے کے لیے پہلے اپنا 12 الفاظ کا والٹ بیک اپ مکمل کریں۔',
    },
    'public_nip05_claim_first': <AppLanguage, String>{
      AppLanguage.en: 'Claim your @{domain} address above first to opt in.',
      AppLanguage.fr:
          "Réclamez d'abord votre adresse @{domain} ci-dessus pour l'activer.",
      AppLanguage.sw:
          'Chukua kwanza anwani yako ya @{domain} hapo juu ili kujiunga.',
      AppLanguage.ur:
          'شامل ہونے کے لیے پہلے اوپر اپنا @{domain} پتہ حاصل کریں۔',
    },
    'shop_pin_dialog_72h_body': <AppLanguage, String>{
      AppLanguage.en:
          'Confirm your Shop PIN to update your shop payment address. Customers will see a 72-hour customer safety notice.',
      AppLanguage.fr:
          'Confirmez votre code PIN boutique pour modifier votre adresse de paiement. Les clients verront un avis de sécurité de 72 heures.',
      AppLanguage.sw:
          'Thibitisha PIN ya Duka lako ili kusasisha anwani ya malipo ya duka. Wateja wataona taarifa ya usalama ya saa 72.',
      AppLanguage.ur:
          'اپنی دکان کا ادائیگی پتہ اپ ڈیٹ کرنے کے لیے شاپ پن کی تصدیق کریں۔ صارفین کو 72 گھنٹے کا حفاظتی نوٹس دکھایا جائے گا۔',
    },
    'wallet_network_api_key_row_title': <AppLanguage, String>{
      AppLanguage.en: 'Wallet Network API Key',
      AppLanguage.fr: 'Clé API du réseau de portefeuille',
      AppLanguage.sw: 'Ufunguo wa API ya Mtandao wa Pochi',
      AppLanguage.ur: 'والٹ نیٹ ورک اے پی آئی کلید',
    },
    'spark_api_key_title': <AppLanguage, String>{
      AppLanguage.en: 'Spark API Key Override',
      AppLanguage.fr: 'Clé API Spark personnalisée',
      AppLanguage.sw: 'Ufunguo Mbadala wa API ya Spark',
      AppLanguage.ur: 'اسپارک اے پی آئی کلید اوور رائیڈ',
    },
    'spark_api_key_status_active': <AppLanguage, String>{
      AppLanguage.en: 'Custom key active (RAM only)',
      AppLanguage.fr: 'Clé personnalisée active (RAM uniquement)',
      AppLanguage.sw: 'Ufunguo maalum unatumika (RAM pekee)',
      AppLanguage.ur: 'اپنی کلید فعال ہے (صرف ریم میں)',
    },
    'spark_api_key_status_unset': <AppLanguage, String>{
      AppLanguage.en: 'Not set',
      AppLanguage.fr: 'Non définie',
      AppLanguage.sw: 'Haijawekwa',
      AppLanguage.ur: 'سیٹ نہیں',
    },
    'spark_api_key_guidance': <AppLanguage, String>{
      AppLanguage.en:
          'Optional for self-built FOSS apps or custom infrastructure. Kept strictly in RAM while unlocked, wiped on lock, and never saved to disk or logs. Your 12 recovery words always stay sovereign.',
      AppLanguage.fr:
          'Optionnel pour les builds FOSS personnels. Conservé uniquement en RAM lorsque déverrouillé, effacé au verrouillage et jamais écrit sur disque ou dans les journaux. Vos 12 mots restent souverains.',
      AppLanguage.sw:
          'Hiari kwa programu za FOSS ulizojenga mwenyewe. Huhifadhiwa kwenye RAM pekee inapofunguliwa, hufutwa ukifunga, na haiandikwi kwenye diski wala kumbukumbu. Maneno yako 12 yanabaki kuwa yako.',
      AppLanguage.ur:
          'خود تیار کردہ FOSS ایپس کے لیے اختیاری۔ ان لاک رہنے تک صرف ریم میں محفوظ رہتی ہے، لاک ہونے پر مٹ جاتی ہے، اور کبھی ڈسک یا لاگز میں محفوظ نہیں ہوتی۔ آپ کے 12 ریکوری الفاظ ہمیشہ خود مختار رہتے ہیں۔',
    },
    'spark_api_key_web_disabled': <AppLanguage, String>{
      AppLanguage.en:
          'Spark API key overrides are only available on the mobile app where wallet keys live.',
      AppLanguage.fr:
          "Les clés API Spark personnalisées sont disponibles uniquement sur l'application mobile qui détient les clés du portefeuille.",
      AppLanguage.sw:
          'Mabadiliko ya ufunguo wa API ya Spark yanapatikana tu kwenye programu ya simu ambapo funguo za pochi zipo.',
      AppLanguage.ur:
          'اسپارک اے پی آئی کلید کی تبدیلی صرف موبائل ایپ پر دستیاب ہے جہاں والٹ کی کلیدیں محفوظ ہیں۔',
    },
    'spark_api_key_input_label': <AppLanguage, String>{
      AppLanguage.en: 'Spark API Key',
      AppLanguage.fr: 'Clé API Spark',
      AppLanguage.sw: 'Ufunguo wa API ya Spark',
      AppLanguage.ur: 'اسپارک اے پی آئی کلید',
    },
    'spark_api_key_empty_error': <AppLanguage, String>{
      AppLanguage.en: 'Enter an API key before saving.',
      AppLanguage.fr: 'Saisissez une clé API avant d’enregistrer.',
      AppLanguage.sw: 'Ingiza ufunguo wa API kabla ya kuhifadhi.',
      AppLanguage.ur: 'محفوظ کرنے سے پہلے اے پی آئی کلید درج کریں۔',
    },
    'save_key': <AppLanguage, String>{
      AppLanguage.en: 'Save Key',
      AppLanguage.fr: 'Enregistrer la clé',
      AppLanguage.sw: 'Hifadhi Ufunguo',
      AppLanguage.ur: 'کلید محفوظ کریں',
    },
    'clear_key': <AppLanguage, String>{
      AppLanguage.en: 'Clear Key',
      AppLanguage.fr: 'Effacer la clé',
      AppLanguage.sw: 'Futa Ufunguo',
      AppLanguage.ur: 'کلید صاف کریں',
    },
    'custom_zap': <AppLanguage, String>{
      AppLanguage.en: 'Custom Zap…',
      AppLanguage.fr: 'Zap personnalisé…',
      AppLanguage.sw: 'Zap Maalum…',
      AppLanguage.ur: 'حسب ضرورت زَیپ…',
    },
    'sending': <AppLanguage, String>{
      AppLanguage.en: 'Sending…',
      AppLanguage.fr: 'Envoi…',
      AppLanguage.sw: 'Inatuma…',
      AppLanguage.ur: 'بھیجا جا رہا ہے…',
    },
    'zapped_n_sats': <AppLanguage, String>{
      AppLanguage.en: 'Zapped {sats} sats',
      AppLanguage.fr: 'Zap de {sats} sats envoyé',
      AppLanguage.sw: 'Umetuma zap ya sats {sats}',
      AppLanguage.ur: '{sats} سیٹس زَیپ کر دیے گئے',
    },
    'zap_action_label': <AppLanguage, String>{
      AppLanguage.en: 'Zap post, {sats} sats total',
      AppLanguage.fr: 'Zapper la publication, {sats} sats au total',
      AppLanguage.sw: 'Tuma zap kwa chapisho, jumla sats {sats}',
      AppLanguage.ur: 'پوسٹ کو زَیپ کریں، کل {sats} سیٹس',
    },
    'zap_tap_hint': <AppLanguage, String>{
      AppLanguage.en: 'Send quick zap',
      AppLanguage.fr: 'Envoyer un zap rapide',
      AppLanguage.sw: 'Tuma zap ya haraka',
      AppLanguage.ur: 'فوری زَیپ بھیجیں',
    },
    'zap_long_press_hint': <AppLanguage, String>{
      AppLanguage.en: 'Choose custom zap amount',
      AppLanguage.fr: 'Choisir un montant de zap personnalisé',
      AppLanguage.sw: 'Chagua kiasi maalum cha zap',
      AppLanguage.ur: 'حسب ضرورت زَیپ کی رقم منتخب کریں',
    },
    'err_wallet_ssp_unreachable': <AppLanguage, String>{
      AppLanguage.en:
          'Could not reach the recipient payment server right now. Please try again shortly.',
      AppLanguage.fr:
          'Impossible de joindre le serveur de paiement pour le moment. Veuillez réessayer bientôt.',
      AppLanguage.sw:
          'Imeshindikana kufikia seva ya malipo kwa sasa. Tafadhali jaribu tena baada ya muda mfupi.',
      AppLanguage.ur:
          'اس وقت ادائیگی سرور تک رسائی ممکن نہیں۔ براہ کرم تھوڑی دیر بعد دوبارہ کوشش کریں۔',
    },
    'err_wallet_fee_exceeds_cap': <AppLanguage, String>{
      AppLanguage.en:
          'Network fees rose above your approved maximum. Refresh the fee quote and try again.',
      AppLanguage.fr:
          'Les frais réseau ont dépassé votre plafond approuvé. Actualisez le devis et réessayez.',
      AppLanguage.sw:
          'Ada za mtandao zimezidi kiwango ulichoidhinisha. Onyesha upya makadirio ya ada kisha ujaribu tena.',
      AppLanguage.ur:
          'نیٹ ورک فیس آپ کی منظور شدہ حد سے بڑھ گئی ہے۔ فیس کا تخمینہ تازہ کریں اور دوبارہ کوشش کریں۔',
    },
    'err_wallet_insufficient_balance': <AppLanguage, String>{
      AppLanguage.en: 'Not enough Bitcoin balance for this payment.',
      AppLanguage.fr: 'Solde Bitcoin insuffisant pour ce paiement.',
      AppLanguage.sw: 'Salio la Bitcoin halitoshi kwa malipo haya.',
      AppLanguage.ur: 'اس ادائیگی کے لیے بٹ کوائن بیلنس ناکافی ہے۔',
    },
    'err_wallet_insufficient_balance_zap': <AppLanguage, String>{
      AppLanguage.en: 'Not enough Bitcoin balance for this zap.',
      AppLanguage.fr: 'Solde Bitcoin insuffisant pour ce zap.',
      AppLanguage.sw: 'Salio la Bitcoin halitoshi kwa zap hii.',
      AppLanguage.ur: 'اس زَیپ کے لیے بٹ کوائن بیلنس ناکافی ہے۔',
    },
    'err_wallet_backup_required': <AppLanguage, String>{
      AppLanguage.en:
          'Back up your 12 recovery words and complete the 3-word check first.',
      AppLanguage.fr:
          "Sauvegardez d'abord vos 12 mots de récupération et terminez le contrôle de 3 mots.",
      AppLanguage.sw:
          'Hifadhi kwanza maneno yako 12 ya urejeshaji na ukamilishe ukaguzi wa maneno 3.',
      AppLanguage.ur:
          'پہلے اپنے 12 ریکوری الفاظ محفوظ کریں اور 3 الفاظ کی تصدیق مکمل کریں۔',
    },
    'err_wallet_dust_exit_warning': <AppLanguage, String>{
      AppLanguage.en:
          'On-chain fee is unusually high for this amount. Review and confirm the fee warning to continue.',
      AppLanguage.fr:
          'Les frais on-chain sont exceptionnellement élevés pour ce montant. Vérifiez et confirmez l’avertissement pour continuer.',
      AppLanguage.sw:
          'Ada ya on-chain ni kubwa sana kwa kiasi hiki. Kagua na uthibitishe onyo la ada ili kuendelea.',
      AppLanguage.ur:
          'اس رقم کے لیے آن چین فیس غیر معمولی طور پر زیادہ ہے۔ آگے بڑھنے کے لیے فیس کی تنبیہ کی تصدیق کریں۔',
    },
    'err_wallet_onchain_dust_below_min': <AppLanguage, String>{
      AppLanguage.en: 'On-chain Bitcoin sends must be at least 546 sats.',
      AppLanguage.fr:
          'Les envois Bitcoin on-chain doivent être d’au moins 546 sats.',
      AppLanguage.sw:
          'Utumaji wa Bitcoin on-chain lazima uwe angalau sats 546.',
      AppLanguage.ur:
          'آن چین بٹ کوائن ادائیگی کم از کم 546 سیٹس ہونی چاہیے۔',
    },
    'err_wallet_duplicate_payment_guard': <AppLanguage, String>{
      AppLanguage.en:
          'This exact payment was just sent. Wait a moment to avoid paying twice.',
      AppLanguage.fr:
          'Ce paiement exact vient d’être envoyé. Patientez un instant pour éviter un doublon.',
      AppLanguage.sw:
          'Malipo haya haya yametumwa hivi punde. Subiri kidogo kuepuka kulipa mara mbili.',
      AppLanguage.ur:
          'یہی ادائیگی ابھی بھیجی گئی ہے۔ دو بار ادائیگی سے بچنے کے لیے تھوڑا انتظار کریں۔',
    },
    'err_wallet_duplicate_zap_guard': <AppLanguage, String>{
      AppLanguage.en:
          'This exact zap was just sent. Wait a moment to avoid paying twice.',
      AppLanguage.fr:
          'Ce zap exact vient d’être envoyé. Patientez un instant pour éviter un doublon.',
      AppLanguage.sw:
          'Zap hii hii imetumwa hivi punde. Subiri kidogo kuepuka kulipa mara mbili.',
      AppLanguage.ur:
          'یہی زَیپ ابھی بھیجا گیا ہے۔ دو بار ادائیگی سے بچنے کے لیے تھوڑا انتظار کریں۔',
    },
    'err_wallet_payment_target_mismatch': <AppLanguage, String>{
      AppLanguage.en:
          'Could not verify this payment request. Please check the recipient and try again.',
      AppLanguage.fr:
          'Impossible de vérifier cette demande de paiement. Vérifiez le destinataire et réessayez.',
      AppLanguage.sw:
          'Imeshindikana kuthibitisha ombi hili la malipo. Tafadhali kagua mpokeaji na ujaribu tena.',
      AppLanguage.ur:
          'اس ادائیگی کی درخواست کی تصدیق نہیں ہو سکی۔ براہ کرم وصول کنندہ چیک کریں اور دوبارہ کوشش کریں۔',
    },
    'err_wallet_pending_verification': <AppLanguage, String>{
      AppLanguage.en:
          'A previous payment is still verifying with the network. Pull to refresh your wallet before sending again.',
      AppLanguage.fr:
          'Un paiement précédent est encore en cours de vérification. Actualisez votre portefeuille avant de renvoyer.',
      AppLanguage.sw:
          'Malipo ya awali bado yanathibitishwa kwenye mtandao. Onyesha upya pochi yako kabla ya kutuma tena.',
      AppLanguage.ur:
          'پچھلی ادائیگی ابھی نیٹ ورک پر تصدیق کے مرحلے میں ہے۔ دوبارہ بھیجنے سے پہلے والٹ تازہ کریں۔',
    },
    'err_merchant_pos_payout_edit_forbidden': <AppLanguage, String>{
      AppLanguage.en:
          'Only the verified shop owner can change shop payout settings.',
      AppLanguage.fr:
          'Seul le propriétaire vérifié de la boutique peut modifier les paramètres de paiement.',
      AppLanguage.sw:
          'Ni mmiliki aliyethibitishwa wa duka pekee anayeweza kubadilisha mipangilio ya malipo ya duka.',
      AppLanguage.ur:
          'صرف دکان کا تصدیق شدہ مالک ہی دکان کی ادائیگی کی ترتیبات تبدیل کر سکتا ہے۔',
    },
    'err_keystore_unavailable': <AppLanguage, String>{
      AppLanguage.en:
          'Your phone holds your Bitcoin wallet keys. Open the mobile app to complete this action.',
      AppLanguage.fr:
          "Votre téléphone détient les clés de votre portefeuille Bitcoin. Ouvrez l'application mobile pour continuer.",
      AppLanguage.sw:
          'Simu yako inashikilia funguo za pochi yako ya Bitcoin. Fungua programu ya simu ili kukamilisha hatua hii.',
      AppLanguage.ur:
          'آپ کے بٹ کوائن والٹ کی کلیدیں آپ کے فون میں محفوظ ہیں۔ یہ عمل مکمل کرنے کے لیے موبائل ایپ کھولیں۔',
    },
    'err_keystore_unavailable_zap': <AppLanguage, String>{
      AppLanguage.en:
          'Your phone holds your Bitcoin wallet keys. Open the mobile app to send a zap.',
      AppLanguage.fr:
          "Votre téléphone détient les clés de votre portefeuille Bitcoin. Ouvrez l'application mobile pour envoyer un zap.",
      AppLanguage.sw:
          'Simu yako inashikilia funguo za pochi yako ya Bitcoin. Fungua programu ya simu ili kutuma zap.',
      AppLanguage.ur:
          'آپ کے بٹ کوائن والٹ کی کلیدیں آپ کے فون میں محفوظ ہیں۔ زَیپ بھیجنے کے لیے موبائل ایپ کھولیں۔',
    },
    'err_pin_locked_cooldown': <AppLanguage, String>{
      AppLanguage.en:
          'Unlock your Spend PIN in Wallet or Settings to confirm sending.',
      AppLanguage.fr:
          'Déverrouillez votre code PIN de dépense dans Portefeuille ou Paramètres pour confirmer.',
      AppLanguage.sw:
          'Fungua PIN yako ya matumizi katika Pochi au Mipangilio ili kuthibitisha kutuma.',
      AppLanguage.ur:
          'بھیجنے کی تصدیق کے لیے والٹ یا ترتیبات میں اپنا اسپینڈ پن ان لاک کریں۔',
    },
    'err_wallet_payout_target_changed': <AppLanguage, String>{
      AppLanguage.en:
          'This payment address changed within the last 72 hours. Double-check directly with the recipient before sending.',
      AppLanguage.fr:
          'Cette adresse de paiement a changé au cours des dernières 72 heures. Vérifiez directement auprès du destinataire avant d’envoyer.',
      AppLanguage.sw:
          'Anwani hii ya malipo ilibadilika ndani ya saa 72 zilizopita. Thibitisha moja kwa moja na mpokeaji kabla ya kutuma.',
      AppLanguage.ur:
          'یہ ادائیگی پتہ گزشتہ 72 گھنٹوں میں تبدیل ہوا ہے۔ بھیجنے سے پہلے وصول کنندہ سے براہ راست تصدیق کریں۔',
    },
    'err_wallet_lnurl_blocked': <AppLanguage, String>{
      AppLanguage.en:
          'That payment address cannot be reached safely. Please verify the address.',
      AppLanguage.fr:
          'Cette adresse de paiement ne peut pas être jointe en toute sécurité. Vérifiez l’adresse.',
      AppLanguage.sw:
          'Anwani hiyo ya malipo haiwezi kufikiwa kwa usalama. Tafadhali kagua anwani hiyo.',
      AppLanguage.ur:
          'اس ادائیگی پتے تک محفوظ رسائی ممکن نہیں۔ براہ کرم پتہ چیک کریں۔',
    },
    'err_relay_scope_leak_blocked': <AppLanguage, String>{
      AppLanguage.en:
          'Community privacy protection kept this local payment inside your community.',
      AppLanguage.fr:
          'La protection de la vie privée a maintenu ce paiement local dans votre communauté.',
      AppLanguage.sw:
          'Ulinzi wa faragha ya jamii umebakiza malipo haya ndani ya jamii yako.',
      AppLanguage.ur:
          'کمیونٹی رازداری کے تحفظ نے اس مقامی ادائیگی کو آپ کی کمیونٹی کے اندر محدود رکھا۔',
    },
    'err_profile_metadata_invalid': <AppLanguage, String>{
      AppLanguage.en:
          'Could not verify this recipient right now. Please try again.',
      AppLanguage.fr:
          'Impossible de vérifier ce destinataire pour le moment. Veuillez réessayer.',
      AppLanguage.sw:
          'Imeshindikana kuthibitisha mpokeaji huyu kwa sasa. Tafadhali jaribu tena.',
      AppLanguage.ur:
          'اس وقت اس وصول کنندہ کی تصدیق نہیں ہو سکی۔ براہ کرم دوبارہ کوشش کریں۔',
    },
    'err_zero_gps_violation': <AppLanguage, String>{
      AppLanguage.en:
          'For your privacy, exact location coordinates and map links are not allowed.',
      AppLanguage.fr:
          'Pour votre confidentialité, les coordonnées exactes et liens de carte ne sont pas autorisés.',
      AppLanguage.sw:
          'Kwa faragha yako, kuratibu halisi za mahali na viungo vya ramani haviruhusiwi.',
      AppLanguage.ur:
          'آپ کی رازداری کے لیے درست محل وقوع کے نقاط اور نقشے کے لنکس کی اجازت نہیں۔',
    },
    'err_wallet_generic': <AppLanguage, String>{
      AppLanguage.en: 'Could not complete payment right now. Please try again.',
      AppLanguage.fr:
          'Impossible de finaliser le paiement pour le moment. Veuillez réessayer.',
      AppLanguage.sw:
          'Imeshindikana kukamilisha malipo kwa sasa. Tafadhali jaribu tena.',
      AppLanguage.ur:
          'اس وقت ادائیگی مکمل نہیں ہو سکی۔ براہ کرم دوبارہ کوشش کریں۔',
    },
    'err_zap_generic': <AppLanguage, String>{
      AppLanguage.en: 'Could not complete zap right now. Please try again.',
      AppLanguage.fr:
          'Impossible de finaliser le zap pour le moment. Veuillez réessayer.',
      AppLanguage.sw:
          'Imeshindikana kukamilisha zap kwa sasa. Tafadhali jaribu tena.',
      AppLanguage.ur:
          'اس وقت زَیپ مکمل نہیں ہو سکا۔ براہ کرم دوبارہ کوشش کریں۔',
    },
    'recent_activity': <AppLanguage, String>{
      AppLanguage.en: 'RECENT ACTIVITY',
      AppLanguage.fr: 'ACTIVITÉ RÉCENTE',
      AppLanguage.sw: 'SHUGHULI ZA HIVI KARIBUNI',
      AppLanguage.ur: 'حالیہ سرگرمی',
    },
    'show_dock_labels': <AppLanguage, String>{
      AppLanguage.en: 'Show Dock Labels',
      AppLanguage.fr: 'Afficher les libellés',
      AppLanguage.sw: 'Onyesha Majina ya Menyu',
      AppLanguage.ur: 'ڈاک لیبل دکھائیں',
    },
    'tap_to_view_id': <AppLanguage, String>{
      AppLanguage.en: 'Tap to view ID',
      AppLanguage.fr: "Appuyer pour voir l'ID",
      AppLanguage.sw: 'Gusa kuona kitambulisho',
      AppLanguage.ur: 'آئی ڈی دیکھنے کے لیے ٹیپ کریں',
    },
    // ---- Sprint J Wave 1 (`ADR-0006` §19, `DC-SJ-01`..`DC-SJ-08`) ----
    'unlock_your_kijiji': <AppLanguage, String>{
      AppLanguage.en: 'Unlock your Kijiji',
      AppLanguage.fr: 'Déverrouillez votre Kijiji',
      AppLanguage.sw: 'Fungua Kijiji chako',
      AppLanguage.ur: 'اپنا Kijiji ان لاک کریں',
    },
    'unlock_cta': <AppLanguage, String>{
      AppLanguage.en: 'Unlock',
      AppLanguage.fr: 'Déverrouiller',
      AppLanguage.sw: 'Fungua',
      AppLanguage.ur: 'ان لاک کریں',
    },
    'unlocking_cta': <AppLanguage, String>{
      AppLanguage.en: 'Unlocking…',
      AppLanguage.fr: 'Déverrouillage…',
      AppLanguage.sw: 'Inafungua…',
      AppLanguage.ur: 'ان لاک ہو رہا ہے…',
    },
    'unlock_enter_pin_error': <AppLanguage, String>{
      AppLanguage.en: 'Enter your 4 to 12 digit Spend PIN to unlock.',
      AppLanguage.fr:
          'Saisissez votre code PIN de 4 à 12 chiffres pour déverrouiller.',
      AppLanguage.sw:
          'Weka PIN yako ya matumizi ya tarakimu 4 hadi 12 ili kufungua.',
      AppLanguage.ur:
          'ان لاک کرنے کے لیے اپنا 4 سے 12 ہندسوں کا خرچ پن درج کریں۔',
    },
    'unlock_storage_unavailable_error': <AppLanguage, String>{
      AppLanguage.en:
          'Secure device storage could not be unlocked. Please try again.',
      AppLanguage.fr:
          'Le stockage sécurisé de l’appareil n’a pas pu être déverrouillé. Veuillez réessayer.',
      AppLanguage.sw:
          'Hifadhi salama ya kifaa haikuweza kufunguliwa. Tafadhali jaribu tena.',
      AppLanguage.ur:
          'ڈیوائس کا محفوظ اسٹوریج ان لاک نہیں ہو سکا۔ براہ کرم دوبارہ کوشش کریں۔',
    },
    'pin_digits_entered': <AppLanguage, String>{
      AppLanguage.en: '{n} digits entered',
      AppLanguage.fr: '{n} chiffres saisis',
      AppLanguage.sw: 'Tarakimu {n} zimeingizwa',
      AppLanguage.ur: '{n} ہندسے درج کیے گئے',
    },
    'intl_filter_following': <AppLanguage, String>{
      AppLanguage.en: 'Following',
      AppLanguage.fr: 'Abonnements',
      AppLanguage.sw: 'Unaowafuata',
      AppLanguage.ur: 'فالو کر رہے ہیں',
    },
    'intl_filter_discover': <AppLanguage, String>{
      AppLanguage.en: 'Discover',
      AppLanguage.fr: 'Découvrir',
      AppLanguage.sw: 'Gundua',
      AppLanguage.ur: 'تلاش کریں',
    },
    'intl_filter_trending': <AppLanguage, String>{
      AppLanguage.en: 'Trending',
      AppLanguage.fr: 'Tendances',
      AppLanguage.sw: 'Zinazovuma',
      AppLanguage.ur: 'مقبول',
    },
    // ---- Sprint L (`Mandatory Community Gate`, `Rich Onboarding Profile & Merchant Claim`) ----
    'community_gate_title': <AppLanguage, String>{
      AppLanguage.en: 'Join a Community',
      AppLanguage.fr: 'Rejoindre une communauté',
      AppLanguage.sw: 'Jiunge na Jamii',
      AppLanguage.ur: 'کسی کمیونٹی میں شامل ہوں',
    },
    'community_gate_subtitle': <AppLanguage, String>{
      AppLanguage.en:
          'Your Bitcoin wallet and profile remain safe on this device. Join a local community to enter Kijiji.',
      AppLanguage.fr:
          'Votre portefeuille Bitcoin et votre profil restent en sécurité sur cet appareil. Rejoignez une communauté locale pour entrer dans Kijiji.',
      AppLanguage.sw:
          'Pochi yako ya Bitcoin na wasifu wako vinabaki salama kwenye kifaa hiki. Jiunge na jamii ya karibu ili kuingia Kijiji.',
      AppLanguage.ur:
          'آپ کا بٹ کوائن والٹ اور پروفائل اس ڈیوائس پر محفوظ ہیں۔ Kijiji میں داخل ہونے کے لیے کسی مقامی کمیونٹی میں شامل ہوں۔',
    },
    'community_gate_recovery_btn': <AppLanguage, String>{
      AppLanguage.en: 'Access 12 Recovery Words',
      AppLanguage.fr: 'Accéder aux 12 mots de récupération',
      AppLanguage.sw: 'Fungua Maneno 12 ya Urejeshaji',
      AppLanguage.ur: '12 ریکوری الفاظ دیکھیں',
    },
    'onboarding_profile_title': <AppLanguage, String>{
      AppLanguage.en: 'Set up your profile',
      AppLanguage.fr: 'Configurez votre profil',
      AppLanguage.sw: 'Weka wasifu wako',
      AppLanguage.ur: 'اپنا پروفائل سیٹ کریں',
    },
    'onboarding_photo_add': <AppLanguage, String>{
      AppLanguage.en: 'Add Photo',
      AppLanguage.fr: 'Ajouter une photo',
      AppLanguage.sw: 'Ongeza Picha',
      AppLanguage.ur: 'تصویر شامل کریں',
    },
    'onboarding_photo_change': <AppLanguage, String>{
      AppLanguage.en: 'Change Photo',
      AppLanguage.fr: 'Changer la photo',
      AppLanguage.sw: 'Badilisha Picha',
      AppLanguage.ur: 'تصویر تبدیل کریں',
    },
    'onboarding_photo_uploading': <AppLanguage, String>{
      AppLanguage.en: 'Uploading photo…',
      AppLanguage.fr: 'Envoi de la photo…',
      AppLanguage.sw: 'Inapakia picha…',
      AppLanguage.ur: 'تصویر اپ لوڈ ہو رہی ہے…',
    },
    'onboarding_photo_upload_failed': <AppLanguage, String>{
      AppLanguage.en:
          'Could not upload photo right now. You can add one later in Profile.',
      AppLanguage.fr:
          'Impossible d’envoyer la photo maintenant. Vous pourrez l’ajouter plus tard dans le profil.',
      AppLanguage.sw:
          'Imeshindwa kupakia picha sasa hivi. Unaweza kuiongeza baadaye kwenye Wasifu.',
      AppLanguage.ur:
          'اس وقت تصویر اپ لوڈ نہیں ہو سکی۔ آپ اسے بعد میں پروفائل میں شامل کر سکتے ہیں۔',
    },
    'onboarding_merchant_toggle_title': <AppLanguage, String>{
      AppLanguage.en: 'Do you run a local shop?',
      AppLanguage.fr: 'Tenez-vous un commerce local ?',
      AppLanguage.sw: 'Je, unaendesha duka la karibu?',
      AppLanguage.ur: 'کیا آپ مقامی دکان چلاتے ہیں؟',
    },
    'onboarding_merchant_toggle_subtitle': <AppLanguage, String>{
      AppLanguage.en: 'Request a verified shop listing in your community.',
      AppLanguage.fr:
          'Demandez une fiche de commerce vérifiée dans votre communauté.',
      AppLanguage.sw:
          'Omba orodha ya duka lililothibitishwa katika jamii yako.',
      AppLanguage.ur:
          'اپنی کمیونٹی میں تصدیق شدہ دکان کی فہرست کی درخواست کریں۔',
    },
    'onboarding_shop_name_label': <AppLanguage, String>{
      AppLanguage.en: 'Shop Name',
      AppLanguage.fr: 'Nom de la boutique',
      AppLanguage.sw: 'Jina la Duka',
      AppLanguage.ur: 'دکان کا نام',
    },
    'onboarding_shop_name_hint': <AppLanguage, String>{
      AppLanguage.en: 'e.g. Amina Fresh Bakery',
      AppLanguage.fr: 'ex. Boulangerie Amina',
      AppLanguage.sw: 'mf. Duka la Amina',
      AppLanguage.ur: 'مثلاً امینہ فریش بیکری',
    },
    'onboarding_shop_landmark_label': <AppLanguage, String>{
      AppLanguage.en: 'Where is your shop? (Landmark)',
      AppLanguage.fr: 'Où se trouve votre boutique ? (Point de repère)',
      AppLanguage.sw: 'Duka lako liko wapi? (Alama ya mahali)',
      AppLanguage.ur: 'آپ کی دکان کہاں ہے؟ (قریبی نشانی)',
    },
    'onboarding_shop_landmark_hint': <AppLanguage, String>{
      AppLanguage.en: 'e.g. Near the main market square',
      AppLanguage.fr: 'ex. Près de la place du marché central',
      AppLanguage.sw: 'mf. Karibu na uwanja wa soko kuu',
      AppLanguage.ur: 'مثلاً مین مارکیٹ چوک کے قریب',
    },
    'onboarding_shop_category_label': <AppLanguage, String>{
      AppLanguage.en: 'Category (optional)',
      AppLanguage.fr: 'Catégorie (facultatif)',
      AppLanguage.sw: 'Kategoria (si lazima)',
      AppLanguage.ur: 'زمرہ (اختیاری)',
    },
    'onboarding_shop_cat_food': <AppLanguage, String>{
      AppLanguage.en: 'Food & Market',
      AppLanguage.fr: 'Alimentation et marché',
      AppLanguage.sw: 'Chakula na Soko',
      AppLanguage.ur: 'خوراک اور مارکیٹ',
    },
    'onboarding_shop_cat_services': <AppLanguage, String>{
      AppLanguage.en: 'Services',
      AppLanguage.fr: 'Services',
      AppLanguage.sw: 'Huduma',
      AppLanguage.ur: 'خدمات',
    },
    'onboarding_shop_cat_crafts': <AppLanguage, String>{
      AppLanguage.en: 'Crafts & Goods',
      AppLanguage.fr: 'Artisanat et biens',
      AppLanguage.sw: 'Sanaa na Bidhaa',
      AppLanguage.ur: 'دستکاری اور سامان',
    },
    'onboarding_shop_cat_cafe': <AppLanguage, String>{
      AppLanguage.en: 'Cafe & Dining',
      AppLanguage.fr: 'Café et restauration',
      AppLanguage.sw: 'Kahawa na Chakula',
      AppLanguage.ur: 'کیفے اور کھانا',
    },
    'onboarding_shop_cat_health': <AppLanguage, String>{
      AppLanguage.en: 'Health',
      AppLanguage.fr: 'Santé',
      AppLanguage.sw: 'Afya',
      AppLanguage.ur: 'صحت',
    },
    'onboarding_shop_cat_other': <AppLanguage, String>{
      AppLanguage.en: 'Other',
      AppLanguage.fr: 'Autre',
      AppLanguage.sw: 'Nyingine',
      AppLanguage.ur: 'دیگر',
    },
    'onboarding_shop_name_required': <AppLanguage, String>{
      AppLanguage.en:
          'Enter your shop name (1 to 64 characters) or switch off the shop toggle.',
      AppLanguage.fr:
          'Saisissez le nom de votre boutique (1 à 64 caractères) ou désactivez l’option.',
      AppLanguage.sw:
          'Weka jina la duka lako (herufi 1 hadi 64) au zima chaguo la duka.',
      AppLanguage.ur:
          'اپنی دکان کا نام (1 سے 64 حروف) درج کریں یا دکان کا آپشن بند کریں۔',
    },
    'onboarding_shop_landmark_required': <AppLanguage, String>{
      AppLanguage.en:
          'Add a nearby landmark so community stewards can verify your shop.',
      AppLanguage.fr:
          'Ajoutez un point de repère proche pour que les responsables puissent vérifier votre boutique.',
      AppLanguage.sw:
          'Ongeza alama ya karibu ili wasimamizi wa jamii waweze kuthibitisha duka lako.',
      AppLanguage.ur:
          'قریبی نشانی شامل کریں تاکہ کمیونٹی منتظمین آپ کی دکان کی تصدیق کر سکیں۔',
    },
    'onboarding_merchant_claim_failed': <AppLanguage, String>{
      AppLanguage.en:
          'Could not submit your shop request right now. Please try again or switch it off to continue.',
      AppLanguage.fr:
          'Impossible d’envoyer votre demande de boutique pour le moment. Réessayez ou désactivez l’option pour continuer.',
      AppLanguage.sw:
          'Imeshindwa kutuma ombi la duka lako sasa hivi. Jaribu tena au zima chaguo ili kuendelea.',
      AppLanguage.ur:
          'اس وقت آپ کی دکان کی درخواست جمع نہیں ہو سکی۔ براہ کرم دوبارہ کوشش کریں یا آگے بڑھنے کے لیے اسے بند کر دیں۔',
    },
    'onboarding_submitting_cta': <AppLanguage, String>{
      AppLanguage.en: 'Saving…',
      AppLanguage.fr: 'Enregistrement…',
      AppLanguage.sw: 'Inahifadhi…',
      AppLanguage.ur: 'محفوظ ہو رہا ہے…',
    },
    'header_offline_dot_label': <AppLanguage, String>{
      AppLanguage.en: 'Offline — open Connections',
      AppLanguage.fr: 'Hors ligne — ouvrir Connexions',
      AppLanguage.sw: 'Nje ya mtandao — fungua Miunganisho',
      AppLanguage.ur: 'آف لائن — کنکشنز کھولیں',
    },
    'connections_sync_status_title': <AppLanguage, String>{
      AppLanguage.en: 'Sync & Outbox',
      AppLanguage.fr: 'Synchronisation et file d’attente',
      AppLanguage.sw: 'Usawazishaji na Foleni',
      AppLanguage.ur: 'سنک اور آؤٹ باکس',
    },
    'connections_inspect_outbox_btn': <AppLanguage, String>{
      AppLanguage.en: 'Inspect Pending Queue',
      AppLanguage.fr: 'Voir la file en attente',
      AppLanguage.sw: 'Angalia Foleni Inayosubiri',
      AppLanguage.ur: 'زیر التواء قطار دیکھیں',
    },
    'pin_numpad_title': <AppLanguage, String>{
      AppLanguage.en: 'Enter Spend PIN',
      AppLanguage.fr: 'Saisir le code PIN',
      AppLanguage.sw: 'Weka PIN ya Matumizi',
      AppLanguage.ur: 'خرچ پن درج کریں',
    },
    'pin_numpad_shop_title': <AppLanguage, String>{
      AppLanguage.en: 'Enter Shop Spend PIN',
      AppLanguage.fr: 'Saisir le PIN Boutique',
      AppLanguage.sw: 'Weka PIN ya Duka',
      AppLanguage.ur: 'دکان کا خرچ پن درج کریں',
    },
    'pin_numpad_hint': <AppLanguage, String>{
      AppLanguage.en: '4 to 12 digits',
      AppLanguage.fr: '4 à 12 chiffres',
      AppLanguage.sw: 'Tarakimu 4 hadi 12',
      AppLanguage.ur: '4 سے 12 ہندسے',
    },
    'pin_numpad_unlock': <AppLanguage, String>{
      AppLanguage.en: 'Unlock',
      AppLanguage.fr: 'Déverrouiller',
      AppLanguage.sw: 'Fungua',
      AppLanguage.ur: 'ان لاک کریں',
    },
    'pin_numpad_confirm': <AppLanguage, String>{
      AppLanguage.en: 'Confirm',
      AppLanguage.fr: 'Confirmer',
      AppLanguage.sw: 'Thibitisha',
      AppLanguage.ur: 'تصدیق کریں',
    },
    'pin_numpad_backspace': <AppLanguage, String>{
      AppLanguage.en: 'Delete digit',
      AppLanguage.fr: 'Effacer le chiffre',
      AppLanguage.sw: 'Futa tarakimu',
      AppLanguage.ur: 'ہندسہ حذف کریں',
    },
    'pin_numpad_use_pin': <AppLanguage, String>{
      AppLanguage.en: 'Use PIN',
      AppLanguage.fr: 'Utiliser le PIN',
      AppLanguage.sw: 'Tumia PIN',
      AppLanguage.ur: 'پن استعمال کریں',
    },
    'pin_numpad_use_biometrics': <AppLanguage, String>{
      AppLanguage.en: 'Use Biometrics',
      AppLanguage.fr: 'Utiliser la biométrie',
      AppLanguage.sw: 'Tumia Alama ya Kidole',
      AppLanguage.ur: 'بایومیٹرکس استعمال کریں',
    },
    'biometric_unlock_title': <AppLanguage, String>{
      AppLanguage.en: 'Biometric Unlock',
      AppLanguage.fr: 'Déverrouillage biométrique',
      AppLanguage.sw: 'Kufungua kwa Alama ya Kidole',
      AppLanguage.ur: 'بایومیٹرک ان لاک',
    },
    'biometric_unlock_subtitle': <AppLanguage, String>{
      AppLanguage.en:
          'Unlock your Spend PIN with hardware fingerprint or face ID.',
      AppLanguage.fr:
          'Déverrouillez votre PIN par empreinte ou visage sécurisé.',
      AppLanguage.sw:
          'Fungua PIN yako ya matumizi kwa alama ya kidole au uso.',
      AppLanguage.ur:
          'اپنا خرچ پن ہارڈ ویئر فنگر پرنٹ یا فیس آئی ڈی سے ان لاک کریں۔',
    },
    'biometric_invalidated_banner': <AppLanguage, String>{
      AppLanguage.en:
          'Your device biometrics changed. Enter your Spend PIN and re-enable biometrics in Settings.',
      AppLanguage.fr:
          'La biométrie de cet appareil a changé. Saisissez votre PIN puis réactivez-la dans Paramètres.',
      AppLanguage.sw:
          'Alama za kidole za kifaa zimebadilika. Weka PIN kisha washa tena kwenye Mipangilio.',
      AppLanguage.ur:
          'آپ کے آلے کے بایومیٹرکس تبدیل ہو گئے ہیں۔ اپنا پن درج کریں اور سیٹنگز میں دوبارہ فعال کریں۔',
    },
    'qr_scan_button': <AppLanguage, String>{
      AppLanguage.en: 'Scan QR',
      AppLanguage.fr: 'Scanner QR',
      AppLanguage.sw: 'Skani QR',
      AppLanguage.ur: 'QR اسکین کریں',
    },
    'qr_paste_or_manual': <AppLanguage, String>{
      AppLanguage.en: 'Paste / Enter Manually',
      AppLanguage.fr: 'Coller / Saisir manuellement',
      AppLanguage.sw: 'Bandika / Ingiza Mwenyewe',
      AppLanguage.ur: 'پیسٹ کریں / دستی درج کریں',
    },
    'qr_camera_denied': <AppLanguage, String>{
      AppLanguage.en:
          'Camera access is turned off. You can paste or type the code manually instead.',
      AppLanguage.fr:
          "L'accès caméra est désactivé. Vous pouvez coller ou saisir le code manuellement.",
      AppLanguage.sw:
          'Ruhusa ya kamera imezimwa. Unaweza kubandika au kuandika mwenyewe.',
      AppLanguage.ur:
          'کیمرہ کی اجازت بند ہے۔ آپ اس کے بجائے کوڈ دستی طور پر پیسٹ یا درج کر سکتے ہیں۔',
    },
    'qr_camera_unavailable': <AppLanguage, String>{
      AppLanguage.en:
          'Camera is unavailable on this device. Paste or enter the code manually.',
      AppLanguage.fr:
          'Caméra indisponible sur cet appareil. Collez ou saisissez manuellement.',
      AppLanguage.sw:
          'Kamera haipatikani kwenye kifaa hiki. Bandika au ingiza mwenyewe.',
      AppLanguage.ur:
          'اس آلے پر کیمرہ دستیاب نہیں ہے۔ کوڈ دستی طور پر پیسٹ یا درج کریں۔',
    },
    'qr_payload_rejected': <AppLanguage, String>{
      AppLanguage.en: 'That QR code is not valid for this action.',
      AppLanguage.fr: 'Ce code QR ne convient pas à cette action.',
      AppLanguage.sw: 'Msimbo huu wa QR haufai kwa kitendo hiki.',
      AppLanguage.ur: 'یہ QR کوڈ اس عمل کے لیے درست نہیں ہے۔',
    },
    'qr_key_wrong_mode': <AppLanguage, String>{
      AppLanguage.en:
          'For your safety, secret recovery keys can only be scanned inside Account Restore.',
      AppLanguage.fr:
          'Par sécurité, les clés secrètes ne peuvent être scannées que dans Restauration.',
      AppLanguage.sw:
          'Kwa usalama wako, funguo za siri zinaweza kuskaniwa tu wakati wa Kurejesha Akaunti.',
      AppLanguage.ur:
          'آپ کی حفاظت کے لیے، خفیہ ریکوری کلید صرف اکاؤنٹ بحالی میں اسکین کی جا سکتی ہے۔',
    },
    'send_to_placeholder': <AppLanguage, String>{
      AppLanguage.en: 'Paste invoice, address, or pick neighbor',
      AppLanguage.fr: 'Coller facture, adresse ou choisir voisin',
      AppLanguage.sw: 'Bandika ankara, anwani au chagua jirani',
      AppLanguage.ur: 'انوائس، پتہ پیسٹ کریں یا پڑوسی منتخب کریں',
    },
    'send_paste': <AppLanguage, String>{
      AppLanguage.en: 'Paste',
      AppLanguage.fr: 'Coller',
      AppLanguage.sw: 'Bandika',
      AppLanguage.ur: 'پیسٹ',
    },
    'send_neighbors': <AppLanguage, String>{
      AppLanguage.en: 'Neighbors',
      AppLanguage.fr: 'Voisins',
      AppLanguage.sw: 'Majirani',
      AppLanguage.ur: 'پڑوسی',
    },
    'contacts_neighbors_in': <AppLanguage, String>{
      AppLanguage.en: 'Neighbors in {community}',
      AppLanguage.fr: 'Voisins dans {community}',
      AppLanguage.sw: 'Majirani katika {community}',
      AppLanguage.ur: '{community} میں پڑوسی',
    },
    'contacts_external': <AppLanguage, String>{
      AppLanguage.en: 'External Contacts',
      AppLanguage.fr: 'Contacts externes',
      AppLanguage.sw: 'Anwani za Nje',
      AppLanguage.ur: 'بیرونی رابطے',
    },
    'sending_payment': <AppLanguage, String>{
      AppLanguage.en: 'Sending payment…',
      AppLanguage.fr: 'Envoi du paiement…',
      AppLanguage.sw: 'Inatuma malipo…',
      AppLanguage.ur: 'ادائیگی بھیجی جا رہی ہے…',
    },
    'payment_sent_title': <AppLanguage, String>{
      AppLanguage.en: 'Sent!',
      AppLanguage.fr: 'Envoyé !',
      AppLanguage.sw: 'Imetumwa!',
      AppLanguage.ur: 'بھیج دیا گیا!',
    },
    'payment_received_title': <AppLanguage, String>{
      AppLanguage.en: 'Received!',
      AppLanguage.fr: 'Reçu !',
      AppLanguage.sw: 'Imepokelewa!',
      AppLanguage.ur: 'وصول ہو گیا!',
    },
    'payment_received_done': <AppLanguage, String>{
      AppLanguage.en: 'Done',
      AppLanguage.fr: 'Terminé',
      AppLanguage.sw: 'Imekamilika',
      AppLanguage.ur: 'مکمل',
    },
    'payment_received_from': <AppLanguage, String>{
      AppLanguage.en: 'From {sender}',
      AppLanguage.fr: 'De {sender}',
      AppLanguage.sw: 'Kutoka kwa {sender}',
      AppLanguage.ur: '{sender} کی طرف سے',
    },
    'wallet_receipt_view_profile': <AppLanguage, String>{
      AppLanguage.en: 'View Profile',
      AppLanguage.fr: 'Voir le profil',
      AppLanguage.sw: 'Tazama Wasifu',
      AppLanguage.ur: 'پروفائل دیکھیں',
    },
    'wallet_receipt_address': <AppLanguage, String>{
      AppLanguage.en: 'Address',
      AppLanguage.fr: 'Adresse',
      AppLanguage.sw: 'Anwani',
      AppLanguage.ur: 'پتہ',
    },
    'wallet_receipt_note': <AppLanguage, String>{
      AppLanguage.en: 'Note',
      AppLanguage.fr: 'Note',
      AppLanguage.sw: 'Ujumbe',
      AppLanguage.ur: 'نوٹ',
    },
    'wallet_receipt_copy_address': <AppLanguage, String>{
      AppLanguage.en: 'Copy address',
      AppLanguage.fr: 'Copier l’adresse',
      AppLanguage.sw: 'Nakili anwani',
      AppLanguage.ur: 'پتہ کاپی کریں',
    },
    'wallet_receipt_address_copied': <AppLanguage, String>{
      AppLanguage.en: 'Address copied',
      AppLanguage.fr: 'Adresse copiée',
      AppLanguage.sw: 'Anwani imenakiliwa',
      AppLanguage.ur: 'پتہ کاپی ہو گیا',
    },
    // ---- Sprint N: Lock-Screen Quick Pay ----
    'settings_quick_pay_title': <AppLanguage, String>{
      AppLanguage.en: 'Quick Receive & Scan on Lock Screen',
      AppLanguage.fr: 'Recevoir et scanner sur l’écran verrouillé',
      AppLanguage.sw: 'Pokea na Skani Haraka kwenye Kifungo',
      AppLanguage.ur: 'لاک اسکرین پر فوری وصولی اور اسکین',
    },
    'settings_quick_pay_subtitle': <AppLanguage, String>{
      AppLanguage.en:
          'Show subtle Receive and Scan shortcuts on the lock screen. Balance, history, and chats stay hidden.',
      AppLanguage.fr:
          'Afficher des raccourcis Recevoir et Scanner sur l’écran verrouillé. Le solde, l’historique et les discussions restent masqués.',
      AppLanguage.sw:
          'Onyesha njia za mkato za Pokea na Skani kwenye skrini iliyofungwa. Salio, historia na mazungumzo hubaki yamefichwa.',
      AppLanguage.ur:
          'لاک اسکرین پر وصولی اور اسکین کے شارٹ کٹ دکھائیں۔ بیلنس، تاریخ اور چیٹس پوشیدہ رہیں گی۔',
    },
    'quick_pay_receive_cta': <AppLanguage, String>{
      AppLanguage.en: 'Receive',
      AppLanguage.fr: 'Recevoir',
      AppLanguage.sw: 'Pokea',
      AppLanguage.ur: 'وصول کریں',
    },
    'quick_pay_scan_cta': <AppLanguage, String>{
      AppLanguage.en: 'Scan',
      AppLanguage.fr: 'Scanner',
      AppLanguage.sw: 'Skani',
      AppLanguage.ur: 'اسکین',
    },
    'quick_pay_back_to_unlock': <AppLanguage, String>{
      AppLanguage.en: 'Unlock',
      AppLanguage.fr: 'Déverrouiller',
      AppLanguage.sw: 'Fungua',
      AppLanguage.ur: 'ان لاک',
    },
    'quick_pay_slot_personal': <AppLanguage, String>{
      AppLanguage.en: 'Personal',
      AppLanguage.fr: 'Personnel',
      AppLanguage.sw: 'Binafsi',
      AppLanguage.ur: 'ذاتی',
    },
    'quick_pay_slot_shop': <AppLanguage, String>{
      AppLanguage.en: 'Shop',
      AppLanguage.fr: 'Boutique',
      AppLanguage.sw: 'Duka',
      AppLanguage.ur: 'دکان',
    },
    'quick_pay_copy_address': <AppLanguage, String>{
      AppLanguage.en: 'Copy Address',
      AppLanguage.fr: 'Copier l’adresse',
      AppLanguage.sw: 'Nakili Anwani',
      AppLanguage.ur: 'پتہ کاپی کریں',
    },
    'quick_pay_copied': <AppLanguage, String>{
      AppLanguage.en: 'Copied',
      AppLanguage.fr: 'Copié',
      AppLanguage.sw: 'Imenakiliwa',
      AppLanguage.ur: 'کاپی ہو گیا',
    },
    'quick_pay_set_amount': <AppLanguage, String>{
      AppLanguage.en: 'Set Amount',
      AppLanguage.fr: 'Définir le montant',
      AppLanguage.sw: 'Weka Kiasi',
      AppLanguage.ur: 'رقم مقرر کریں',
    },
    'quick_pay_no_address_hint': <AppLanguage, String>{
      AppLanguage.en:
          'Unlock Kijiji and set up your Lightning Address in Edit Profile first.',
      AppLanguage.fr:
          'Déverrouillez Kijiji et configurez d’abord votre adresse Lightning dans Modifier le profil.',
      AppLanguage.sw:
          'Fungua Kijiji na weka Anwani yako ya Lightning kwenye Hariri Wasifu kwanza.',
      AppLanguage.ur:
          'پہلے Kijiji ان لاک کریں اور پروفائل ترمیم میں اپنا لائٹننگ پتہ سیٹ کریں۔',
    },
    'quick_pay_back_to_qr': <AppLanguage, String>{
      AppLanguage.en: 'Back to QR',
      AppLanguage.fr: 'Retour au QR',
      AppLanguage.sw: 'Rudi kwenye QR',
      AppLanguage.ur: 'QR پر واپس',
    },
    'quick_pay_swap_unit': <AppLanguage, String>{
      AppLanguage.en: 'Switch currency unit',
      AppLanguage.fr: 'Changer d’unité',
      AppLanguage.sw: 'Badilisha kipimo',
      AppLanguage.ur: 'یونٹ تبدیل کریں',
    },
    'quick_pay_create_invoice': <AppLanguage, String>{
      AppLanguage.en: 'Create Invoice',
      AppLanguage.fr: 'Créer la facture',
      AppLanguage.sw: 'Unda Ankara',
      AppLanguage.ur: 'انوائس بنائیں',
    },
    'quick_pay_creating_invoice': <AppLanguage, String>{
      AppLanguage.en: 'Creating invoice…',
      AppLanguage.fr: 'Création de la facture…',
      AppLanguage.sw: 'Inaunda ankara…',
      AppLanguage.ur: 'انوائس بنائی جا رہی ہے…',
    },
    'quick_pay_new_amount': <AppLanguage, String>{
      AppLanguage.en: 'New Amount',
      AppLanguage.fr: 'Nouveau montant',
      AppLanguage.sw: 'Kiasi Kipya',
      AppLanguage.ur: 'نئی رقم',
    },
    'quick_pay_clear_amount': <AppLanguage, String>{
      AppLanguage.en: 'Clear Amount',
      AppLanguage.fr: 'Effacer le montant',
      AppLanguage.sw: 'Futa Kiasi',
      AppLanguage.ur: 'رقم صاف کریں',
    },
    'quick_pay_copy_invoice': <AppLanguage, String>{
      AppLanguage.en: 'Copy Invoice',
      AppLanguage.fr: 'Copier la facture',
      AppLanguage.sw: 'Nakili Ankara',
      AppLanguage.ur: 'انوائس کاپی کریں',
    },
    'quick_pay_waiting_payment': <AppLanguage, String>{
      AppLanguage.en: 'Waiting for payment…',
      AppLanguage.fr: 'En attente du paiement…',
      AppLanguage.sw: 'Inasubiri malipo…',
      AppLanguage.ur: 'ادائیگی کا انتظار ہے…',
    },
    'quick_pay_paid_title': <AppLanguage, String>{
      AppLanguage.en: 'Paid!',
      AppLanguage.fr: 'Payé !',
      AppLanguage.sw: 'Imelipwa!',
      AppLanguage.ur: 'ادائیگی ہو گئی!',
    },
    'quick_pay_new_payment': <AppLanguage, String>{
      AppLanguage.en: 'New Payment',
      AppLanguage.fr: 'Nouveau paiement',
      AppLanguage.sw: 'Malipo Mapya',
      AppLanguage.ur: 'نئی ادائیگی',
    },
    'quick_pay_back_unlock_btn': <AppLanguage, String>{
      AppLanguage.en: 'Back to Unlock',
      AppLanguage.fr: 'Retour au déverrouillage',
      AppLanguage.sw: 'Rudi Kufungua',
      AppLanguage.ur: 'ان لاک پر واپس',
    },
    'quick_pay_scan_ready_prefix': <AppLanguage, String>{
      AppLanguage.en: 'Unlock to pay',
      AppLanguage.fr: 'Déverrouillez pour payer',
      AppLanguage.sw: 'Fungua ili kulipa',
      AppLanguage.ur: 'ادائیگی کے لیے ان لاک کریں',
    },
    'quick_pay_clear_scan': <AppLanguage, String>{
      AppLanguage.en: 'Clear scanned payment',
      AppLanguage.fr: 'Effacer le paiement scanné',
      AppLanguage.sw: 'Ondoa malipo yaliyoskaniwa',
      AppLanguage.ur: 'اسکین شدہ ادائیگی ہٹائیں',
    },
    // ---- Sprint O: Wallet UI & UX Overhaul ----
    'wallet_balance_unit_toggle_tooltip': <AppLanguage, String>{
      AppLanguage.en: 'Switch between sats and local currency',
      AppLanguage.fr: 'Basculer entre sats et devise locale',
      AppLanguage.sw: 'Badilisha kati ya sats na sarafu ya ndani',
      AppLanguage.ur: 'سیٹس اور مقامی کرنسی کے درمیان تبدیل کریں',
    },
    'wallet_action_pay': <AppLanguage, String>{
      AppLanguage.en: 'Pay',
      AppLanguage.fr: 'Payer',
      AppLanguage.sw: 'Lipa',
      AppLanguage.ur: 'ادا کریں',
    },
    'wallet_cashier_mode_subtitle': <AppLanguage, String>{
      AppLanguage.en: 'Receive-only cashier mode',
      AppLanguage.fr: 'Mode caissier (réception uniquement)',
      AppLanguage.sw: 'Hali ya keshia (kupokea pekee)',
      AppLanguage.ur: 'کیشیئر موڈ (صرف وصولی)',
    },
    'wallet_cashier_charge_cta': <AppLanguage, String>{
      AppLanguage.en: 'Charge Customer (POS)',
      AppLanguage.fr: 'Encaisser un client (POS)',
      AppLanguage.sw: 'Toza Mteja (POS)',
      AppLanguage.ur: 'گاہک سے وصول کریں (POS)',
    },
    'wallet_cashier_display_cta': <AppLanguage, String>{
      AppLanguage.en: 'Customer Display',
      AppLanguage.fr: 'Écran client',
      AppLanguage.sw: 'Skrini ya Mteja',
      AppLanguage.ur: 'کسٹمر ڈسپلے',
    },
    'wallet_cashier_card_title': <AppLanguage, String>{
      AppLanguage.en: 'Shop Point of Sale',
      AppLanguage.fr: 'Point de vente boutique',
      AppLanguage.sw: 'Kituo cha Mauzo ya Duka',
      AppLanguage.ur: 'دکان پوائنٹ آف سیل',
    },
    'wallet_cashier_card_body': <AppLanguage, String>{
      AppLanguage.en:
          'Accept customer payments directly to the shop. Shop balance and spending remain private to the owner.',
      AppLanguage.fr:
          'Encaissez les paiements clients directement pour la boutique. Le solde et les dépenses restent privés au propriétaire.',
      AppLanguage.sw:
          'Pokea malipo ya wateja moja kwa moja dukani. Salio na matumizi ya duka hubaki siri kwa mmiliki.',
      AppLanguage.ur:
          'گاہکوں کی ادائیگیاں براہ راست دکان میں وصول کریں۔ دکان کا بیلنس اور اخراجات مالک تک محدود رہتے ہیں۔',
    },
    'wallet_open_pos_cta': <AppLanguage, String>{
      AppLanguage.en: 'Open POS',
      AppLanguage.fr: 'Ouvrir POS',
      AppLanguage.sw: 'Fungua POS',
      AppLanguage.ur: 'POS کھولیں',
    },
    'wallet_manage_shop_cta': <AppLanguage, String>{
      AppLanguage.en: 'Manage Shop',
      AppLanguage.fr: 'Gérer la boutique',
      AppLanguage.sw: 'Simamia Duka',
      AppLanguage.ur: 'دکان کا انتظام',
    },
    'wallet_recent_add_contact': <AppLanguage, String>{
      AppLanguage.en: 'Add',
      AppLanguage.fr: 'Ajouter',
      AppLanguage.sw: 'Ongeza',
      AppLanguage.ur: 'شامل کریں',
    },
    'wallet_external_lud16_note_v2': <AppLanguage, String>{
      AppLanguage.en:
          'Public profile & zaps go to {external} — Receive here always adds sats to this Kijiji Wallet.',
      AppLanguage.fr:
          'Le profil public et les zaps vont vers {external} — Recevoir ici ajoute toujours les sats à ce portefeuille Kijiji.',
      AppLanguage.sw:
          'Wasifu wa umma na zaps huenda kwa {external} — Pokea hapa huongeza sats kwenye Kijiji Wallet hii kila wakati.',
      AppLanguage.ur:
          'عوامی پروفائل اور زَیپس {external} پر جاتے ہیں — یہاں وصولی ہمیشہ اس Kijiji والیٹ میں سیٹس شامل کرتی ہے۔',
    },
    'receive_instant_label': <AppLanguage, String>{
      AppLanguage.en: 'Instant',
      AppLanguage.fr: 'Instantané',
      AppLanguage.sw: 'Papo Hapo',
      AppLanguage.ur: 'فوری',
    },
    'receive_other_ways_btn': <AppLanguage, String>{
      AppLanguage.en: 'Other ways to receive',
      AppLanguage.fr: 'Autres façons de recevoir',
      AppLanguage.sw: 'Njia zingine za kupokea',
      AppLanguage.ur: 'وصول کرنے کے دیگر طریقے',
    },
    'receive_back_to_instant': <AppLanguage, String>{
      AppLanguage.en: 'Back to Instant',
      AppLanguage.fr: 'Retour à Instantané',
      AppLanguage.sw: 'Rudi Papo Hapo',
      AppLanguage.ur: 'فوری پر واپس',
    },
    'receive_other_onchain_label': <AppLanguage, String>{
      AppLanguage.en: 'Bitcoin (On-Chain)',
      AppLanguage.fr: 'Bitcoin (On-Chain)',
      AppLanguage.sw: 'Bitcoin (On-Chain)',
      AppLanguage.ur: 'بٹ کوائن (آن چین)',
    },
    'receive_other_spark_label': <AppLanguage, String>{
      AppLanguage.en: 'Spark Address',
      AppLanguage.fr: 'Adresse Spark',
      AppLanguage.sw: 'Anwani ya Spark',
      AppLanguage.ur: 'اسپارک پتہ',
    },
    'receive_setup_address_hint': <AppLanguage, String>{
      AppLanguage.en:
          'Set up a Kijiji @{domain} address to accept any-amount scans, or tap Set Amount to receive directly into this Kijiji Wallet.',
      AppLanguage.fr:
          'Configurez une adresse Kijiji @{domain} pour accepter tout montant, ou touchez Définir le montant pour recevoir dans ce portefeuille Kijiji.',
      AppLanguage.sw:
          'Weka anwani ya Kijiji @{domain} kupokea kiasi chochote, au gusa Weka Kiasi kupokea moja kwa moja kwenye Mkoba huu wa Kijiji.',
      AppLanguage.ur:
          'کسی بھی رقم کے اسکین قبول کرنے کے لیے Kijiji @{domain} پتہ سیٹ کریں، یا اس Kijiji والیٹ میں رقم وصول کرنے کے لیے رقم طے کریں پر ٹیپ کریں۔',
    },
    'receive_setup_kijiji_address_cta': <AppLanguage, String>{
      AppLanguage.en: 'Set up @{domain} address',
      AppLanguage.fr: 'Configurer l’adresse @{domain}',
      AppLanguage.sw: 'Weka anwani ya @{domain}',
      AppLanguage.ur: '@{domain} پتہ سیٹ کریں',
    },
    'send_step1_title': <AppLanguage, String>{
      AppLanguage.en: 'Who are you paying?',
      AppLanguage.fr: 'Qui payez-vous ?',
      AppLanguage.sw: 'Unamlipa nani?',
      AppLanguage.ur: 'آپ کس کو ادائیگی کر رہے ہیں؟',
    },
    'send_step1_search_hint': <AppLanguage, String>{
      AppLanguage.en: 'Search neighbor, paste address or invoice…',
      AppLanguage.fr: 'Chercher un voisin, coller adresse ou facture…',
      AppLanguage.sw: 'Tafuta jirani, bandika anwani au ankara…',
      AppLanguage.ur: 'پڑوسی تلاش کریں، پتہ یا انوائس پیسٹ کریں…',
    },
    'send_step1_clipboard_title': <AppLanguage, String>{
      AppLanguage.en: 'Copied payment found',
      AppLanguage.fr: 'Paiement copié détecté',
      AppLanguage.sw: 'Malipo yaliyonakiliwa yamepatikana',
      AppLanguage.ur: 'کاپی شدہ ادائیگی ملی',
    },
    'send_step1_continue_btn': <AppLanguage, String>{
      AppLanguage.en: 'Continue',
      AppLanguage.fr: 'Continuer',
      AppLanguage.sw: 'Endelea',
      AppLanguage.ur: 'جاری رکھیں',
    },
    'send_step1_add_external': <AppLanguage, String>{
      AppLanguage.en: 'Add external contact',
      AppLanguage.fr: 'Ajouter un contact externe',
      AppLanguage.sw: 'Ongeza mwasiliani wa nje',
      AppLanguage.ur: 'بیرونی رابطہ شامل کریں',
    },
    'send_step1_no_matches': <AppLanguage, String>{
      AppLanguage.en:
          'No matching neighbors — paste any Lightning address, invoice, or Bitcoin address above.',
      AppLanguage.fr:
          'Aucun voisin correspondant — collez une adresse Lightning, facture ou adresse Bitcoin ci-dessus.',
      AppLanguage.sw:
          'Hakuna jirani anayelingana — bandika anwani ya Lightning, ankara, au anwani ya Bitcoin hapo juu.',
      AppLanguage.ur:
          'کوئی پڑوسی نہیں ملا — اوپر کوئی بھی لائٹننگ پتہ، انوائس یا بٹ کوائن پتہ پیسٹ کریں۔',
    },
    'pos_delegation_unbound_error': <AppLanguage, String>{
      AppLanguage.en:
          'No active shop delegation is linked to this device. Ask the shop owner to pair this cashier device.',
      AppLanguage.fr:
          'Aucune délégation de boutique active n’est liée à cet appareil. Demandez au propriétaire de jumeler cette caisse.',
      AppLanguage.sw:
          'Hakuna idhini ya duka iliyounganishwa na kifaa hiki. Omba mmiliki wa duka aunganishe kifaa hiki cha keshia.',
      AppLanguage.ur:
          'اس آلے سے کوئی فعال دکان کی تفویض منسلک نہیں ہے۔ دکان کے مالک سے اس کیشیئر آلے کو جوڑنے کے لیے کہیں۔',
    },
    'send_step2_change_recipient': <AppLanguage, String>{
      AppLanguage.en: 'Change',
      AppLanguage.fr: 'Modifier',
      AppLanguage.sw: 'Badilisha',
      AppLanguage.ur: 'تبدیل کریں',
    },
    'fee_instant_free': <AppLanguage, String>{
      AppLanguage.en: 'Instant · Free (0 sats)',
      AppLanguage.fr: 'Instantané · Gratuit (0 sats)',
      AppLanguage.sw: 'Papo Hapo · Bure (0 sats)',
      AppLanguage.ur: 'فوری · مفت (0 sats)',
    },
    'fee_instant_with_fee': <AppLanguage, String>{
      AppLanguage.en: 'Instant · Fee ~{sats} sats',
      AppLanguage.fr: 'Instantané · Frais ~{sats} sats',
      AppLanguage.sw: 'Papo Hapo · Ada ~{sats} sats',
      AppLanguage.ur: 'فوری · فیس ~{sats} sats',
    },
    'fee_onchain_with_fee': <AppLanguage, String>{
      AppLanguage.en: 'Bitcoin network · Fee ~{sats} sats',
      AppLanguage.fr: 'Réseau Bitcoin · Frais ~{sats} sats',
      AppLanguage.sw: 'Mtandao wa Bitcoin · Ada ~{sats} sats',
      AppLanguage.ur: 'بٹ کوائن نیٹ ورک · فیس ~{sats} sats',
    },
    'pay_any_amount': <AppLanguage, String>{
      AppLanguage.en: 'Any amount',
      AppLanguage.fr: 'Montant libre',
      AppLanguage.sw: 'Kiasi chochote',
      AppLanguage.ur: 'کوئی بھی رقم',
    },
    'pay_action': <AppLanguage, String>{
      AppLanguage.en: 'Pay',
      AppLanguage.fr: 'Payer',
      AppLanguage.sw: 'Lipa',
      AppLanguage.ur: 'ادا کریں',
    },
    'update_available_title': <AppLanguage, String>{
      AppLanguage.en: 'Kijiji {version} is available',
      AppLanguage.fr: 'Kijiji {version} est disponible',
      AppLanguage.sw: 'Kijiji {version} inapatikana',
      AppLanguage.ur: 'Kijiji {version} دستیاب ہے',
    },
    'update_download': <AppLanguage, String>{
      AppLanguage.en: 'Download',
      AppLanguage.fr: 'Télécharger',
      AppLanguage.sw: 'Pakua',
      AppLanguage.ur: 'ڈاؤن لوڈ کریں',
    },
    'update_dismiss': <AppLanguage, String>{
      AppLanguage.en: 'Dismiss',
      AppLanguage.fr: 'Ignorer',
      AppLanguage.sw: 'Ondoa',
      AppLanguage.ur: 'بند کریں',
    },
    'restore_picker_title': <AppLanguage, String>{
      AppLanguage.en: 'How would you like to restore?',
      AppLanguage.fr: 'Comment souhaitez-vous restaurer ?',
      AppLanguage.sw: 'Ungependa kurejesha vipi?',
      AppLanguage.ur: 'آپ کیسے بحال کرنا چاہتے ہیں؟',
    },
    'restore_option_full_title': <AppLanguage, String>{
      AppLanguage.en: 'Full Account Restore',
      AppLanguage.fr: 'Restauration complète du compte',
      AppLanguage.sw: 'Rejesha Akaunti Kamili',
      AppLanguage.ur: 'مکمل اکاؤنٹ بحالی',
    },
    'restore_option_full_desc': <AppLanguage, String>{
      AppLanguage.en:
          'Restore your profile, chats, and Bitcoin wallet with your Backup Card and 12 words.',
      AppLanguage.fr:
          'Restaurez profil, discussions et portefeuille avec votre Carte de sauvegarde et vos 12 mots.',
      AppLanguage.sw:
          'Rejesha wasifu, mazungumzo na pochi kwa Kadi ya Akiba na maneno 12.',
      AppLanguage.ur:
          'اپنے بیک اپ کارڈ اور 12 الفاظ سے پروفائل، چیٹس اور بٹ کوائن والیٹ بحال کریں۔',
    },
    'restore_option_wallet_only_title': <AppLanguage, String>{
      AppLanguage.en: 'Bitcoin Wallet Only (12 Words)',
      AppLanguage.fr: 'Portefeuille Bitcoin uniquement (12 mots)',
      AppLanguage.sw: 'Pochi ya Bitcoin Pekee (Maneno 12)',
      AppLanguage.ur: 'صرف بٹ کوائن والیٹ (12 الفاظ)',
    },
    'restore_option_wallet_only_desc': <AppLanguage, String>{
      AppLanguage.en:
          'Recover your Bitcoin balance using your 12 recovery words and start a fresh profile.',
      AppLanguage.fr:
          'Récupérez votre solde Bitcoin avec vos 12 mots et démarrez un nouveau profil.',
      AppLanguage.sw:
          'Rejesha salio lako la Bitcoin kwa maneno 12 na uanze wasifu mpya.',
      AppLanguage.ur:
          'اپنے 12 ریکوری الفاظ سے بٹ کوائن بیلنس بحال کریں اور نیا پروفائل شروع کریں۔',
    },
    'reveal_words_title': <AppLanguage, String>{
      AppLanguage.en: 'View my 12 recovery words',
      AppLanguage.fr: 'Voir mes 12 mots de récupération',
      AppLanguage.sw: 'Onyesha maneno yangu 12 ya kurejesha',
      AppLanguage.ur: 'میرے 12 ریکوری الفاظ دیکھیں',
    },
    'reveal_words_subtitle': <AppLanguage, String>{
      AppLanguage.en:
          'Write these words down on paper. Never screenshot or share them.',
      AppLanguage.fr:
          'Notez ces mots sur papier. Ne faites jamais de capture et ne les partagez pas.',
      AppLanguage.sw:
          'Andika maneno haya kwenye karatasi. Usipige picha ya skrini wala kuyashiriki.',
      AppLanguage.ur:
          'یہ الفاظ کاغذ پر لکھ لیں۔ کبھی اسکرین شاٹ نہ لیں اور نہ کسی سے شیئر کریں۔',
    },
    'reveal_words_countdown': <AppLanguage, String>{
      AppLanguage.en: 'Hides in {s}s',
      AppLanguage.fr: 'Masqué dans {s}s',
      AppLanguage.sw: 'Yatafichwa baada ya sekunde {s}',
      AppLanguage.ur: '{s} سیکنڈ میں چھپ جائے گا',
    },
    'onboarding_name_title': <AppLanguage, String>{
      AppLanguage.en: 'What should neighbors call you?',
      AppLanguage.fr: 'Comment vos voisins doivent-ils vous appeler ?',
      AppLanguage.sw: 'Majirani wakuite nani?',
      AppLanguage.ur: 'پڑوسی آپ کو کیا بلائیں؟',
    },
    'onboarding_name_label': <AppLanguage, String>{
      AppLanguage.en: 'Display name',
      AppLanguage.fr: "Nom d'affichage",
      AppLanguage.sw: 'Jina la kuonyesha',
      AppLanguage.ur: 'ظاہری نام',
    },
    'onboarding_name_skip': <AppLanguage, String>{
      AppLanguage.en: 'Skip for now',
      AppLanguage.fr: 'Passer pour le moment',
      AppLanguage.sw: 'Ruka kwa sasa',
      AppLanguage.ur: 'فی الحال چھوڑ دیں',
    },
    'onboarding_name_continue': <AppLanguage, String>{
      AppLanguage.en: 'Continue',
      AppLanguage.fr: 'Continuer',
      AppLanguage.sw: 'Endelea',
      AppLanguage.ur: 'جاری رکھیں',
    },
    'shop_setup_cta': <AppLanguage, String>{
      AppLanguage.en: 'Set up my Shop Wallet',
      AppLanguage.fr: 'Configurer mon portefeuille Boutique',
      AppLanguage.sw: 'Weka Pochi ya Duka langu',
      AppLanguage.ur: 'میرا دکان والیٹ سیٹ اپ کریں',
    },
    'shop_setup_subtitle': <AppLanguage, String>{
      AppLanguage.en:
          'Create your dedicated shop wallet and POS counter for customer payments.',
      AppLanguage.fr:
          'Créez votre portefeuille boutique et caisse POS dédiés aux clients.',
      AppLanguage.sw:
          'Unda pochi ya duka lako na kaunta ya malipo ya wateja.',
      AppLanguage.ur:
          'گاہکوں کی ادائیگیوں کے لیے اپنا علیحدہ دکان والیٹ اور POS کاؤنٹر بنائیں۔',
    },
    'external_receive_banner': <AppLanguage, String>{
      AppLanguage.en:
          'Lightning payments route to {external}; instant peer & on-chain route to your Kijiji wallet.',
      AppLanguage.fr:
          'Les paiements Lightning vont vers {external} ; les paiements instantanés et on-chain vont vers Kijiji.',
      AppLanguage.sw:
          'Malipo ya Lightning yanaenda kwa {external}; malipo ya papo hapo na on-chain yanaenda kwenye pochi yako ya Kijiji.',
      AppLanguage.ur:
          'لائٹننگ ادائیگیاں {external} پر جائیں گی؛ فوری اور آن چین ادائیگیاں آپ کے Kijiji والیٹ میں آئیں گی۔',
    },
    'admin_invite_title': <AppLanguage, String>{
      AppLanguage.en: 'Generate Admin Invite Code',
      AppLanguage.fr: "Générer un code d'invitation Admin",
      AppLanguage.sw: 'Unda Msimbo wa Mwaliko wa Msimamizi',
      AppLanguage.ur: 'ایڈمن دعوتی کوڈ بنائیں',
    },
    'admin_invite_subtitle': <AppLanguage, String>{
      AppLanguage.en:
          'Create a single-use remote invite link for a verified role.',
      AppLanguage.fr:
          "Créez un lien d'invitation unique à distance pour un rôle vérifié.",
      AppLanguage.sw:
          'Unda kiungo cha mwaliko wa mbali cha matumizi moja.',
      AppLanguage.ur:
          'تصدیق شدہ کردار کے لیے ایک بار استعمال ہونے والا دعوتی لنک بنائیں۔',
    },
    'admin_invite_copy_code': <AppLanguage, String>{
      AppLanguage.en: 'Copy Code',
      AppLanguage.fr: 'Copier le code',
      AppLanguage.sw: 'Nakili Msimbo',
      AppLanguage.ur: 'کوڈ کاپی کریں',
    },
    'physical_qr_generate_fresh': <AppLanguage, String>{
      AppLanguage.en: 'Generate Fresh QR',
      AppLanguage.fr: 'Générer un nouveau QR',
      AppLanguage.sw: 'Unda QR Mpya',
      AppLanguage.ur: 'نیا QR بنائیں',
    },
    'physical_qr_in_person_only': <AppLanguage, String>{
      AppLanguage.en:
          'In-person only · Show this QR directly to your neighbor. Expires in {s}s.',
      AppLanguage.fr:
          'En personne uniquement · Montrez ce QR à votre voisin. Expire dans {s}s.',
      AppLanguage.sw:
          'Ana kwa ana pekee · Onyesha QR hii kwa jirani yako. Inaisha baada ya sekunde {s}.',
      AppLanguage.ur:
          'صرف روبرو · یہ QR اپنے پڑوسی کو دکھائیں۔ {s} سیکنڈ میں ختم ہو جائے گا۔',
    },
    'physical_qr_expired': <AppLanguage, String>{
      AppLanguage.en: 'QR expired. Generate a fresh QR to invite a neighbor.',
      AppLanguage.fr: 'QR expiré. Générez un nouveau QR pour inviter un voisin.',
      AppLanguage.sw: 'QR imeisha muda. Unda QR mpya kumwalika jirani.',
      AppLanguage.ur: 'QR کی مدت ختم ہو گئی۔ پڑوسی کو مدعو کرنے کے لیے نیا QR بنائیں۔',
    },
    'filter_label': <AppLanguage, String>{
      AppLanguage.en: 'Filter',
      AppLanguage.fr: 'Filtrer',
      AppLanguage.sw: 'Chuja',
      AppLanguage.ur: 'فلٹر',
    },
    'clear_filters': <AppLanguage, String>{
      AppLanguage.en: 'Clear filters',
      AppLanguage.fr: 'Effacer les filtres',
      AppLanguage.sw: 'Ondoa vichujio',
      AppLanguage.ur: 'فلٹر صاف کریں',
    },
    'quoted_note_unavailable': <AppLanguage, String>{
      AppLanguage.en: 'Quoted note unavailable',
      AppLanguage.fr: 'Note citée indisponible',
      AppLanguage.sw: 'Ujumbe ulionukuliwa haupatikani',
      AppLanguage.ur: 'حوالہ شدہ نوٹ دستیاب نہیں ہے',
    },
    'show_more': <AppLanguage, String>{
      AppLanguage.en: 'Show more',
      AppLanguage.fr: 'Afficher plus',
      AppLanguage.sw: 'Onyesha zaidi',
      AppLanguage.ur: 'مزید دکھائیں',
    },
    'show_less': <AppLanguage, String>{
      AppLanguage.en: 'Show less',
      AppLanguage.fr: 'Afficher moins',
      AppLanguage.sw: 'Onyesha kidogo',
      AppLanguage.ur: 'کم دکھائیں',
    },
    'cached_rate_note': <AppLanguage, String>{
      AppLanguage.en: 'Cached rate',
      AppLanguage.fr: 'Taux en cache',
      AppLanguage.sw: 'Kiwango kilichohifadhiwa',
      AppLanguage.ur: 'محفوظ شدہ شرح',
    },
    'outbox_queue_title': <AppLanguage, String>{
      AppLanguage.en: 'Pending Sync Queue',
      AppLanguage.fr: "File d'attente de synchronisation",
      AppLanguage.sw: 'Foleni ya Usawazishaji',
      AppLanguage.ur: 'زیر التواء سنک قطار',
    },
    'outbox_clear_item': <AppLanguage, String>{
      AppLanguage.en: 'Remove',
      AppLanguage.fr: 'Retirer',
      AppLanguage.sw: 'Ondoa',
      AppLanguage.ur: 'ہٹائیں',
    },
    'deeplink_confirm_join_title': <AppLanguage, String>{
      AppLanguage.en: 'Join Community?',
      AppLanguage.fr: 'Rejoindre la communauté ?',
      AppLanguage.sw: 'Jiunge na Jamii?',
      AppLanguage.ur: 'کمیونٹی میں شامل ہوں؟',
    },
    'deeplink_confirm_join_body': <AppLanguage, String>{
      AppLanguage.en: 'You opened an invite link for {host}. Would you like to join?',
      AppLanguage.fr: "Vous avez ouvert un lien d'invitation pour {host}. Voulez-vous rejoindre ?",
      AppLanguage.sw: 'Umefungua kiungo cha mwaliko kwa {host}. Ungependa kujiunga?',
      AppLanguage.ur: 'آپ نے {host} کے لیے دعوتی لنک کھولا ہے۔ کیا آپ شامل ہونا چاہتے ہیں؟',
    },
    'err_admin_invite_denied': <AppLanguage, String>{
      AppLanguage.en: 'Only community admins can create invite codes for this role.',
      AppLanguage.fr: 'Seuls les administrateurs peuvent créer des codes pour ce rôle.',
      AppLanguage.sw: 'Wasimamizi wa jamii pekee wanaweza kuunda misimbo kwa jukumu hili.',
      AppLanguage.ur: 'صرف کمیونٹی ایڈمن اس کردار کے لیے دعوتی کوڈ بنا سکتے ہیں۔',
    },
    'continue_cta': <AppLanguage, String>{
      AppLanguage.en: 'Continue',
      AppLanguage.fr: 'Continuer',
      AppLanguage.sw: 'Endelea',
      AppLanguage.ur: 'جاری رکھیں',
    },
    'filter_button': <AppLanguage, String>{
      AppLanguage.en: 'Filter',
      AppLanguage.fr: 'Filtrer',
      AppLanguage.sw: 'Chuja',
      AppLanguage.ur: 'فلٹر',
    },
    'filter_sheet_title': <AppLanguage, String>{
      AppLanguage.en: 'Filter & Search',
      AppLanguage.fr: 'Filtrer et rechercher',
      AppLanguage.sw: 'Chuja na Tafuta',
      AppLanguage.ur: 'فلٹر اور تلاش',
    },
    'manual_fallback_paste': <AppLanguage, String>{
      AppLanguage.en: 'Paste manually',
      AppLanguage.fr: 'Coller manuellement',
      AppLanguage.sw: 'Bandika mwenyewe',
      AppLanguage.ur: 'خود پیسٹ کریں',
    },
    'pay_cta': <AppLanguage, String>{
      AppLanguage.en: 'Pay',
      AppLanguage.fr: 'Payer',
      AppLanguage.sw: 'Lipa',
      AppLanguage.ur: 'ادائیگی کریں',
    },
    'pay_paid': <AppLanguage, String>{
      AppLanguage.en: 'Paid',
      AppLanguage.fr: 'Payé',
      AppLanguage.sw: 'Imelipwa',
      AppLanguage.ur: 'ادا کر دیا گیا',
    },
    'restore_option_full_subtitle': <AppLanguage, String>{
      AppLanguage.en: 'Restore your community profile, chats, and optional 12-word Bitcoin wallet using your private backup key.',
      AppLanguage.fr: 'Restaurez votre profil, vos discussions et votre portefeuille Bitcoin (12 mots) avec votre clé de sauvegarde.',
      AppLanguage.sw: 'Rejesha wasifu wako, gumzo, na pochi ya Bitcoin ya maneno 12 kwa ufunguo wako wa nakala rudufu.',
      AppLanguage.ur: 'اپنی بیک اپ کلید کے ذریعے اپنا پروفائل، چیٹس اور 12 الفاظ والا بٹ کوائن والٹ بحال کریں۔',
    },
    'restore_option_wallet_only_subtitle': <AppLanguage, String>{
      AppLanguage.en: 'Restore your Bitcoin balance using your 12 recovery words and start fresh with a new community profile.',
      AppLanguage.fr: 'Restaurez votre solde Bitcoin avec vos 12 mots de récupération et démarrez un nouveau profil.',
      AppLanguage.sw: 'Rejesha salio lako la Bitcoin kwa maneno yako 12 ya urejeshaji na uanze na wasifu mpya.',
      AppLanguage.ur: 'اپنے 12 بحالی الفاظ سے اپنا بٹ کوائن بیلنس بحال کریں اور نئے پروفائل سے آغاز کریں۔',
    },
    'physical_qr_face_to_face_note': <AppLanguage, String>{
      AppLanguage.en: 'Show this QR face-to-face to a neighbor standing beside you. No GPS or location is ever collected, and each single-use invite expires automatically after 90 seconds.',
      AppLanguage.fr: 'Montrez ce QR en personne à un voisin près de vous. Aucune donnée GPS n’est collectée et chaque invitation expire après 90 secondes.',
      AppLanguage.sw: 'Onyesha msimbo huu ana kwa ana kwa jirani aliye karibu nawe. Hakuna GPS inayokusanywa na mwaliko huu huisha baada ya sekunde 90.',
      AppLanguage.ur: 'یہ کیو آر کوڈ اپنے قریب کھڑے پڑوسی کو روبرو دکھائیں۔ کوئی جی پی ایس محفوظ نہیں ہوتا اور یہ دعوت نامہ 90 سیکنڈ بعد خود ختم ہو جاتا ہے۔',
    },
    'physical_qr_expires_in_s': <AppLanguage, String>{
      AppLanguage.en: 'Expires in {s}s',
      AppLanguage.fr: 'Expire dans {s} s',
      AppLanguage.sw: 'Itaisha baada ya sekunde {s}',
      AppLanguage.ur: '{s} سیکنڈ میں ختم',
    },
    'physical_qr_generating': <AppLanguage, String>{
      AppLanguage.en: 'Generating invite QR…',
      AppLanguage.fr: 'Création du QR d’invitation…',
      AppLanguage.sw: 'Inaunda msimbo wa mwaliko…',
      AppLanguage.ur: 'دعوتی کیو آر تیار کیا جا رہا ہے…',
    },
    'physical_qr_show_manual': <AppLanguage, String>{
      AppLanguage.en: 'Show manual code',
      AppLanguage.fr: 'Afficher le code manuel',
      AppLanguage.sw: 'Onyesha msimbo wa kuandika',
      AppLanguage.ur: 'دستی کوڈ دکھائیں',
    },
    'physical_qr_hide_manual': <AppLanguage, String>{
      AppLanguage.en: 'Hide manual code',
      AppLanguage.fr: 'Masquer le code manuel',
      AppLanguage.sw: 'Ficha msimbo wa kuandika',
      AppLanguage.ur: 'دستی کوڈ چھپائیں',
    },
    'onboarding_name_subtitle': <AppLanguage, String>{
      AppLanguage.en: 'Adding your name helps neighbors recognize you in Townsquare and Chats. You can change it anytime.',
      AppLanguage.fr: 'Ajouter votre nom aide vos voisins à vous reconnaître. Vous pouvez le modifier à tout moment.',
      AppLanguage.sw: 'Kuongeza jina lako husaidia majirani kukutambua. Unaweza kulibadilisha wakati wowote.',
      AppLanguage.ur: 'اپنا نام شامل کرنے سے پڑوسیوں کو آپ کو پہچاننے میں آسانی ہوگی۔ آپ اسے کبھی بھی تبدیل کر سکتے ہیں۔',
    },
    'onboarding_name_hint': <AppLanguage, String>{
      AppLanguage.en: 'e.g. Amina',
      AppLanguage.fr: 'ex. Amina',
      AppLanguage.sw: 'k.m. Amina',
      AppLanguage.ur: 'مثلاً آمنہ',
    },
    'filter_all': <AppLanguage, String>{
      AppLanguage.en: 'All',
      AppLanguage.fr: 'Tout',
      AppLanguage.sw: 'Zote',
      AppLanguage.ur: 'سب',
    },
    'filter_discounts': <AppLanguage, String>{
      AppLanguage.en: 'Discounts',
      AppLanguage.fr: 'Offres',
      AppLanguage.sw: 'Punguzo',
      AppLanguage.ur: 'رعایتیں',
    },
    'filter_photos': <AppLanguage, String>{
      AppLanguage.en: 'Photos',
      AppLanguage.fr: 'Photos',
      AppLanguage.sw: 'Picha',
      AppLanguage.ur: 'تصاویر',
    },
    'filter_events': <AppLanguage, String>{
      AppLanguage.en: 'Events',
      AppLanguage.fr: 'Événements',
      AppLanguage.sw: 'Matukio',
      AppLanguage.ur: 'تقریبات',
    },
    'filter_saved': <AppLanguage, String>{
      AppLanguage.en: 'Saved',
      AppLanguage.fr: 'Enregistrés',
      AppLanguage.sw: 'Zilizohifadhiwa',
      AppLanguage.ur: 'محفوظ شدہ',
    },
    'filter_24h': <AppLanguage, String>{
      AppLanguage.en: '24h',
      AppLanguage.fr: '24 h',
      AppLanguage.sw: 'Saa 24',
      AppLanguage.ur: '24 گھنٹے',
    },
    'filter_search_hint': <AppLanguage, String>{
      AppLanguage.en: 'Search posts or #hashtag…',
      AppLanguage.fr: 'Rechercher des publications ou #mot-clic…',
      AppLanguage.sw: 'Tafuta machapisho au #hashtag…',
      AppLanguage.ur: 'پوسٹس یا #ہیش ٹیگ تلاش کریں…',
    },
    'rate_timeframe_1d': <AppLanguage, String>{
      AppLanguage.en: '1 day Bitcoin rate history',
      AppLanguage.fr: 'Historique Bitcoin sur 1 jour',
      AppLanguage.sw: 'Historia ya kiwango cha Bitcoin siku 1',
      AppLanguage.ur: '1 دن کی بٹ کوائن شرح کی تاریخ',
    },
    'rate_timeframe_1w': <AppLanguage, String>{
      AppLanguage.en: '1 week Bitcoin rate history',
      AppLanguage.fr: 'Historique Bitcoin sur 1 semaine',
      AppLanguage.sw: 'Historia ya kiwango cha Bitcoin wiki 1',
      AppLanguage.ur: '1 ہفتے کی بٹ کوائن شرح تاریخ',
    },
    'rate_timeframe_1m': <AppLanguage, String>{
      AppLanguage.en: '1 month Bitcoin rate history',
      AppLanguage.fr: 'Historique Bitcoin sur 1 mois',
      AppLanguage.sw: 'Historia ya kiwango cha Bitcoin mwezi 1',
      AppLanguage.ur: '1 ماہ کی بٹ کوائن شرح تاریخ',
    },
    'rate_timeframe_1y': <AppLanguage, String>{
      AppLanguage.en: '1 year Bitcoin rate history',
      AppLanguage.fr: 'Historique Bitcoin sur 1 an',
      AppLanguage.sw: 'Historia ya kiwango cha Bitcoin mwaka 1',
      AppLanguage.ur: '1 سال کی بٹ کوائن شرح تاریخ',
    },
    'my_kijiji_id_title': <AppLanguage, String>{
      AppLanguage.en: 'My Kijiji ID',
      AppLanguage.fr: 'Mon identifiant Kijiji',
      AppLanguage.sw: 'Kitambulisho Changu cha Kijiji',
      AppLanguage.ur: 'میری کیجیجی آئی ڈی',
    },
    'my_kijiji_id_subtitle': <AppLanguage, String>{
      AppLanguage.en: 'Share this public ID so neighbors can find or message you.',
      AppLanguage.fr: 'Partagez cet identifiant public pour que vos voisins vous trouvent.',
      AppLanguage.sw: 'Shiriki kitambulisho hiki ili majirani wakupate au kukutumia ujumbe.',
      AppLanguage.ur: 'یہ عوامی آئی ڈی شیئر کریں تاکہ پڑوسی آپ کو تلاش کر سکیں یا پیغام بھیج سکیں۔',
    },
    'copy_id_btn': <AppLanguage, String>{
      AppLanguage.en: 'Copy ID',
      AppLanguage.fr: 'Copier l’ID',
      AppLanguage.sw: 'Nakili Kitambulisho',
      AppLanguage.ur: 'آئی ڈی کاپی کریں',
    },
    'id_copied_toast': <AppLanguage, String>{
      AppLanguage.en: 'Kijiji ID copied',
      AppLanguage.fr: 'Identifiant Kijiji copié',
      AppLanguage.sw: 'Kitambulisho cha Kijiji kimenakiliwa',
      AppLanguage.ur: 'کیجیجی آئی ڈی کاپی ہو گئی',
    },
    'outbox_queue_empty': <AppLanguage, String>{
      AppLanguage.en: 'All messages and posts are synced.',
      AppLanguage.fr: 'Tous les messages et publications sont synchronisés.',
      AppLanguage.sw: 'Ujumbe na machapisho yote yamesawazishwa.',
      AppLanguage.ur: 'تمام پیغامات اور پوسٹس سنک ہو چکی ہیں۔',
    },
    'outbox_local_label': <AppLanguage, String>{
      AppLanguage.en: 'Community',
      AppLanguage.fr: 'Communauté',
      AppLanguage.sw: 'Jumuiya',
      AppLanguage.ur: 'کمیونٹی',
    },
    'outbox_public_label': <AppLanguage, String>{
      AppLanguage.en: 'Public',
      AppLanguage.fr: 'Public',
      AppLanguage.sw: 'Umma',
      AppLanguage.ur: 'عوامی',
    },
    'payment_address_section': <AppLanguage, String>{
      AppLanguage.en: 'Payment Address',
      AppLanguage.fr: 'Adresse de paiement',
      AppLanguage.sw: 'Anwani ya Malipo',
      AppLanguage.ur: 'ادائیگی کا پتہ',
    },
    'confidential_reports_title': <AppLanguage, String>{
      AppLanguage.en: 'Confidential Reports',
      AppLanguage.fr: 'Signalements confidentiels',
      AppLanguage.sw: 'Ripoti za Siri',
      AppLanguage.ur: 'خفیہ رپورٹس',
    },
    'confidential_reports_subtitle': <AppLanguage, String>{
      AppLanguage.en: 'Review private member safety reports',
      AppLanguage.fr: 'Examiner les signalements privés des membres',
      AppLanguage.sw: 'Kagua ripoti za faragha za usalama za wanachama',
      AppLanguage.ur: 'اراکین کی نجی حفاظتی رپورٹس کا جائزہ لیں',
    },
    'offline_lesson_badge': <AppLanguage, String>{
      AppLanguage.en: 'OFFLINE LESSON',
      AppLanguage.fr: 'LEÇON HORS LIGNE',
      AppLanguage.sw: 'SOMO LA NJE YA MTANDAO',
      AppLanguage.ur: 'آف لائن سبق',
    },
    'quiz_locked_passed': <AppLanguage, String>{
      AppLanguage.en: 'Quiz passed · Answers locked',
      AppLanguage.fr: 'Quiz réussi · Réponses verrouillées',
      AppLanguage.sw: 'Jaribio limefaulu · Majibu yamefungwa',
      AppLanguage.ur: 'کوئز پاس · جوابات لاک ہیں',
    },
    'tourist_mode_banner': <AppLanguage, String>{
      AppLanguage.en: 'Visiting as a guest (Tourist). You can browse, attend open classes, and message verified merchants or stewards.',
      AppLanguage.fr: 'Visite en tant qu’invité (Touriste). Vous pouvez parcourir, suivre les cours ouverts et contacter les commerçants ou responsables vérifiés.',
      AppLanguage.sw: 'Unatembelea kama mgeni (Mtalii). Unaweza kuvinjari, kusoma masomo ya wazi, na kuwasiliana na wafanyabiashara au wasimamizi waliothibitishwa.',
      AppLanguage.ur: 'آپ مہمان (سیاح) کے طور پر وزٹ کر رہے ہیں۔ آپ براؤز کر سکتے ہیں، کھلے اسباق دیکھ سکتے ہیں اور تصدیق شدہ تاجروں یا منتظمین کو پیغام بھیج سکتے ہیں۔',
    },
    'switch_community_title': <AppLanguage, String>{
      AppLanguage.en: 'Switch Community',
      AppLanguage.fr: 'Changer de communauté',
      AppLanguage.sw: 'Badilisha Jumuiya',
      AppLanguage.ur: 'کمیونٹی تبدیل کریں',
    },
    'report_reply': <AppLanguage, String>{
      AppLanguage.en: 'Report reply',
      AppLanguage.fr: 'Signaler la réponse',
      AppLanguage.sw: 'Ripoti jibu',
      AppLanguage.ur: 'جواب رپورٹ کریں',
    },
    'mute_author': <AppLanguage, String>{
      AppLanguage.en: 'Mute author',
      AppLanguage.fr: 'Masquer l’auteur',
      AppLanguage.sw: 'Nyamazisha mwandishi',
      AppLanguage.ur: 'مصنف کو میوٹ کریں',
    },
    'pick_event_date': <AppLanguage, String>{
      AppLanguage.en: 'Pick Date',
      AppLanguage.fr: 'Choisir la date',
      AppLanguage.sw: 'Chagua Tarehe',
      AppLanguage.ur: 'تاریخ منتخب کریں',
    },
    'pick_event_time': <AppLanguage, String>{
      AppLanguage.en: 'Pick Time',
      AppLanguage.fr: 'Choisir l’heure',
      AppLanguage.sw: 'Chagua Saa',
      AppLanguage.ur: 'وقت منتخب کریں',
    },
    'custom_discount_label': <AppLanguage, String>{
      AppLanguage.en: 'Custom Discount % (1–99)',
      AppLanguage.fr: 'Remise personnalisée % (1–99)',
      AppLanguage.sw: 'Punguzo Maalum % (1–99)',
      AppLanguage.ur: 'حسب ضرورت ڈسکاؤنٹ % (1–99)',
    },
    'err_settings_action_failed': <AppLanguage, String>{
      AppLanguage.en: 'Could not complete this setting update. Please check your input and try again.',
      AppLanguage.fr: 'Impossible de terminer cette mise à jour. Vérifiez votre saisie et réessayez.',
      AppLanguage.sw: 'Imeshindwa kukamilisha mabadiliko haya. Kagua ulichoandika kisha ujaribu tena.',
      AppLanguage.ur: 'یہ سیٹنگ اپ ڈیٹ مکمل نہیں ہو سکی۔ براہ کرم اپنا اندراج چیک کر کے دوبارہ کوشش کریں۔',
    },
    'err_blossom_url_invalid': <AppLanguage, String>{
      AppLanguage.en: 'Enter a valid public HTTPS media server address.',
      AppLanguage.fr: 'Saisissez une adresse publique HTTPS valide pour le serveur média.',
      AppLanguage.sw: 'Weka anwani sahihi ya umma ya HTTPS ya seva ya midia.',
      AppLanguage.ur: 'ایک درست عوامی HTTPS میڈیا سرور پتہ درج کریں۔',
    },
    'err_reset_confirmation_invalid': <AppLanguage, String>{
      AppLanguage.en: 'Confirm backup acknowledgment, type RESET, and enter your Spend PIN.',
      AppLanguage.fr: 'Confirmez la sauvegarde, saisissez RESET et entrez votre code PIN.',
      AppLanguage.sw: 'Thibitisha nakala rudufu, andika RESET, kisha weka PIN yako ya matumizi.',
      AppLanguage.ur: 'بیک اپ کی تصدیق کریں، RESET ٹائپ کریں، اور اپنا اسپینڈ پن درج کریں۔',
    },
  };

  /// All registered localization keys.
  static Iterable<String> get keys => _strings.keys;

  /// Honest display label for the Settings language picker (`P1-10`).
  static String languagePickerLabel(AppLanguage lang) {
    switch (lang) {
      case AppLanguage.en:
        return 'English';
      case AppLanguage.fr:
        return 'Français (Beta)';
      case AppLanguage.sw:
        return 'Kiswahili (Beta)';
      case AppLanguage.ur:
        return 'اردو (Beta)';
    }
  }

  /// Resolves a localized string for [lang] and [key], falling back cleanly to English.
  static String t(AppLanguage lang, String key) {
    return _strings[key]?[lang] ?? _strings[key]?[AppLanguage.en] ?? key;
  }

  /// Backward-compatible alias delegating directly to [t].
  static String tabLabel(AppLanguage lang, String key) => t(lang, key);
}

/// Resolves [AppLanguage] from an explicit argument or ambient [Localizations].
AppLanguage resolveAppLanguage(
  BuildContext context, [
  AppLanguage? explicit,
]) {
  if (explicit != null) return explicit;
  final String? code = Localizations.maybeLocaleOf(context)?.languageCode;
  switch (code?.toLowerCase()) {
    case 'fr':
      return AppLanguage.fr;
    case 'sw':
      return AppLanguage.sw;
    case 'ur':
      return AppLanguage.ur;
    case 'en':
    default:
      return AppLanguage.en;
  }
}

/// Shared 4-locale (`en`/`fr`/`sw`/`ur`) wallet & zap error mapper (`DC-FC3-08`).
///
/// Strictly translates canonical Rust/facade `ErrorCode` values into calm user copy
/// with ZERO raw `WALLET_*` codes or raw internal `res.message` leaks.
String friendlyWalletErrorMessage(
  AppLanguage lang,
  String? errorCode, [
  String? fallback,
  bool isZap = false,
]) {
  final String normalized = (errorCode ?? '').trim().toUpperCase();
  switch (normalized) {
    case 'WALLET_SSP_UNREACHABLE':
    case 'RELAY_UNREACHABLE':
    case 'WALLET_OFFLINE':
      return AppStrings.t(lang, 'err_wallet_ssp_unreachable');
    case 'WALLET_FEE_EXCEEDS_CAP':
      return AppStrings.t(lang, 'err_wallet_fee_exceeds_cap');
    case 'WALLET_INSUFFICIENT_BALANCE':
      return AppStrings.t(
        lang,
        isZap
            ? 'err_wallet_insufficient_balance_zap'
            : 'err_wallet_insufficient_balance',
      );
    case 'WALLET_BACKUP_REQUIRED':
      return AppStrings.t(lang, 'err_wallet_backup_required');
    case 'WALLET_DUST_EXIT_WARNING':
      return AppStrings.t(lang, 'err_wallet_dust_exit_warning');
    case 'WALLET_ONCHAIN_DUST_BELOW_MIN':
      return AppStrings.t(lang, 'err_wallet_onchain_dust_below_min');
    case 'WALLET_DUPLICATE_PAYMENT_GUARD':
      return AppStrings.t(
        lang,
        isZap
            ? 'err_wallet_duplicate_zap_guard'
            : 'err_wallet_duplicate_payment_guard',
      );
    case 'WALLET_PAYMENT_TARGET_MISMATCH':
    case 'WALLET_ZAP_RECEIPT_INVALID':
    case 'WALLET_INVOICE_MALFORMED':
    case 'WALLET_INVOICE_EXPIRED':
      return AppStrings.t(lang, 'err_wallet_payment_target_mismatch');
    case 'WALLET_PENDING_VERIFICATION':
      return AppStrings.t(lang, 'err_wallet_pending_verification');
    case 'MERCHANT_POS_PAYOUT_EDIT_FORBIDDEN':
      return AppStrings.t(lang, 'err_merchant_pos_payout_edit_forbidden');
    case 'KEYSTORE_UNAVAILABLE':
      return AppStrings.t(
        lang,
        isZap ? 'err_keystore_unavailable_zap' : 'err_keystore_unavailable',
      );
    case 'PIN_LOCKED_COOLDOWN':
      return AppStrings.t(lang, 'err_pin_locked_cooldown');
    case 'WALLET_PAYOUT_TARGET_RECENTLY_CHANGED':
      return AppStrings.t(lang, 'err_wallet_payout_target_changed');
    case 'WALLET_PLAINTEXT_HTTP_LNURL_BLOCKED':
    case 'WALLET_LNURL_SSRF_BLOCKED':
      return AppStrings.t(lang, 'err_wallet_lnurl_blocked');
    case 'RELAY_SCOPE_LEAK_BLOCKED':
      return AppStrings.t(lang, 'err_relay_scope_leak_blocked');
    case 'PROFILE_METADATA_INVALID':
      return AppStrings.t(lang, 'err_profile_metadata_invalid');
    case 'ZERO_GPS_VIOLATION':
      return AppStrings.t(lang, 'err_zero_gps_violation');
    case 'RELAY_CHANNEL_ACL_DENIED':
      return AppStrings.t(lang, 'err_admin_invite_denied');
    case 'CAMERA_PERMISSION_DENIED':
      return AppStrings.t(lang, 'qr_camera_denied');
    case 'CAMERA_UNAVAILABLE':
      return AppStrings.t(lang, 'qr_camera_unavailable');
    case 'QR_PAYLOAD_REJECTED':
      return AppStrings.t(lang, 'qr_payload_rejected');
    case 'QR_KEY_IN_WRONG_MODE':
      return AppStrings.t(lang, 'qr_key_wrong_mode');
    case 'BIOMETRIC_INVALIDATED':
      return AppStrings.t(lang, 'biometric_invalidated_banner');
    case 'MEDIA_URL_BLOCKED':
    case 'PUBLIC_BLOSSOM_URL_INVALID':
    case 'BLOSSOM_URL_BLOCKED':
      return AppStrings.t(lang, 'err_blossom_url_invalid');
    case 'RESET_CONFIRMATION_REQUIRED':
    case 'INVALID_RESET_PHRASE':
      return AppStrings.t(lang, 'err_reset_confirmation_invalid');
    case 'MERCHANT_DELEGATION_REVOKED':
      return AppStrings.t(lang, 'pos_delegation_unbound_error');
    default:
      // Fail-closed: NEVER echo raw `res.message`, internal details, or `WALLET_*` codes.
      assert(fallback == null || fallback.isNotEmpty || fallback.isEmpty);
      return AppStrings.t(
        lang,
        isZap ? 'err_zap_generic' : 'err_wallet_generic',
      );
  }
}
