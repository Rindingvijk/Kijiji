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
      AppLanguage.en: 'Preview Mode · Not Real Bitcoin',
      AppLanguage.fr: 'Mode aperçu · Pas de vrai Bitcoin',
      AppLanguage.sw: 'Hali ya Onyesho · Sio Bitcoin Halisi',
      AppLanguage.ur: 'پیش نظارہ موڈ · حقیقی بٹ کوائن نہیں',
    },
    'testnet_wallet_badge': <AppLanguage, String>{
      AppLanguage.en: 'Testnet Mode · Regtest',
      AppLanguage.fr: 'Mode Testnet · Regtest',
      AppLanguage.sw: 'Hali ya Majaribio · Regtest',
      AppLanguage.ur: 'ٹیسٹ نیٹ موڈ · ریگ ٹیسٹ',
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
