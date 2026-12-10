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

  static String tabLabel(AppLanguage lang, String key) {
    final Map<String, Map<AppLanguage, String>> table =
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
    };
    return table[key]?[lang] ?? table[key]?[AppLanguage.en] ?? key;
  }
}
