/// Tier-2 Web Platform Implementation for Click-to-Play YouTube No-Cookie Iframe (`ADR-0006` §9.2).
///
/// Security & CSP Invariants:
/// - Uses ONLY built-in `dart:ui_web` + `dart:js_interop` + `dart:js_interop_unsafe`
///   (ZERO `dart:html`, ZERO `package:web`, ZERO inline `style` attributes -> 100% `style-src 'self'`).
/// - Registers a view factory LAZILY ONLY when Play is clicked (`buildInlineYoutubeEmbedWidget`).
/// - Strictly validates the 11-char ID via `canonicalYoutubeNoCookieEmbedUrl` before creating
///   an `<iframe>` targeting ONLY `https://www.youtube-nocookie.com/embed/<ID>?rel=0&modestbranding=1`
///   with `referrerPolicy = 'no-referrer'` and `sandbox = 'allow-scripts allow-same-origin allow-presentation'`.

import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:ui_web' as ui_web;

import 'package:flutter/widgets.dart';

import 'lesson_markdown_parser.dart' show canonicalYoutubeNoCookieEmbedUrl;

@JS('document')
external JSObject get _document;

final Set<String> _registeredYoutubeViewTypes = <String>{};

bool get isWebInlineYoutubeEmbedAvailable => true;

Widget buildInlineYoutubeEmbedWidget({
  required String videoId,
  Key? key,
}) {
  // Fail-closed validation: throws ArgumentError if videoId is invalid.
  final String safeEmbedUrl = canonicalYoutubeNoCookieEmbedUrl(videoId);
  final String cleanId = videoId.trim();
  final String viewType = 'kijiji-yt-nocookie-$cleanId';

  if (_registeredYoutubeViewTypes.add(viewType)) {
    ui_web.platformViewRegistry.registerViewFactory(
      viewType,
      (int _) {
        final JSObject iframe =
            _document.callMethod<JSObject>('createElement'.toJS, 'iframe'.toJS);
        iframe.setProperty('src'.toJS, safeEmbedUrl.toJS);
        iframe.setProperty('width'.toJS, '100%'.toJS);
        iframe.setProperty('height'.toJS, '100%'.toJS);
        iframe.setProperty('frameBorder'.toJS, '0'.toJS);
        iframe.setProperty('referrerPolicy'.toJS, 'no-referrer'.toJS);
        iframe.setProperty(
          'allow'.toJS,
          'accelerometer; autoplay; encrypted-media; picture-in-picture; fullscreen'
              .toJS,
        );
        iframe.setProperty('allowFullscreen'.toJS, true.toJS);
        iframe.callMethod<JSAny?>(
          'setAttribute'.toJS,
          'sandbox'.toJS,
          'allow-scripts allow-same-origin allow-presentation'.toJS,
        );
        return iframe;
      },
    );
  }

  return HtmlElementView(
    key: key,
    viewType: viewType,
  );
}
