import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:material_ui/material_ui.dart';

import 'application/app_runtime_facade.dart';
import 'presentation/app_shell.dart';

void main() {
  runApp(
    SovereignCommunityApp(
      facade: FakeAppRuntimeFacade(isWebSurface: kIsWeb),
    ),
  );
}
