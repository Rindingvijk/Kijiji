package org.kijiji.community

import android.os.Bundle
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import org.kijiji.community.security.KeystoreVaultBridge
import org.kijiji.community.security.ScreenSecurityGuard

class MainActivity : FlutterActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ScreenSecurityGuard.applyDefaultProtection(window)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        ScreenSecurityGuard.bindMethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            window,
        )
        KeystoreVaultBridge.register(
            flutterEngine.dartExecutor.binaryMessenger,
            applicationContext,
        )
    }
}
