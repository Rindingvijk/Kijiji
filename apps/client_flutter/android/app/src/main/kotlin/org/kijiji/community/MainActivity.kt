package org.kijiji.community

import android.content.Intent
import android.os.Bundle
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import org.kijiji.community.media.MediaPickerBridge
import org.kijiji.community.security.KeystoreVaultBridge
import org.kijiji.community.security.ScreenSecurityGuard

class MainActivity : FlutterActivity() {
    private var mediaPickerBridge: MediaPickerBridge? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        // Apply FLAG_SECURE + API 33+ setRecentsScreenshotEnabled(false) BEFORE super.onCreate(),
        // because FlutterActivityDelegate.onCreate invokes configureFlutterEngine() synchronously.
        ScreenSecurityGuard.applyDefaultProtection(this)
        super.onCreate(savedInstanceState)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        ScreenSecurityGuard.bindMethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            this,
        )
        KeystoreVaultBridge.register(
            flutterEngine.dartExecutor.binaryMessenger,
            applicationContext,
        )
        mediaPickerBridge?.dispose()
        mediaPickerBridge = MediaPickerBridge(this).also { bridge ->
            bridge.register(flutterEngine.dartExecutor.binaryMessenger)
        }
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (mediaPickerBridge?.onActivityResult(requestCode, resultCode, data) == true) {
            return
        }
        super.onActivityResult(requestCode, resultCode, data)
    }

    override fun onDestroy() {
        mediaPickerBridge?.dispose()
        mediaPickerBridge = null
        super.onDestroy()
    }
}
