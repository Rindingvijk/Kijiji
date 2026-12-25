package org.kijiji.community

import android.content.Intent
import android.os.Bundle
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import org.kijiji.community.media.ClassroomMediaBridge
import org.kijiji.community.media.ExternalLinkBridge
import org.kijiji.community.media.MediaPickerBridge
import org.kijiji.community.security.AdminLoginDeepLinkBridge
import org.kijiji.community.security.KeystoreVaultBridge
import org.kijiji.community.security.ScreenSecurityGuard

class MainActivity : FlutterActivity() {
    private var mediaPickerBridge: MediaPickerBridge? = null
    private var classroomMediaBridge: ClassroomMediaBridge? = null
    private var externalLinkBridge: ExternalLinkBridge? = null
    private var adminLoginDeepLinkBridge: AdminLoginDeepLinkBridge? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        // Apply FLAG_SECURE + API 33+ setRecentsScreenshotEnabled(false) BEFORE super.onCreate(),
        // because FlutterActivityDelegate.onCreate invokes configureFlutterEngine() synchronously.
        ScreenSecurityGuard.applyDefaultProtection(this)
        super.onCreate(savedInstanceState)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val messenger = flutterEngine.dartExecutor.binaryMessenger
        ScreenSecurityGuard.bindMethodChannel(
            messenger,
            this,
        )
        KeystoreVaultBridge.register(
            messenger,
            applicationContext,
        )
        mediaPickerBridge?.dispose()
        mediaPickerBridge = MediaPickerBridge(this).also { bridge ->
            bridge.register(messenger)
        }
        classroomMediaBridge?.dispose()
        classroomMediaBridge = ClassroomMediaBridge().also { bridge ->
            bridge.register(messenger)
        }
        externalLinkBridge?.dispose()
        externalLinkBridge = ExternalLinkBridge(this).also { bridge ->
            bridge.register(messenger)
        }
        adminLoginDeepLinkBridge?.dispose()
        adminLoginDeepLinkBridge = AdminLoginDeepLinkBridge().also { bridge ->
            bridge.register(messenger)
            bridge.captureInitialIntent(intent)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        adminLoginDeepLinkBridge?.onNewIntent(intent)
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
        classroomMediaBridge?.dispose()
        classroomMediaBridge = null
        externalLinkBridge?.dispose()
        externalLinkBridge = null
        adminLoginDeepLinkBridge?.dispose()
        adminLoginDeepLinkBridge = null
        super.onDestroy()
    }
}
