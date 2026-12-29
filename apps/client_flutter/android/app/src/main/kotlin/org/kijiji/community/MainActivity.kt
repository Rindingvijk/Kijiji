package org.kijiji.community

import android.content.Intent
import android.os.Bundle
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import org.kijiji.community.media.ClassroomMediaBridge
import org.kijiji.community.media.ExternalLinkBridge
import org.kijiji.community.media.MediaPickerBridge
import org.kijiji.community.security.AdminLoginDeepLinkBridge
import org.kijiji.community.security.AppDeepLinkBridge
import org.kijiji.community.security.BiometricAuthBridge
import org.kijiji.community.security.KeystoreVaultBridge
import org.kijiji.community.security.QrScannerBridge
import org.kijiji.community.security.ScreenSecurityGuard

class MainActivity : FlutterFragmentActivity() {
    private var mediaPickerBridge: MediaPickerBridge? = null
    private var classroomMediaBridge: ClassroomMediaBridge? = null
    private var externalLinkBridge: ExternalLinkBridge? = null
    private var adminLoginDeepLinkBridge: AdminLoginDeepLinkBridge? = null
    private var appDeepLinkBridge: AppDeepLinkBridge? = null
    private var qrScannerBridge: QrScannerBridge? = null
    private var biometricAuthBridge: BiometricAuthBridge? = null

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
            if (AppDeepLinkBridge.isAdminLoginIntent(intent)) {
                bridge.captureInitialIntent(intent)
            }
        }
        appDeepLinkBridge?.dispose()
        appDeepLinkBridge = AppDeepLinkBridge().also { bridge ->
            bridge.register(messenger)
            if (!AppDeepLinkBridge.isAdminLoginIntent(intent)) {
                bridge.captureInitialIntent(intent)
            }
        }
        qrScannerBridge?.dispose()
        qrScannerBridge = QrScannerBridge(this).also { bridge ->
            bridge.register(messenger)
        }
        biometricAuthBridge?.dispose()
        biometricAuthBridge = BiometricAuthBridge(this).also { bridge ->
            bridge.register(messenger)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (AppDeepLinkBridge.isAdminLoginIntent(intent)) {
            adminLoginDeepLinkBridge?.onNewIntent(intent)
        } else {
            appDeepLinkBridge?.onNewIntent(intent)
        }
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (qrScannerBridge?.onActivityResult(requestCode, resultCode, data) == true) {
            return
        }
        if (mediaPickerBridge?.onActivityResult(requestCode, resultCode, data) == true) {
            return
        }
        super.onActivityResult(requestCode, resultCode, data)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        if (qrScannerBridge?.onRequestPermissionsResult(requestCode, permissions, grantResults) == true) {
            return
        }
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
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
        appDeepLinkBridge?.dispose()
        appDeepLinkBridge = null
        qrScannerBridge?.dispose()
        qrScannerBridge = null
        biometricAuthBridge?.dispose()
        biometricAuthBridge = null
        super.onDestroy()
    }
}
