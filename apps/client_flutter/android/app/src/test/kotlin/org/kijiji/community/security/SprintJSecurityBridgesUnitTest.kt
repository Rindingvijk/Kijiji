package org.kijiji.community.security

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure-Kotlin JVM unit tests for Sprint J Android security bridges (`QA-SJ-04`, `SEC-SJ-01/02/03`).
 *
 * Uses strictly synthetic non-secret test vectors and tests every pure fail-closed parser,
 * mode-partitioned QR allowlist, deep-link validator, and biometric slot/PIN/AAD invariant
 * without requiring an Android emulator or network access.
 */
class SprintJSecurityBridgesUnitTest {

    // -------------------------------------------------------------------------
    // 1. QrScannerBridge — Mode-Partitioned Allowlists & Wrong-Mode Key Guards
    // -------------------------------------------------------------------------

    @Test
    fun qrPaymentModeAcceptsLightningBitcoinSparkLnurlBareBech32AndLud16() {
        val validCases = listOf(
            "lightning:lnbc100n1pj9x7pp5qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.001",
            "spark:spark1pgss8qqqqqqqqqqqqqqqqqqqqqqqq",
            "sparkrt:sparkrt1pgss8qqqqqqqqqqqqqqqqqqqqqqqq",
            "spark1pgss8qqqqqqqqqqqqqqqqqqqqqqqq",
            "sparkrt1pgss8qqqqqqqqqqqqqqqqqqqqqqqq",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
            "bcrt1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
            "lnbc100n1pj9x7pp5qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            "lnbcrt100n1pj9x7pp5qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            "lnurl1dp68gurn8ghj7um9wfmxjcm99e3k7mf0v9cxj0m385ekvcenxc6r2c35xvukxefcv5mkvv34x5ekzd3ev56nyd3hxqurzepexejxxepnxscrvwfnv9nxzcn9xq6xyefhvgcxxcmyxymnserxfq5fns",
            "amina@getkijiji.com",
        )
        for (raw in validCases) {
            val outcome = QrScannerBridge.validatePayloadForMode(raw, QrScannerBridge.MODE_PAYMENT)
            assertTrue(
                "Expected payment QR to be accepted: $raw",
                outcome is QrScannerBridge.ValidationOutcome.AcceptedString,
            )
        }
    }

    @Test
    fun qrPaymentModeRejectsMalformedBech32MixedCaseHtmlAndOtherModes() {
        val invalidCases = listOf(
            "",
            "bc1qInvalidMixedCase00000000000000000000",
            "bc1short",
            "bc1" + "q".repeat(95),
            "bc1q12345678901234567890", // illegal '1' in Bech32 data body
            "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4#fragment",
            "lightning:lnbc100n1<script>",
            "https://evil.example/pay",
            "nostr+community://relay.getkijiji.com?invite=inv_${"a".repeat(32)}",
            "kijiji-admin-login://v1?relay=relay.getkijiji.com&ch=qch_${"a".repeat(24)}",
            "amina@localhost",
            "amina@127.0.0.1",
            "123456@getkijiji.com",
        )
        for (raw in invalidCases) {
            val outcome = QrScannerBridge.validatePayloadForMode(raw, QrScannerBridge.MODE_PAYMENT)
            assertEquals(
                "Expected payment QR rejection for: $raw",
                QrScannerBridge.ValidationOutcome.Rejected(QrScannerBridge.ERROR_QR_PAYLOAD_REJECTED),
                outcome,
            )
        }
    }

    @Test
    fun qrNonRecoveryModesReturnWrongModeErrorForNsecNcryptsecAnd12Or24WordSeeds() {
        val syntheticNsec = "nsec1" + "q".repeat(58)
        val syntheticNcryptsec = "ncryptsec1" + "q".repeat(50)
        val syntheticSeed12 = List(12) { "abandon" }.joinToString(" ")
        val syntheticSeed24 = List(24) { "ability" }.joinToString(" ")

        val nonRecoveryModes = listOf(
            QrScannerBridge.MODE_PAYMENT,
            QrScannerBridge.MODE_JOIN,
            QrScannerBridge.MODE_ADMIN,
            QrScannerBridge.MODE_CONTACT,
        )
        val secretPayloads = listOf(
            syntheticNsec,
            "nostr:$syntheticNsec",
            syntheticNcryptsec,
            syntheticSeed12,
            syntheticSeed24,
        )

        for (mode in nonRecoveryModes) {
            for (secret in secretPayloads) {
                val outcome = QrScannerBridge.validatePayloadForMode(secret, mode)
                assertEquals(
                    "Expected QR_KEY_IN_WRONG_MODE in mode=$mode",
                    QrScannerBridge.ValidationOutcome.Rejected(QrScannerBridge.ERROR_QR_KEY_IN_WRONG_MODE),
                    outcome,
                )
            }
        }
    }

    @Test
    fun qrRecoveryKeyModeAcceptsNcryptsecAndNsecAsZeroizableByteArrayOnly() {
        val syntheticNcryptsec = "ncryptsec1" + "q".repeat(50)
        val syntheticNsec = "nsec1" + "q".repeat(58)

        val encOutcome = QrScannerBridge.validatePayloadForMode(
            syntheticNcryptsec,
            QrScannerBridge.MODE_RECOVERY_KEY,
        )
        assertTrue(encOutcome is QrScannerBridge.ValidationOutcome.AcceptedRecoveryKey)
        val encBytes = (encOutcome as QrScannerBridge.ValidationOutcome.AcceptedRecoveryKey).keyBytes
        assertArrayEquals(syntheticNcryptsec.toByteArray(Charsets.UTF_8), encBytes)
        assertEquals("AcceptedRecoveryKey(<REDACTED>)", encOutcome.toString())
        encBytes.fill(0)

        val nsecOutcome = QrScannerBridge.validatePayloadForMode(
            syntheticNsec,
            QrScannerBridge.MODE_RECOVERY_KEY,
        )
        assertTrue(nsecOutcome is QrScannerBridge.ValidationOutcome.AcceptedRecoveryKey)
        (nsecOutcome as QrScannerBridge.ValidationOutcome.AcceptedRecoveryKey).keyBytes.fill(0)

        // Plaintext 12-word seed or payment URI rejected in recovery_key mode.
        assertEquals(
            QrScannerBridge.ValidationOutcome.Rejected(QrScannerBridge.ERROR_QR_PAYLOAD_REJECTED),
            QrScannerBridge.validatePayloadForMode(
                List(12) { "abandon" }.joinToString(" "),
                QrScannerBridge.MODE_RECOVERY_KEY,
            ),
        )
        assertEquals(
            QrScannerBridge.ValidationOutcome.Rejected(QrScannerBridge.ERROR_QR_PAYLOAD_REJECTED),
            QrScannerBridge.validatePayloadForMode("amina@getkijiji.com", QrScannerBridge.MODE_RECOVERY_KEY),
        )
    }

    @Test
    fun qrJoinAdminAndContactModesEnforceStrictPartitioningAndRejectPollSecret() {
        val validJoin = "nostr+community://relay.getkijiji.com?invite=inv_${"a1".repeat(16)}"
        assertEquals(
            QrScannerBridge.ValidationOutcome.AcceptedString(validJoin),
            QrScannerBridge.validatePayloadForMode(validJoin, QrScannerBridge.MODE_JOIN),
        )
        assertEquals(
            QrScannerBridge.ValidationOutcome.Rejected(QrScannerBridge.ERROR_QR_PAYLOAD_REJECTED),
            QrScannerBridge.validatePayloadForMode(
                "nostr+community://relay.getkijiji.com?invite=inv_${"a1".repeat(16)}&poll_secret=abc",
                QrScannerBridge.MODE_JOIN,
            ),
        )

        val validAdmin = "kijiji-admin-login://v1?relay=relay.getkijiji.com&ch=qch_${"b2".repeat(12)}"
        assertEquals(
            QrScannerBridge.ValidationOutcome.AcceptedString(validAdmin),
            QrScannerBridge.validatePayloadForMode(validAdmin, QrScannerBridge.MODE_ADMIN),
        )
        assertEquals(
            QrScannerBridge.ValidationOutcome.Rejected(QrScannerBridge.ERROR_QR_PAYLOAD_REJECTED),
            QrScannerBridge.validatePayloadForMode(
                "$validAdmin&poll_secret=qps_${"c3".repeat(12)}",
                QrScannerBridge.MODE_ADMIN,
            ),
        )

        val validNpub = "npub1" + "q".repeat(58)
        assertEquals(
            QrScannerBridge.ValidationOutcome.AcceptedString(validNpub),
            QrScannerBridge.validatePayloadForMode(validNpub, QrScannerBridge.MODE_CONTACT),
        )
        assertEquals(
            QrScannerBridge.ValidationOutcome.AcceptedString("nostr:$validNpub"),
            QrScannerBridge.validatePayloadForMode("nostr:$validNpub", QrScannerBridge.MODE_CONTACT),
        )
        assertEquals(
            QrScannerBridge.ValidationOutcome.AcceptedString("juma@getkijiji.com"),
            QrScannerBridge.validatePayloadForMode("Juma@GetKijiji.COM", QrScannerBridge.MODE_CONTACT),
        )
        assertEquals(
            QrScannerBridge.ValidationOutcome.Rejected(QrScannerBridge.ERROR_QR_PAYLOAD_REJECTED),
            QrScannerBridge.validatePayloadForMode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", QrScannerBridge.MODE_CONTACT),
        )
    }

    // -------------------------------------------------------------------------
    // 2. AppDeepLinkBridge — Per-Scheme Sanitization & Admin Isolation
    // -------------------------------------------------------------------------

    @Test
    fun appDeepLinkBridgeValidatesNostrCommunityLightningBitcoinAndIgnoresAdminLogin() {
        val inviteHex = "0123456789abcdef0123456789abcdef"
        assertEquals(
            "nostr+community://relay.getkijiji.com?invite=inv_$inviteHex",
            AppDeepLinkBridge.sanitizeAppDeepLinkUri(
                "NOSTR+COMMUNITY://Relay.GetKijiji.com?invite=inv_${inviteHex.uppercase()}",
            ),
        )
        assertNotNull(
            AppDeepLinkBridge.sanitizeAppDeepLinkUri(
                "lightning:lnbc100n1pj9x7pp5qqqqqqqqqqqqqqqqqqqqqqqq",
            ),
        )
        assertNotNull(
            AppDeepLinkBridge.sanitizeAppDeepLinkUri(
                "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.0005",
            ),
        )

        // MUST explicitly reject kijiji-admin-login:// (isolated on AdminLoginDeepLinkBridge).
        assertNull(
            AppDeepLinkBridge.sanitizeAppDeepLinkUri(
                "kijiji-admin-login://v1?relay=relay.getkijiji.com&ch=qch_${"a".repeat(24)}",
            ),
        )

        // Reject SSRF/private hosts, ports, userinfo, extra params, fragments, BiDi, and secrets.
        val rejectedUris = listOf(
            "nostr+community://127.0.0.1?invite=inv_$inviteHex",
            "nostr+community://localhost?invite=inv_$inviteHex",
            "nostr+community://relay.local?invite=inv_$inviteHex",
            "nostr+community://relay.internal?invite=inv_$inviteHex",
            "nostr+community://relay.localdomain?invite=inv_$inviteHex",
            "nostr+community://relay.i2p?invite=inv_$inviteHex",
            "nostr+community://xn--kijiji.com?invite=inv_$inviteHex",
            "nostr+community://user@relay.getkijiji.com?invite=inv_$inviteHex",
            "nostr+community://relay.getkijiji.com:443?invite=inv_$inviteHex",
            "nostr+community://relay.getkijiji.com?invite=inv_$inviteHex&extra=1",
            "nostr+community://relay.getkijiji.com?invite=inv_short",
            "lightning:lnbc100n1#frag",
            "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\u202E",
            "lightning:" + "nsec1" + "q".repeat(58),
            "bitcoin:" + "a".repeat(2050),
            "https://getkijiji.com/",
        )
        for (uri in rejectedUris) {
            assertNull("Expected deep-link rejection for: $uri", AppDeepLinkBridge.sanitizeAppDeepLinkUri(uri))
        }
    }

    // -------------------------------------------------------------------------
    // 3. BiometricAuthBridge — Slot Allowlist, AAD Context & PIN Byte Checks
    // -------------------------------------------------------------------------

    @Test
    fun biometricAuthBridgeEnforcesSlotAllowlistAadBindingAndPinBytes() {
        assertEquals(BiometricAuthBridge.SLOT_PERSONAL, BiometricAuthBridge.normalizeSlot("personal"))
        assertEquals(BiometricAuthBridge.SLOT_SHOP, BiometricAuthBridge.normalizeSlot(mapOf("slot" to " shop ")))
        assertNull(BiometricAuthBridge.normalizeSlot("admin"))
        assertNull(BiometricAuthBridge.normalizeSlot("../personal"))
        assertNull(BiometricAuthBridge.normalizeSlot(null))

        assertEquals(
            "org.kijiji.community:biopin:personal:v1",
            String(BiometricAuthBridge.aadBytesForSlot("personal"), Charsets.UTF_8),
        )
        assertEquals(
            "org.kijiji.community:biopin:shop:v1",
            String(BiometricAuthBridge.aadBytesForSlot("shop"), Charsets.UTF_8),
        )
        assertEquals(
            KeystoreVaultBridge.BIOMETRIC_KEY_ALIAS_PERSONAL,
            BiometricAuthBridge.keyAliasForSlot("personal"),
        )
        assertEquals(
            KeystoreVaultBridge.BIOMETRIC_KEY_ALIAS_SHOP,
            BiometricAuthBridge.keyAliasForSlot("shop"),
        )

        assertTrue(BiometricAuthBridge.isValidPinBytes("1234".toByteArray(Charsets.UTF_8)))
        assertTrue(BiometricAuthBridge.isValidPinBytes("123456789012".toByteArray(Charsets.UTF_8)))
        assertFalse(BiometricAuthBridge.isValidPinBytes("123".toByteArray(Charsets.UTF_8)))
        assertFalse(BiometricAuthBridge.isValidPinBytes("1234567890123".toByteArray(Charsets.UTF_8)))
        assertFalse(BiometricAuthBridge.isValidPinBytes("12ab".toByteArray(Charsets.UTF_8)))
        assertFalse(BiometricAuthBridge.isValidPinBytes(ByteArray(0)))
    }
}
