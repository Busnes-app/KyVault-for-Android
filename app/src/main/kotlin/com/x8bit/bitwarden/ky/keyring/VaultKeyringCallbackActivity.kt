package com.x8bit.bitwarden.ky.keyring

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import com.x8bit.bitwarden.BuildConfig
import com.x8bit.bitwarden.MainActivity
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.launch
import javax.inject.Inject

/**
 * Verified HTTPS App Link receiver for `https://vault(.staging).krotri.app/auth/android/callback`
 * (`2026-12-10-vault-keyring-unlock-design.md` §7.1–§7.2).
 *
 * Security invariants:
 * - Always copies `incoming?.dataString` and immediately scrubs `incoming?.data = null` and
 *   `setIntent(Intent())` BEFORE any early return so `#kh=` never lingers on the Activity Intent.
 * - Brings [MainActivity] forward ONLY when [VaultKeyringFlowManager.deliverCallback] accepts
 *   the callback with matching constant-time `state` (export-DoS guard).
 * - Never copies `#kh=` into Intent extras, Bundle, SavedStateHandle, logs, or disk (Test A5).
 */
@AndroidEntryPoint
class VaultKeyringCallbackActivity : ComponentActivity() {

    @Inject
    lateinit var keyringFlowManager: VaultKeyringFlowManager

    override fun onCreate(savedInstanceState: Bundle?) {
        if (!BuildConfig.HAS_LOGS_ENABLED) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        window.setHideOverlayWindows(true)
        super.onCreate(savedInstanceState)
        handleIncomingIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(incoming: Intent?) {
        val rawUri = incoming?.dataString
        // Scrub URI & fragment unconditionally BEFORE any early return.
        incoming?.data = null
        setIntent(Intent())

        if (!BuildConfig.IS_HOSTED_BRAND || rawUri.isNullOrBlank()) {
            finish()
            return
        }

        val verdict = keyringFlowManager.deliverCallback(rawUri)
        lifecycleScope.launch {
            if (verdict.await()) {
                startActivity(
                    Intent(this@VaultKeyringCallbackActivity, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
                )
            }
            finish()
        }
    }
}
