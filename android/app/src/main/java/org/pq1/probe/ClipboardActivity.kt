package org.pq1.probe

import android.app.KeyguardManager
import android.content.ClipboardManager
import android.content.Intent
import android.os.Bundle

class ClipboardActivity : MetadataActivity() {
    private var clipboardRead = false
    private var dismissRequested = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        showWaiting()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        clipboardRead = false
        dismissRequested = false
        showWaiting()
        window.decorView.post { maybeReadClipboard() }
    }

    override fun onResume() {
        super.onResume()
        window.decorView.post { maybeReadClipboard() }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) maybeReadClipboard()
    }

    private fun showWaiting() {
        resetPanel("Receive")
        addField("Source", "CLIPBOARD")
        addField("Status", "Waiting for unlock and focus…")
    }

    private fun maybeReadClipboard() {
        if (clipboardRead || isFinishing || isDestroyed) return
        val keyguard = getSystemService(KeyguardManager::class.java)
        if (keyguard.isKeyguardLocked) {
            if (!dismissRequested) {
                dismissRequested = true
                keyguard.requestDismissKeyguard(
                    this,
                    object : KeyguardManager.KeyguardDismissCallback() {
                        override fun onDismissSucceeded() {
                            dismissRequested = false
                            window.decorView.post { maybeReadClipboard() }
                        }

                        override fun onDismissCancelled() {
                            dismissRequested = false
                        }
                    }
                )
            }
            return
        }
        if (!hasWindowFocus()) return
        clipboardRead = true
        val clipboard = getSystemService(ClipboardManager::class.java)
        val clip = try {
            clipboard.primaryClip
        } catch (e: SecurityException) {
            null
        }
        if (clip == null || clip.itemCount == 0) {
            showError("CLIPBOARD", "Clipboard is empty")
            return
        }
        val item = clip.getItemAt(0)
        val text = try {
            item.text?.toString() ?: item.coerceToText(this)?.toString()
        } catch (e: Exception) {
            null
        }
        if (text.isNullOrEmpty()) {
            showError("CLIPBOARD", "Clipboard contains no text")
            return
        }
        showText("CLIPBOARD", text, "text/plain")
    }
}
