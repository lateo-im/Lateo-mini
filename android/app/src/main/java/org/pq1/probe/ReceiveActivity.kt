package org.pq1.probe

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle

class ReceiveActivity : MetadataActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent) {
        when (intent.action) {
            Intent.ACTION_PROCESS_TEXT -> {
                val text = intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString()
                val mime = intent.type ?: "text/plain"
                if (text == null) {
                    showError("PROCESS_TEXT", "No text supplied")
                } else {
                    showText("PROCESS_TEXT", text, mime)
                }
            }
            Intent.ACTION_SEND -> handleSend(intent)
            Intent.ACTION_VIEW -> handleView(intent)
            else -> showError("INTENT", "Unsupported action: ${intent.action}")
        }
    }

    private fun handleSend(intent: Intent) {
        val type = intent.type ?: "*/*"
        if (type.startsWith("text/")) {
            val text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()
                ?: intent.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
            if (text != null) {
                showText("SEND ($type)", text, type)
            } else {
                val uri = streamUri(intent)
                if (uri != null) showUri("SEND ($type)", uri, type)
                else showError("SEND ($type)", "No text or stream supplied")
            }
        } else {
            val uri = streamUri(intent)
            if (uri == null) showError("SEND ($type)", "No stream supplied")
            else showUri("SEND ($type)", uri, type)
        }
    }

    private fun handleView(intent: Intent) {
        val uri = intent.data
        val type = intent.type ?: "application/octet-stream"
        if (uri == null) {
            showError("VIEW", "No data URI supplied")
        } else {
            showUri("VIEW", uri, type)
        }
    }

    private fun streamUri(intent: Intent): Uri? {
        val fromExtra: Uri? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(Intent.EXTRA_STREAM)
        }
        if (fromExtra != null) return fromExtra
        val clip = intent.clipData
        if (clip != null && clip.itemCount > 0) {
            val clipUri = clip.getItemAt(0).uri
            if (clipUri != null) return clipUri
        }
        return intent.data
    }

    private fun showUri(source: String, uri: Uri, intentType: String) {
        if (uri.scheme != "content") {
            showError(source, "Unsupported URI scheme (content:// only)")
            return
        }
        showLoading(source)
        worker.execute {
            val resolver = contentResolver
            val mime = try {
                resolver.getType(uri) ?: intentType
            } catch (e: Exception) {
                intentType
            }
            val name = Probe.queryDisplayName(resolver, uri) ?: "(unknown)"
            val result = Probe.digestUri(resolver, uri, Probe.FILE_CAP)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                when (result) {
                    is Probe.ReadResult.Ok -> showFile(source, result.size, result.sha256, mime, name)
                    is Probe.ReadResult.Failure -> showError(source, result.message)
                }
            }
        }
    }
}
