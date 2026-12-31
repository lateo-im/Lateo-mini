package org.pq1.probe

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.util.TypedValue
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.util.concurrent.Executors

abstract class MetadataActivity : Activity() {
    protected val worker = Executors.newSingleThreadExecutor()
    private lateinit var panel: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(20), dp(20), dp(20))
            setBackgroundColor(Color.WHITE)
        }
        setContentView(ScrollView(this).apply {
            isFillViewport = true
            setBackgroundColor(Color.WHITE)
            addView(panel)
        })
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    protected fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics
        ).toInt()

    protected fun resetPanel(titleText: String) {
        panel.removeAllViews()
        panel.addView(TextView(this).apply {
            text = titleText
            textSize = 24f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.BLACK)
        })
    }

    protected fun addField(label: String, value: String, monospace: Boolean = false) {
        panel.addView(TextView(this).apply {
            text = label
            textSize = 12f
            setTextColor(Color.DKGRAY)
            setPadding(0, dp(14), 0, dp(2))
        })
        panel.addView(TextView(this).apply {
            text = value
            textSize = if (monospace) 14f else 16f
            typeface = if (monospace) Typeface.MONOSPACE else Typeface.DEFAULT
            setTextColor(Color.BLACK)
            setTextIsSelectable(false)
        })
    }

    protected fun showLoading(source: String) {
        resetPanel("Receive")
        addField("Source", source)
        addField("Status", "Reading…")
    }

    protected fun showError(source: String, message: String) {
        resetPanel("Receive")
        addField("Source", source)
        addField("Error", message)
    }

    protected fun showText(source: String, text: String, mime: String) {
        val utf8 = text.toByteArray(Charsets.UTF_8)
        if (utf8.size > Probe.TEXT_CAP) {
            showError(source, "Text exceeds ${Probe.TEXT_CAP} bytes (${utf8.size})")
            return
        }
        val digest = Probe.textDigest(text)
        resetPanel("Receive")
        addField("Source", source)
        addField("Length", "${digest.chars} characters (${digest.utf8Bytes} bytes)")
        addField("SHA-256", digest.sha256, monospace = true)
        addField("PQ1 frame", if (digest.pq1Frame) "found" else "not found")
        addField("Generated match", generatedMatch(digest.sha256))
        addField("MIME type", mime)
        addField("File name", "(none)")
    }

    protected fun showFile(
        source: String,
        size: Long,
        sha256: String,
        mime: String,
        name: String
    ) {
        resetPanel("Receive")
        addField("Source", source)
        addField("Length", "$size bytes")
        addField("SHA-256", sha256, monospace = true)
        addField("PQ1 frame", "not found")
        addField("Generated match", generatedMatch(sha256))
        addField("MIME type", mime)
        addField("File name", name)
    }

    private fun generatedMatch(sha256: String): String {
        val generated = try {
            ProbeStore.loadExisting(File(filesDir, "probe"))
        } catch (_: Exception) {
            null
        } ?: return "none"
        return when (sha256) {
            generated.textShortDigest.sha256 -> "text 3273"
            generated.textLongDigest.sha256 -> "text 4084"
            generated.pq1Sha256 -> "test.pq1"
            generated.pqkSha256 -> "test.pqk"
            else -> "none"
        }
    }
}
