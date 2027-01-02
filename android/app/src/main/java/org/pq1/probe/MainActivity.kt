package org.pq1.probe

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.util.TypedValue
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.FileProvider
import java.io.File
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var content: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(20), dp(20), dp(20))
            setBackgroundColor(Color.WHITE)
        }
        setContentView(ScrollView(this).apply {
            isFillViewport = true
            setBackgroundColor(Color.WHITE)
            addView(content)
        })
        load(false)
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun load(regenerate: Boolean) {
        showLoading()
        val dir = File(filesDir, "probe")
        worker.execute {
            val result = runCatching { ProbeStore.loadOrGenerate(dir, regenerate) }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                result.onSuccess { render(it) }.onFailure { showLoadError(it) }
            }
        }
    }

    private fun showLoading() {
        content.removeAllViews()
        content.addView(title("Generate"))
        content.addView(subtitle("PQ1 integration probe (no cryptography)"))
        content.addView(field("Generating test data…"))
    }

    private fun showLoadError(error: Throwable) {
        content.removeAllViews()
        content.addView(title("Generate"))
        content.addView(subtitle("PQ1 integration probe (no cryptography)"))
        content.addView(field("Error: ${error.message ?: error.javaClass.simpleName}"))
    }

    private fun render(data: GeneratedSet) {
        content.removeAllViews()
        content.addView(title("Generate"))
        content.addView(subtitle("PQ1 integration probe (no cryptography)"))
        addTextSection("Text 3273 characters", data.textShort, data.textShortDigest)
        addTextSection("Text 4084 characters", data.textLong, data.textLongDigest)
        addFileSection(data.pq1File, data.pq1Size, data.pq1Sha256)
        addFileSection(data.pqkFile, data.pqkSize, data.pqkSha256)
        content.addView(Button(this).apply {
            text = "Regenerate"
            setOnClickListener { load(true) }
        }, sectionParams())
    }

    private fun addTextSection(name: String, frameText: String, digest: Probe.TextDigest) {
        val box = sectionBox()
        box.addView(sectionTitle(name))
        box.addView(monoLine("Length: ${digest.chars} characters (${digest.utf8Bytes} bytes)"))
        box.addView(monoLine("SHA-256: ${digest.sha256}"))
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(Button(this).apply {
            text = "Copy"
            setOnClickListener { copyText(frameText) }
        })
        row.addView(Button(this).apply {
            text = "Share"
            setOnClickListener { shareText(frameText) }
        }, rowParams(left = 8))
        box.addView(row, rowParams(top = 8))
        content.addView(box, sectionParams())
    }

    private fun addFileSection(file: File, size: Long, sha256: String) {
        val box = sectionBox()
        box.addView(sectionTitle(file.name))
        box.addView(monoLine("Length: $size bytes"))
        box.addView(monoLine("SHA-256: $sha256"))
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(Button(this).apply {
            this.text = "Share"
            setOnClickListener { shareFile(file) }
        })
        box.addView(row, rowParams(top = 8))
        content.addView(box, sectionParams())
    }

    private fun copyText(text: String) {
        val clipboard = getSystemService(ClipboardManager::class.java)
        clipboard.setPrimaryClip(ClipData.newPlainText("PQ1 frame", text))
        Toast.makeText(this, "Copied ${text.length} characters", Toast.LENGTH_SHORT).show()
    }

    private fun shareText(text: String) {
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, text)
        }
        try {
            startActivity(Intent.createChooser(send, "Share PQ1 text"))
        } catch (e: Exception) {
            Toast.makeText(this, "No share target: ${e.message}", Toast.LENGTH_SHORT).show()
        }
    }

    private fun shareFile(file: File) {
        val uri = FileProvider.getUriForFile(this, "$packageName.files", file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_STREAM, uri)
            clipData = ClipData.newUri(contentResolver, file.name, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        try {
            startActivity(Intent.createChooser(send, "Share ${file.name}"))
        } catch (e: Exception) {
            Toast.makeText(this, "No share target: ${e.message}", Toast.LENGTH_SHORT).show()
        }
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics
        ).toInt()

    private fun title(text: String) = TextView(this).apply {
        this.text = text
        textSize = 24f
        setTypeface(null, Typeface.BOLD)
        setTextColor(Color.BLACK)
    }

    private fun subtitle(text: String) = TextView(this).apply {
        this.text = text
        textSize = 13f
        setTextColor(Color.DKGRAY)
        setPadding(0, dp(4), 0, dp(8))
    }

    private fun field(text: String) = TextView(this).apply {
        this.text = text
        textSize = 15f
        setTextColor(Color.DKGRAY)
        setPadding(0, dp(12), 0, dp(12))
    }

    private fun sectionBox() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(14), dp(14), dp(14), dp(14))
        setBackgroundColor(Color.rgb(242, 244, 247))
    }

    private fun sectionTitle(text: String) = TextView(this).apply {
        this.text = text
        textSize = 17f
        setTypeface(null, Typeface.BOLD)
        setTextColor(Color.BLACK)
        setPadding(0, 0, 0, dp(4))
    }

    private fun monoLine(text: String) = TextView(this).apply {
        this.text = text
        textSize = 13f
        typeface = Typeface.MONOSPACE
        setTextColor(Color.BLACK)
        setTextIsSelectable(false)
    }

    private fun sectionParams() = LinearLayout.LayoutParams(
        LinearLayout.LayoutParams.MATCH_PARENT,
        LinearLayout.LayoutParams.WRAP_CONTENT
    ).apply {
        topMargin = dp(12)
    }

    private fun rowParams(left: Int = 0, top: Int = 0) = LinearLayout.LayoutParams(
        LinearLayout.LayoutParams.WRAP_CONTENT,
        LinearLayout.LayoutParams.WRAP_CONTENT
    ).apply {
        leftMargin = dp(left)
        topMargin = dp(top)
    }
}
