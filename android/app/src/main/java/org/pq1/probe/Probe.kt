package org.pq1.probe

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

object Probe {
    const val TEXT_LEN_SHORT = 3273
    const val TEXT_LEN_LONG = 4084
    const val FILE_PQ1_SIZE = 6291
    const val FILE_PQK_SIZE = 1359931
    const val TEXT_CAP = 65536
    const val FILE_CAP = 33_560_723

    data class TextDigest(
        val chars: Int,
        val utf8Bytes: Int,
        val sha256: String,
        val pq1Frame: Boolean
    )

    sealed class ReadResult {
        data class Ok(val size: Long, val sha256: String) : ReadResult()
        data class Failure(val message: String) : ReadResult()
    }

    private val rng = SecureRandom()

    private fun hex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        val digits = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xff
            out[i * 2] = digits[v ushr 4]
            out[i * 2 + 1] = digits[v and 0x0f]
        }
        return String(out)
    }

    fun sha256Hex(bytes: ByteArray): String =
        hex(MessageDigest.getInstance("SHA-256").digest(bytes))

    /**
     * For a PQ1 text frame the hash covers the substring from "PQ1:" through
     * the terminating ".", with whitespace removed. Otherwise the raw UTF-8
     * text is hashed.
     */
    fun textDigest(text: String): TextDigest {
        val utf8 = text.toByteArray(Charsets.UTF_8)
        val start = text.indexOf("PQ1:")
        val dot = if (start >= 0) text.indexOf('.', start + 4) else -1
        val hasFrame = start >= 0 && dot > start
        val hashed = if (hasFrame) {
            val sb = StringBuilder(dot - start + 1)
            var i = start
            while (i <= dot) {
                val c = text[i]
                if (!c.isWhitespace()) sb.append(c)
                i++
            }
            sb.toString().toByteArray(Charsets.UTF_8)
        } else {
            utf8
        }
        return TextDigest(text.length, utf8.size, sha256Hex(hashed), hasFrame)
    }

    fun generateText(totalLength: Int): String {
        val b64Length = totalLength - 5 // "PQ1:" + "." are 5 characters
        val rawLength = when (b64Length % 4) {
            0 -> b64Length / 4 * 3
            2 -> b64Length / 4 * 3 + 1
            3 -> b64Length / 4 * 3 + 2
            else -> throw IllegalArgumentException("Invalid base64 length: $b64Length")
        }
        val random = ByteArray(rawLength)
        rng.nextBytes(random)
        // SPEC section 0: standard alphabet, no '=', strict trailing bits.
        val b64 = Base64.getEncoder().withoutPadding().encodeToString(random)
        require(b64.length == b64Length) { "base64 length ${b64.length} != $b64Length" }
        return "PQ1:$b64."
    }

    fun generateRandomFile(size: Int): ByteArray {
        val bytes = ByteArray(size)
        rng.nextBytes(bytes)
        return bytes
    }

    fun sha256File(file: File): String = sha256Hex(file.readBytes())

    fun digestUri(resolver: ContentResolver, uri: Uri, cap: Int): ReadResult {
        return try {
            val input = resolver.openInputStream(uri)
                ?: return ReadResult.Failure("Cannot open input stream")
            input.use { ins ->
                val md = MessageDigest.getInstance("SHA-256")
                val buf = ByteArray(64 * 1024)
                var total = 0L
                while (true) {
                    val remaining = cap + 1L - total
                    if (remaining <= 0L) {
                        return ReadResult.Failure("Input exceeds $cap bytes")
                    }
                    val toRead = minOf(buf.size.toLong(), remaining).toInt()
                    val n = ins.read(buf, 0, toRead)
                    if (n < 0) break
                    if (n == 0) continue
                    total += n
                    if (total > cap) {
                        return ReadResult.Failure("Input exceeds $cap bytes")
                    }
                    md.update(buf, 0, n)
                }
                ReadResult.Ok(total, hex(md.digest()))
            }
        } catch (e: IOException) {
            ReadResult.Failure("I/O error: ${e.message ?: e.javaClass.simpleName}")
        } catch (e: SecurityException) {
            ReadResult.Failure("Permission denied")
        }
    }

    fun queryDisplayName(resolver: ContentResolver, uri: Uri): String? {
        return try {
            resolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0 && !cursor.isNull(idx)) cursor.getString(idx) else null
                } else {
                    null
                }
            }
        } catch (e: Exception) {
            null
        }
    }
}
