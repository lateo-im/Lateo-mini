package org.pq1.probe

import java.io.File

data class GeneratedSet(
    val textShort: String,
    val textLong: String,
    val textShortDigest: Probe.TextDigest,
    val textLongDigest: Probe.TextDigest,
    val pq1File: File,
    val pqkFile: File,
    val pq1Size: Long,
    val pq1Sha256: String,
    val pqkSize: Long,
    val pqkSha256: String
)

object ProbeStore {
    private const val TEXT_SHORT_FILE = "text-3273.txt"
    private const val TEXT_LONG_FILE = "text-4084.txt"
    private const val PQ1_FILE = "test.pq1"
    private const val PQK_FILE = "test.pqk"

    @Synchronized
    fun loadOrGenerate(dir: File, regenerate: Boolean): GeneratedSet {
        if (!regenerate) {
            val loaded = tryLoad(dir)
            if (loaded != null) return loaded
        }
        return generate(dir)
    }

    @Synchronized
    fun loadExisting(dir: File): GeneratedSet? = tryLoad(dir)

    private fun tryLoad(dir: File): GeneratedSet? {
        val shortFile = File(dir, TEXT_SHORT_FILE)
        val longFile = File(dir, TEXT_LONG_FILE)
        val pq1File = File(dir, PQ1_FILE)
        val pqkFile = File(dir, PQK_FILE)
        if (!shortFile.isFile || !longFile.isFile || !pq1File.isFile || !pqkFile.isFile) return null
        if (pq1File.length() != Probe.FILE_PQ1_SIZE.toLong()) return null
        if (pqkFile.length() != Probe.FILE_PQK_SIZE.toLong()) return null
        val short = try {
            shortFile.readText(Charsets.UTF_8)
        } catch (_: Exception) {
            return null
        }
        val long = try {
            longFile.readText(Charsets.UTF_8)
        } catch (_: Exception) {
            return null
        }
        if (!validText(short, Probe.TEXT_LEN_SHORT) || !validText(long, Probe.TEXT_LEN_LONG)) return null
        return buildSet(short, long, pq1File, pqkFile)
    }

    private fun validText(s: String, expectedLength: Int): Boolean =
        s.length == expectedLength && s.startsWith("PQ1:") && s.endsWith(".")

    private fun generate(dir: File): GeneratedSet {
        if (!dir.exists() && !dir.mkdirs()) {
            throw IllegalStateException("Cannot create ${dir.absolutePath}")
        }
        val short = Probe.generateText(Probe.TEXT_LEN_SHORT)
        val long = Probe.generateText(Probe.TEXT_LEN_LONG)
        File(dir, TEXT_SHORT_FILE).writeText(short, Charsets.UTF_8)
        File(dir, TEXT_LONG_FILE).writeText(long, Charsets.UTF_8)
        val pq1File = File(dir, PQ1_FILE)
        val pqkFile = File(dir, PQK_FILE)
        pq1File.writeBytes(Probe.generateRandomFile(Probe.FILE_PQ1_SIZE))
        pqkFile.writeBytes(Probe.generateRandomFile(Probe.FILE_PQK_SIZE))
        return buildSet(short, long, pq1File, pqkFile)
    }

    private fun buildSet(short: String, long: String, pq1File: File, pqkFile: File): GeneratedSet =
        GeneratedSet(
            textShort = short,
            textLong = long,
            textShortDigest = Probe.textDigest(short),
            textLongDigest = Probe.textDigest(long),
            pq1File = pq1File,
            pqkFile = pqkFile,
            pq1Size = pq1File.length(),
            pq1Sha256 = Probe.sha256File(pq1File),
            pqkSize = pqkFile.length(),
            pqkSha256 = Probe.sha256File(pqkFile)
        )
}
