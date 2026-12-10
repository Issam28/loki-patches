/*
 * Copyright (C) 2026 Doom's Morphe Patches / Loki Patches contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package app.loki.patches.universal

import app.morphe.patcher.apk.ApkSignatureScheme
import app.morphe.patcher.patch.listApkEntries
import app.morphe.patcher.patch.packageMetadata
import app.morphe.patcher.patch.patch
import app.morphe.patcher.patch.resourceFile
import app.morphe.patcher.patch.stringOption
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.logging.Logger
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

internal object OriginalCert {
    var sha256: String? = null
        internal set
    var sha1: String? = null
        internal set
    var base64Der: String? = null
        internal set
    var source: String? = null
        internal set
    var priority: Int = 0
        internal set
    private var lastPackage: String? = null

    fun resetIfNewPackage(packageName: String?) {
        if (packageName != null && packageName != lastPackage) {
            sha256 = null
            sha1 = null
            base64Der = null
            source = null
            priority = 0
            lastPackage = packageName
        } else if (source != "preseed") {
            sha256 = null
            sha1 = null
            base64Der = null
            source = null
            priority = 0
        }
    }
}

private val log = Logger.getLogger("CertExtractor")
private val HEX_CLEAN = Regex("[:\\s]+")
private val SHA1_HEX = Regex("^[0-9A-Fa-f]{40}$")
private val SHA256_HEX = Regex("^[0-9A-Fa-f]{64}$")
private val WS = Regex("\\s+")

private fun ByteArray.toHex(): String = joinToString("") { "%02X".format(it) }

private fun normalizeHex(raw: String?): String? =
    raw?.replace(HEX_CLEAN, "")?.takeIf { it.isNotEmpty() }?.uppercase()

private fun certSourcePriority(source: String): Int = when (source) {
    "preseed" -> 30
    "provided" -> 20
    "manual" -> 15
    "installed" -> 10
    else -> 5
}

internal fun populateCertFromEncoded(encoded: ByteArray, source: String = "extracted") {
    val priority = certSourcePriority(source)
    if (priority < OriginalCert.priority) {
        log.info("Cert: keeping source=${OriginalCert.source} over lower-priority source=$source")
        return
    }
    OriginalCert.sha256 = MessageDigest.getInstance("SHA-256").digest(encoded).toHex()
    OriginalCert.sha1 = MessageDigest.getInstance("SHA-1").digest(encoded).toHex()
    OriginalCert.base64Der = Base64.getEncoder().encodeToString(encoded)
    OriginalCert.source = source
    OriginalCert.priority = priority
    log.info("Cert: source=$source SHA-1=${OriginalCert.sha1}")
}

private fun parseCertFromStream(stream: InputStream): ByteArray? =
    CertificateFactory.getInstance("X.509").generateCertificates(stream)
        .filterIsInstance<X509Certificate>().firstOrNull()?.encoded

private fun isCertEntry(name: String): Boolean =
    name.startsWith("META-INF/") && name.substringAfterLast('.').uppercase() in setOf("RSA", "DSA", "EC")

private fun certFromApkBytes(apkBytes: ByteArray): ByteArray? {
    ZipInputStream(ByteArrayInputStream(apkBytes)).use { zis ->
        while (true) {
            val entry = zis.nextEntry ?: break
            if (!entry.isDirectory && isCertEntry(entry.name)) {
                val encoded = parseCertFromStream(zis)
                if (encoded != null) return encoded
            }
        }
    }
    return null
}

private val APK_SIG_BLOCK_MAGIC = byteArrayOf(
    0x41, 0x50, 0x4b, 0x20, 0x53, 0x69, 0x67, 0x20,
    0x42, 0x6c, 0x6f, 0x63, 0x6b, 0x20, 0x34, 0x32,
)
private const val MAX_SIGNING_BLOCK_BYTES = 16L * 1024L * 1024L

private fun parseSigningBlockPairs(block: ByteArray, startOffset: Int, endOffset: Int): ByteArray? {
    val buf = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN)
    var pos = startOffset
    var v31Cert: ByteArray? = null
    var v3Cert: ByteArray? = null
    var v2Cert: ByteArray? = null
    while (pos <= endOffset - 12) {
        val pairLenLong = buf.getLong(pos)
        if (pairLenLong <= 4L || pairLenLong > (endOffset - pos - 8).toLong()) break
        val pairLen = pairLenLong.toInt()
        val pairId = buf.getInt(pos + 8)
        val valueStart = pos + 12
        val valueEnd = pos + 8 + pairLen
        // APK Signature Scheme v2 (0x7109871a), v3 (0xf05368c0), v3.1 (0x1b93ad61)
        if (pairId == 0x7109871a || pairId == 0xf05368c0.toInt() || pairId == 0x1b93ad61) {
            if (valueEnd > valueStart + 28 && valueEnd <= block.size) {
                try {
                    val v = ByteBuffer.wrap(block, valueStart, valueEnd - valueStart)
                        .order(ByteOrder.LITTLE_ENDIAN)
                    v.int // signers sequence len
                    v.int // signer len
                    v.int // signed data len
                    val digestsLen = v.int
                    v.position(v.position() + digestsLen)
                    v.int // certificates sequence len
                    val certLen = v.int
                    if (certLen > 0 && certLen <= v.remaining()) {
                        val certBytes = ByteArray(certLen)
                        v.get(certBytes)
                        val cert = CertificateFactory.getInstance("X.509")
                            .generateCertificate(ByteArrayInputStream(certBytes)) as? X509Certificate
                        if (cert != null) {
                            when (pairId) {
                                0x1b93ad61 -> v31Cert = cert.encoded
                                0xf05368c0.toInt() -> v3Cert = cert.encoded
                                0x7109871a -> v2Cert = cert.encoded
                            }
                        }
                    }
                } catch (_: Exception) {
                }
            }
        }
        pos = valueEnd
    }
    return v31Cert ?: v3Cert ?: v2Cert
}

private fun extractFromSigningBlock(apkBytes: ByteArray): ByteArray? {
    val buf = ByteBuffer.wrap(apkBytes).order(ByteOrder.LITTLE_ENDIAN)
    var eocdOffset = -1
    for (i in apkBytes.size - 22 downTo maxOf(0, apkBytes.size - 65557)) {
        if (buf.getInt(i) == 0x06054b50) {
            eocdOffset = i
            break
        }
    }
    if (eocdOffset < 0) return null
    val cdOffset = buf.getInt(eocdOffset + 16).toLong() and 0xFFFFFFFFL
    if (cdOffset < 32L || cdOffset > apkBytes.size.toLong()) return null
    val blockEnd = cdOffset.toInt()
    if (!apkBytes.copyOfRange(blockEnd - 16, blockEnd).contentEquals(APK_SIG_BLOCK_MAGIC)) return null
    val blockSize = buf.getLong(blockEnd - 24)
    val blockStart = cdOffset - blockSize - 8L
    if (blockSize < 24L || blockSize > MAX_SIGNING_BLOCK_BYTES || blockStart < 0L) return null
    return parseSigningBlockPairs(apkBytes, blockStart.toInt() + 8, blockEnd - 24)
}

private fun extractFromSigningBlock(file: File): ByteArray? = runCatching {
    RandomAccessFile(file, "r").use { raf ->
        val fileLen = raf.length()
        if (fileLen < 54L) return null
        val tailSize = minOf(fileLen, 65557L).toInt()
        val tail = ByteArray(tailSize)
        raf.seek(fileLen - tailSize)
        raf.readFully(tail)
        val tailBuf = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
        var eocdOffset = -1
        for (i in tailSize - 22 downTo 0) {
            if (tailBuf.getInt(i) == 0x06054b50) {
                eocdOffset = i
                break
            }
        }
        if (eocdOffset < 0) return null
        val cdOffset = tailBuf.getInt(eocdOffset + 16).toLong() and 0xFFFFFFFFL
        if (cdOffset < 32L || cdOffset > fileLen) return null
        val footer = ByteArray(24)
        raf.seek(cdOffset - 24L)
        raf.readFully(footer)
        if (!footer.copyOfRange(8, 24).contentEquals(APK_SIG_BLOCK_MAGIC)) return null
        val blockSize = ByteBuffer.wrap(footer, 0, 8).order(ByteOrder.LITTLE_ENDIAN).long
        val blockStart = cdOffset - blockSize - 8L
        if (blockSize < 24L || blockSize > MAX_SIGNING_BLOCK_BYTES || blockStart < 0L) return null
        val pairsSize = (blockSize - 24L).toInt()
        if (pairsSize <= 0) return null
        val pairs = ByteArray(pairsSize)
        raf.seek(blockStart + 8L)
        raf.readFully(pairs)
        parseSigningBlockPairs(pairs, 0, pairsSize)
    }
}.getOrNull()

internal fun extractCertFromFile(file: File, source: String = "extracted"): Boolean {
    // Check for split bundle (.apks / .apkm / .xapk) via ZipFile without loading the full archive into RAM.
    val baseApkBytes: ByteArray? = runCatching {
        ZipFile(file).use { zf ->
            val entries = zf.entries()
            var baseEntry: java.util.zip.ZipEntry? = null
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                if (!e.isDirectory && (e.name == "base.apk" || e.name.endsWith("/base.apk"))) {
                    baseEntry = e
                    break
                }
            }
            if (baseEntry != null) {
                log.info("Bundle: reading base.apk from ${file.name}")
                zf.getInputStream(baseEntry).use { it.readBytes() }
            } else {
                null
            }
        }
    }.getOrNull()

    if (baseApkBytes != null) {
        extractFromSigningBlock(baseApkBytes)?.let {
            populateCertFromEncoded(it, source)
            return true
        }
        certFromApkBytes(baseApkBytes)?.let {
            populateCertFromEncoded(it, source)
            return true
        }
        return false
    }

    // Single APK: read only the signing block via RandomAccessFile, falling back to ZipFile META-INF for v1.
    extractFromSigningBlock(file)?.let {
        populateCertFromEncoded(it, source)
        return true
    }
    runCatching {
        ZipFile(file).use { zf ->
            val entries = zf.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                if (!e.isDirectory && isCertEntry(e.name)) {
                    val encoded = zf.getInputStream(e).use { parseCertFromStream(it) }
                    if (encoded != null) {
                        populateCertFromEncoded(encoded, source)
                        return true
                    }
                }
            }
        }
    }
    return false
}

/**
 * Extracts the app's original signing certificate for patches that need it after re-signing
 * (such as Fix Firebase after re-signing).
 */
@Suppress("unused")
val extractApkCertificatePatch = patch(
    name = "Provide Original app certificate",
    description = "Reads the app's original signing certificate for patches that need it after re-signing. Supply a file or hash only when re-patching.",
    default = false,
) {
    val originalApkPath by stringOption(
        key = "originalApkPath",
        default = null,
        title = "Path to original APK (if uninstalled)",
        description = "Full path to the original APK or split bundle (.apks/.apkm/.xapk).",
        required = false,
    ) { path -> path.isNullOrBlank() || File(path.trim()).let { it.exists() && it.isFile } }

    val manualCertSha1 by stringOption(
        key = "manualCertSha1",
        default = null,
        title = "Certificate SHA-1 (manual)",
        description = "40-char hex (colons optional). Found on APKMirror under app signature info.",
        required = false,
    ) { it.isNullOrBlank() || normalizeHex(it)?.matches(SHA1_HEX) == true }

    val manualCertSha256 by stringOption(
        key = "manualCertSha256",
        default = null,
        title = "Certificate SHA-256 (manual)",
        description = "64-char hex (colons optional). Optional companion to SHA-1.",
        required = false,
    ) { it.isNullOrBlank() || normalizeHex(it)?.matches(SHA256_HEX) == true }

    val manualCertBase64 by stringOption(
        key = "manualCertBase64",
        default = null,
        title = "Certificate Base64 DER (manual)",
        description = "Base64-encoded X.509 DER certificate (optional).",
        required = false,
    ) { it.isNullOrBlank() || runCatching { Base64.getDecoder().decode(it.replace(WS, "")) }.isSuccess }

    execute {
        val pkgName = runCatching { packageMetadata.packageName }.getOrNull()
        OriginalCert.resetIfNewPackage(pkgName)

        if (OriginalCert.source == "preseed") {
            log.info("Using pre-seeded cert.")
            return@execute
        }

        // 1. Explicit user options always win over auto-detection (handles re-patching an already re-signed APK).
        val manualBase64 = manualCertBase64?.trim()?.takeIf { it.isNotEmpty() }
        val sha1Manual = normalizeHex(manualCertSha1)?.takeIf { it.length == 40 }
        val sha256Manual = normalizeHex(manualCertSha256)?.takeIf { it.length == 64 }

        if (manualBase64 != null) {
            val decoded = runCatching { Base64.getDecoder().decode(manualBase64.replace(WS, "")) }.getOrNull()
            if (decoded != null && decoded.isNotEmpty()) {
                populateCertFromEncoded(decoded, "manual")
                sha1Manual?.let { OriginalCert.sha1 = it }
                sha256Manual?.let { OriginalCert.sha256 = it }
                log.info("Using manual Base64 certificate")
                return@execute
            }
            log.warning("manualCertBase64 is not valid Base64 — ignoring it.")
        }

        if (sha1Manual != null || sha256Manual != null) {
            sha1Manual?.let { OriginalCert.sha1 = it }
            sha256Manual?.let { OriginalCert.sha256 = it }
            OriginalCert.base64Der = null
            OriginalCert.source = "manual"
            OriginalCert.priority = certSourcePriority("manual")
            log.info("Using manual certificate hashes")
            return@execute
        }

        val path = originalApkPath?.trim()
        if (!path.isNullOrBlank()) {
            val file = File(path)
            if (!file.exists()) {
                log.warning("Original APK file not found: $path")
            } else {
                log.info("Reading cert from provided path: ${file.name}")
                if (extractCertFromFile(file, "provided")) return@execute
            }
        }

        // 2. Strategy 0a: Morphe Patcher's parsed APK Signing Block (v3.1 / v3 / v2).
        // Prefer official app signer schemes over any auxiliary block (such as source stamps).
        try {
            val certsByScheme = packageMetadata.signingCertificates
            val cert = certsByScheme[ApkSignatureScheme.V31]?.firstOrNull()
                ?: certsByScheme[ApkSignatureScheme.V3]?.firstOrNull()
                ?: certsByScheme[ApkSignatureScheme.V2]?.firstOrNull()
                ?: certsByScheme.values.flatten().firstOrNull()
            if (cert != null) {
                populateCertFromEncoded(cert.encoded, "input-apk-signing-block")
                log.info("Cert auto-extracted from input APK signing block via packageMetadata")
                return@execute
            }
        } catch (e: Exception) {
            log.info("packageMetadata signing block strategy skipped: ${e.message}")
        }

        // 3. Strategy 0b: v1 JAR signature in META-INF (supports both unpacked and lazy-resource APKs).
        try {
            val entryName = runCatching { listApkEntries("META-INF/") }.getOrNull()
                ?.firstOrNull { isCertEntry(it) }
            val certFile = if (entryName != null) {
                resourceFile(entryName, copy = false)
            } else {
                resourceFile("META-INF", copy = false).listFiles()
                    ?.firstOrNull { it.isFile && isCertEntry("META-INF/${it.name}") }
            }
            if (certFile != null && certFile.isFile) {
                certFile.inputStream().use { parseCertFromStream(it) }?.let { encoded ->
                    populateCertFromEncoded(encoded, "input-apk-v1")
                    log.info("Cert auto-extracted from input APK META-INF/${certFile.name} (v1)")
                    return@execute
                }
            }
        } catch (e: Exception) {
            log.info("Input APK META-INF strategy skipped: ${e.message}")
        }

        // 4. Strategy 1: On-device fallback reading the currently installed app's sourceDir.
        try {
            val targetPkg = pkgName ?: throw IllegalStateException("packageName unavailable")
            val ctx = Class.forName("android.app.ActivityThread")
                .getDeclaredMethod("currentApplication").apply { isAccessible = true }
                .invoke(null) ?: throw IllegalStateException("null Application")
            val pm = ctx.javaClass.getMethod("getPackageManager").invoke(ctx)
                ?: throw IllegalStateException("null PackageManager")
            val pkgInfo = pm.javaClass
                .getMethod("getPackageInfo", String::class.java, Int::class.javaPrimitiveType)
                .invoke(pm, targetPkg, 0) ?: throw IllegalStateException("null PackageInfo")
            val appInfo = try {
                pkgInfo.javaClass.getMethod("getApplicationInfo").invoke(pkgInfo)
            } catch (_: Exception) {
                pkgInfo.javaClass.getField("applicationInfo").get(pkgInfo)
            } ?: throw IllegalStateException("null ApplicationInfo")
            val sourceDir = try {
                appInfo.javaClass.getMethod("getSourceDir").invoke(appInfo)
            } catch (_: Exception) {
                appInfo.javaClass.getField("sourceDir").get(appInfo)
            } as? String ?: throw IllegalStateException("null sourceDir")
            log.info("Reading cert from installed app: $sourceDir")
            if (extractCertFromFile(File(sourceDir), "installed")) return@execute
        } catch (e: Exception) {
            log.info("Installed app strategy failed: ${e.message}")
        }

        log.warning("No certificate found. Provide original APK path or manual cert SHA-1.")
    }
}
