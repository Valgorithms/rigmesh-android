package org.valgorithms.rigmesh.updater

import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

data class ApkReleaseInfo(
    val repository: String,
    val tagName: String,
    val version: String,
    val apkName: String?,
    val apkUrl: String?,
    val sha256: String?,
    val releaseUrl: String?,
)

data class ApkUpdateCheck(
    val currentVersion: String,
    val latestVersion: String?,
    val updateAvailable: Boolean,
    val release: ApkReleaseInfo?,
    val message: String,
    val etag: String? = null,
    val notModified: Boolean = false,
)

/**
 * Pure JVM helper coordinating automatic background/foreground APK update polling and deferral.
 */
object AutoUpdateCoordinator {
    fun shouldPollNow(nowMs: Long, lastCheckMs: Long, minIntervalMs: Long): Boolean {
        if (lastCheckMs <= 0L) return true
        return (nowMs - lastCheckMs) >= minIntervalMs.coerceAtLeast(0L)
    }

    fun shouldLaunchInstallerNow(
        autoUpdateEnabled: Boolean,
        isStreaming: Boolean,
        isFullscreen: Boolean,
        tagName: String,
        lastLaunchedTag: String?,
    ): Boolean {
        if (!autoUpdateEnabled || tagName.isBlank()) return false
        if (isStreaming || isFullscreen) return false
        return tagName != lastLaunchedTag
    }
}

object GitHubApkUpdater {
    const val DEFAULT_REPO = "Valgorithms/rigmesh-android"

    fun normalizeVersion(version: String): String = version.trim().removePrefix("v").removePrefix("V")

    fun compareSemVer(a: String, b: String): Int {
        val pa = parseSemVer(a)
        val pb = parseSemVer(b)
        for (i in 0 until 3) {
            if (pa[i] != pb[i]) return pa[i].compareTo(pb[i])
        }
        return 0
    }

    fun isNewer(candidate: String, current: String): Boolean = compareSemVer(candidate, current) > 0

    private fun parseSemVer(version: String): IntArray {
        val core = normalizeVersion(version).substringBefore('-').substringBefore('+')
        val parts = core.split('.')
        require(parts.size == 3) { "Invalid SemVer: '$version'." }
        return intArrayOf(parts[0].toInt(), parts[1].toInt(), parts[2].toInt())
    }

    fun parseSha256Sums(contents: String): Map<String, String> {
        val out = mutableMapOf<String, String>()
        val re = Regex("^([0-9a-fA-F]{64})\\s+\\*?(.+)$")
        for (line in contents.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val m = re.matchEntire(trimmed) ?: continue
            val digest = m.groupValues[1].lowercase()
            val file = File(m.groupValues[2].trim()).name
            if (file.isNotEmpty() && file != "." && file != "..") {
                out[file] = digest
            }
        }
        return out
    }

    fun verifyFileSha256(file: File, expectedSha256: String): Boolean {
        val expected = expectedSha256.trim().lowercase()
        if (!Regex("^[0-9a-f]{64}$").matches(expected) || !file.isFile) return false
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(8192)
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                md.update(buf, 0, read)
            }
        }
        val actual = md.digest().joinToString("") { "%02x".format(it) }
        return MessageDigest.isEqual(expected.toByteArray(), actual.toByteArray())
    }

    fun isInstallableSignedRelease(check: ApkUpdateCheck): ApkReleaseInfo? {
        if (!check.updateAvailable) return null
        val rel = check.release ?: return null
        val name = rel.apkName?.trim().orEmpty()
        val url = rel.apkUrl?.trim().orEmpty()
        val sha = rel.sha256?.trim().orEmpty()
        if (name.isEmpty() || url.isEmpty() || sha.isEmpty()) return null
        if (name.contains("-unsigned", ignoreCase = true)) return null
        return rel
    }

    fun cachedVerifiedApk(destDir: File, release: ApkReleaseInfo): File? {
        val apkName = release.apkName?.trim().orEmpty()
        val expectedSha = release.sha256?.trim().orEmpty()
        if (apkName.isEmpty() || expectedSha.isEmpty()) return null
        if (File(apkName).name != apkName || apkName == "." || apkName == "..") return null
        val candidate = File(destDir, apkName)
        if (!candidate.isFile) return null
        return if (verifyFileSha256(candidate, expectedSha)) {
            candidate
        } else {
            candidate.delete()
            null
        }
    }

    fun cleanupOldApks(destDir: File, keepFileName: String?) {
        if (!destDir.isDirectory) return
        val files = destDir.listFiles() ?: return
        for (file in files) {
            if (!file.isFile) continue
            val name = file.name
            if (keepFileName != null && name == keepFileName) continue
            if (name.endsWith(".apk", ignoreCase = true) || name.endsWith(".part", ignoreCase = true)) {
                file.delete()
            }
        }
    }

    fun checkLatest(
        currentVersion: String,
        repository: String = DEFAULT_REPO,
        lastEtag: String? = null,
    ): ApkUpdateCheck {
        val conn = (URL("https://api.github.com/repos/$repository/releases/latest").openConnection() as HttpURLConnection)
        conn.requestMethod = "GET"
        conn.connectTimeout = 10_000
        conn.readTimeout = 10_000
        conn.setRequestProperty("User-Agent", "rigmesh-android-updater")
        conn.setRequestProperty("Accept", "application/vnd.github+json")
        if (!lastEtag.isNullOrBlank()) {
            conn.setRequestProperty("If-None-Match", lastEtag.trim())
        }
        val code = conn.responseCode
        if (code == 304) {
            return ApkUpdateCheck(
                currentVersion = normalizeVersion(currentVersion),
                latestVersion = null,
                updateAvailable = false,
                release = null,
                message = "Up to date (unchanged on GitHub).",
                etag = lastEtag,
                notModified = true,
            )
        }
        if (code == 404) {
            return ApkUpdateCheck(currentVersion, null, false, null, "No GitHub Release published yet.")
        }
        if (code >= 400) {
            return ApkUpdateCheck(currentVersion, null, false, null, "Update check failed (HTTP $code).")
        }

        val responseEtag = conn.getHeaderField("ETag")?.trim()?.takeIf { it.isNotEmpty() }
        val json = JSONObject(conn.inputStream.bufferedReader().readText())
        val tag = json.getString("tag_name")
        val latest = normalizeVersion(tag)
        val assets = json.optJSONArray("assets") ?: JSONArray()

        val selected = selectPreferredApkAsset(assets)
        val apkName = selected?.first
        val apkUrl = selected?.second
        var checksumUrl: String? = null
        for (i in 0 until assets.length()) {
            val asset = assets.getJSONObject(i)
            val name = asset.optString("name")
            val dl = asset.optString("browser_download_url")
            if (name.equals("SHA256SUMS.txt", ignoreCase = true) || name.equals("SHA256SUMS", ignoreCase = true)) {
                checksumUrl = dl
                break
            }
        }

        var sha256: String? = null
        if (checksumUrl != null && apkName != null) {
            val sumConn = (URL(checksumUrl).openConnection() as HttpURLConnection)
            sumConn.setRequestProperty("User-Agent", "rigmesh-android-updater")
            if (sumConn.responseCode in 200..299) {
                val sums = parseSha256Sums(sumConn.inputStream.bufferedReader().readText())
                sha256 = sums[apkName]
            }
        }

        val release = ApkReleaseInfo(
            repository = repository,
            tagName = tag,
            version = latest,
            apkName = apkName,
            apkUrl = apkUrl,
            sha256 = sha256,
            releaseUrl = json.optString("html_url").ifEmpty { null },
        )
        val newer = isNewer(latest, currentVersion)
        return ApkUpdateCheck(
            currentVersion = normalizeVersion(currentVersion),
            latestVersion = latest,
            updateAvailable = newer,
            release = release,
            message = if (newer) "Update $tag available." else "Already on latest version ($latest).",
            etag = responseEtag,
            notModified = false,
        )
    }

    fun selectPreferredApkAsset(
        assets: JSONArray,
        preferDebug: Boolean = false,
        allowUnsigned: Boolean = false,
    ): Pair<String, String>? {
        val apks = mutableListOf<Pair<String, String>>()
        for (i in 0 until assets.length()) {
            val asset = assets.getJSONObject(i)
            val name = asset.optString("name")
            val dl = asset.optString("browser_download_url")
            if (name.endsWith(".apk", ignoreCase = true) && dl.isNotBlank()) {
                apks.add(name to dl)
            }
        }
        if (apks.isEmpty()) return null

        val signedRelease = apks.firstOrNull { (name, _) ->
            !name.contains("-unsigned", ignoreCase = true) && !name.contains("-debug", ignoreCase = true)
        }
        val unsignedRelease = apks.firstOrNull { (name, _) ->
            name.contains("-release-unsigned", ignoreCase = true) || name.contains("-unsigned", ignoreCase = true)
        }
        val debugApk = apks.firstOrNull { (name, _) ->
            name.contains("-debug", ignoreCase = true)
        }

        val unsignedFallback = if (allowUnsigned) unsignedRelease else null
        return if (preferDebug) {
            debugApk ?: signedRelease ?: unsignedFallback
        } else {
            signedRelease ?: debugApk ?: unsignedFallback
        }
    }

    fun downloadAndVerifyApk(
        release: ApkReleaseInfo,
        destDir: File,
        downloadFn: (String, File) -> Unit = ::defaultDownload,
    ): File {
        val apkName = release.apkName?.trim().orEmpty()
        val apkUrl = release.apkUrl?.trim().orEmpty()
        val expectedSha = release.sha256?.trim().orEmpty()
        require(apkUrl.isNotEmpty() && apkName.isNotEmpty()) { "Release has no downloadable APK asset." }
        require(!apkName.contains("-unsigned", ignoreCase = true)) {
            "Refusing to download unsigned APK '$apkName'; Android cannot install unsigned packages."
        }
        require(!expectedSha.isEmpty()) { "Missing required SHA-256 checksum for APK update." }
        require(File(apkName).name == apkName && apkName != "." && apkName != "..") {
            "Release APK name contains invalid path segments."
        }

        if (!destDir.exists()) {
            destDir.mkdirs()
        }
        val partFile = File(destDir, "$apkName.part")
        val finalFile = File(destDir, apkName)
        if (partFile.exists()) partFile.delete()

        downloadFn(apkUrl, partFile)
        try {
            verifyDownloadedApk(partFile, expectedSha)
        } catch (e: Exception) {
            if (partFile.exists()) partFile.delete()
            throw e
        }

        if (finalFile.exists()) finalFile.delete()
        if (!partFile.renameTo(finalFile)) {
            partFile.copyTo(finalFile, overwrite = true)
            partFile.delete()
        }
        return finalFile
    }

    private fun defaultDownload(url: String, dest: File) {
        val conn = (URL(url).openConnection() as HttpURLConnection)
        conn.requestMethod = "GET"
        conn.connectTimeout = 15_000
        conn.readTimeout = 30_000
        conn.setRequestProperty("User-Agent", "rigmesh-android-updater")
        if (conn.responseCode !in 200..299) {
            throw IllegalStateException("APK download failed (HTTP ${conn.responseCode}).")
        }
        conn.inputStream.use { input ->
            dest.outputStream().use { output ->
                input.copyTo(output)
            }
        }
    }

    fun verifyDownloadedApk(apkFile: File, expectedSha256: String?): File {
        require(!expectedSha256.isNullOrBlank()) { "Missing required SHA-256 checksum for APK update." }
        if (!verifyFileSha256(apkFile, expectedSha256)) {
            apkFile.delete()
            throw SecurityException("APK SHA-256 verification failed; file removed.")
        }
        return apkFile
    }

    fun createInstallIntent(context: Context, verifiedApk: File): Intent {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", verifiedApk)
        return Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }
}
