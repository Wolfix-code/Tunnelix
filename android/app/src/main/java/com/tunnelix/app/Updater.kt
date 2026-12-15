package com.tunnelix.app

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Build
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import org.json.JSONObject
import java.io.File

/**
 * Update check against the GitHub releases of the project: reads the latest release, compares its tag with the
 * installed version and downloads the APK that fits this phone (arm64-v8a / armeabi-v7a / universal).
 */
object Updater {
    const val REPO = "Wolfix-code/Tunnelix"
    const val REPO_URL = "https://github.com/$REPO"
    const val AUTHOR_URL = "https://github.com/Wolfix-code"
    private const val API = "https://api.github.com/repos/$REPO/releases/latest"
    const val SNOOZE_MS = 24 * 3600_000L

    class Release(val version: String, val notes: String, val pageUrl: String, val apkUrl: String?, val apkName: String?, val apkSize: Long)

    fun installed(ctx: Context): String = try { ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName ?: "" } catch (_: Exception) { "" }

    private fun parts(v: String) = v.trim().removePrefix("v").removePrefix("V").substringBefore('-').split('.').map { it.toIntOrNull() ?: 0 }

    /** True when [a] is a higher version than [b] ("2.1.10" > "2.1.9"). */
    fun newer(a: String, b: String): Boolean {
        val x = parts(a); val y = parts(b)
        for (i in 0 until maxOf(x.size, y.size)) { val d = x.getOrElse(i) { 0 } - y.getOrElse(i) { 0 }; if (d != 0) return d > 0 }
        return false
    }

    /** Latest published release (blocking). Throws with a readable message. */
    fun latest(prefs: Prefs): Release {
        val c = try { V2Store.open(API, prefs, 20000) } catch (e: java.io.IOException) {
            throw java.io.IOException(if (e.message == "HTTP 404") "no published release found" else e.message ?: "network error")
        }
        val o = try { JSONObject(c.inputStream.bufferedReader().use { it.readText() }) } finally { c.disconnect() }
        val tag = o.optString("tag_name")
        val assets = o.optJSONArray("assets")
        val apks = ArrayList<Triple<String, String, Long>>()
        if (assets != null) for (i in 0 until assets.length()) {
            val a = assets.getJSONObject(i)
            val n = a.optString("name")
            if (n.endsWith(".apk", true) && !n.contains("unsigned", true)) apks += Triple(n, a.optString("browser_download_url"), a.optLong("size"))
        }
        // the APK built for this CPU first, then the universal one
        val wanted = Build.SUPPORTED_ABIS.toList() + "universal"
        val pick = wanted.firstNotNullOfOrNull { abi -> apks.firstOrNull { it.first.contains("-$abi", true) } } ?: apks.firstOrNull()
        return Release(tag.removePrefix("v"), o.optString("body"), o.optString("html_url").ifEmpty { "$REPO_URL/releases" }, pick?.second, pick?.first, pick?.third ?: 0)
    }

    private fun dir(ctx: Context) = File(ctx.cacheDir, "updates").apply { mkdirs() }

    /** Downloads the release APK into the cache (blocking). [progress] gets 0..100, or -1 when the size is unknown. */
    fun download(ctx: Context, prefs: Prefs, r: Release, progress: (Int) -> Unit): File {
        val url = r.apkUrl ?: throw java.io.IOException("this release has no installable APK")
        dir(ctx).listFiles()?.forEach { it.delete() }
        val out = File(dir(ctx), "Tunnelix-${r.version}.apk")
        val c = V2Store.open(url, prefs, 60000)
        try {
            val total = c.contentLengthLong.takeIf { it > 0 } ?: r.apkSize
            c.inputStream.use { inp ->
                out.outputStream().use { o ->
                    val buf = ByteArray(64 * 1024); var done = 0L; var last = -2
                    while (true) {
                        val n = inp.read(buf); if (n < 0) break
                        o.write(buf, 0, n); done += n
                        val pct = if (total > 0) (done * 100 / total).toInt() else -1
                        if (pct != last) { last = pct; progress(pct) }
                    }
                }
            }
        } finally { c.disconnect() }
        return out
    }

    /** Opens the system installer for [apk] (Android asks once to allow installs from Tunnelix). */
    fun install(ctx: Context, apk: File) {
        val uri = Uri.parse("content://${ctx.packageName}.updates/${apk.name}")
        val i = Intent(Intent.ACTION_VIEW).setDataAndType(uri, "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        ctx.startActivity(i)
    }
}

/** Serves the downloaded update APK to the package installer (read only, files in cache/updates). */
class UpdateProvider : ContentProvider() {
    private fun file(uri: Uri): File? {
        val name = uri.lastPathSegment ?: return null
        if (name.contains('/') || name.contains("..")) return null
        return File(File(context!!.cacheDir, "updates"), name).takeIf { it.isFile }
    }

    override fun onCreate() = true
    // v2.2: also hands out the QR code picture of a shared V2Ray server
    override fun getType(uri: Uri) = if (uri.lastPathSegment?.endsWith(".png") == true) "image/png" else "application/vnd.android.package-archive"
    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor =
        ParcelFileDescriptor.open(file(uri) ?: throw java.io.FileNotFoundException(uri.toString()), ParcelFileDescriptor.MODE_READ_ONLY)

    override fun query(uri: Uri, projection: Array<out String>?, selection: String?, selectionArgs: Array<out String>?, sortOrder: String?): Cursor {
        val f = file(uri)
        val cols = projection ?: arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        val c = MatrixCursor(cols)
        if (f != null) c.addRow(cols.map { when (it) { OpenableColumns.DISPLAY_NAME -> f.name; OpenableColumns.SIZE -> f.length(); else -> null } }.toTypedArray())
        return c
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?) = 0
}
