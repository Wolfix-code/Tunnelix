package com.tunnelix.app

import android.content.Context
import android.content.SharedPreferences
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Handler
import android.os.Looper
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors

const val PROTO_SSTP = "sstp"
const val PROTO_L2TP = "l2tp"
const val PROTO_OVPN = "ovpn"
/** v2.3: WireGuard (config text in files/servers/<id>.conf). */
const val PROTO_WG = "wg"
fun protoLabel(p: String) = when (p) { PROTO_L2TP -> "L2TP/IPsec"; PROTO_OVPN -> "OpenVPN"; PROTO_WG -> "WireGuard"; "v2" -> "V2Ray"; else -> "SSTP" }

/** Result of the last connection attempt / test of a server. */
enum class LastStatus { UNKNOWN, OK, FAILED }

data class ServerEntry(
    val id: String = UUID.randomUUID().toString(),
    var name: String,
    var host: String,
    var port: Int,
    var username: String = "vpn",
    var password: String = "vpn",
    var country: String = "",
    var countryCode: String = "",
    var speedMbps: Double = 0.0,
    var pingMs: Int = -1,
    var sniHint: String = "",
    /** IP from the VPN Gate list – used when DNS for [host] fails or is filtered. */
    var fallbackIp: String = "",
    var status: LastStatus = LastStatus.UNKNOWN,
    var statusAt: Long = 0,
    var statusManual: Boolean = false,
    var statusNote: String = "",
    /** v1.5: "sstp", "l2tp" or "ovpn". */
    var protocol: String = PROTO_SSTP,
    /** v1.5: L2TP/IPsec pre-shared key. */
    var psk: String = "vpn",
    /** v1.5: OpenVPN transport of the (first) remote, informational ("udp" / "tcp"). */
    var ovpnProto: String = "",
    /** v1.5: where this entry came from ("VPN Gate", "Imported", "Manual" …). */
    var source: String = "",
    /** v2.2: measured download speed through this server (kbit/s); -1 untested, -2 failed. */
    var dlKbps: Int = -1,
) {
    val address get() = if (host.contains(':')) "[$host]:$port" else "$host:$port"
    val protocolLabel get() = when (protocol) { PROTO_WG -> "WireGuard"; PROTO_L2TP -> "L2TP/IPsec"; PROTO_OVPN -> "OpenVPN" + (if (ovpnProto.isNotEmpty()) " " + ovpnProto.uppercase() else ""); else -> "SSTP" }
    /** Address as shown in lists (L2TP has no meaningful port). */
    val shownAddress get() = when (protocol) { PROTO_L2TP -> host; PROTO_OVPN -> "$address/${ovpnProto.uppercase().ifEmpty { "?" }}"; else -> address }

    fun toJson(): JSONObject = JSONObject().put("id", id).put("name", name).put("host", host).put("port", port)
        .put("user", username).put("pass", password).put("country", country).put("cc", countryCode)
        .put("speed", speedMbps).put("ping", pingMs).put("sniHint", sniHint).put("fip", fallbackIp)
        .put("status", status.name).put("statusAt", statusAt).put("statusManual", statusManual).put("statusNote", statusNote)
        .put("proto", protocol).put("psk", psk).put("ovpnProto", ovpnProto).put("source", source).put("dl", dlKbps)

    companion object {
        fun fromJson(o: JSONObject) = ServerEntry(
            id = o.optString("id").ifEmpty { UUID.randomUUID().toString() }, name = o.optString("name"), host = o.optString("host"),
            port = o.optInt("port", 443), username = o.optString("user", "vpn"), password = o.optString("pass", "vpn"),
            country = o.optString("country"), countryCode = o.optString("cc"),
            speedMbps = o.optDouble("speed", 0.0).let { if (it.isNaN()) 0.0 else it }, pingMs = o.optInt("ping", -1),
            sniHint = o.optString("sniHint"), fallbackIp = o.optString("fip"),
            status = runCatching { LastStatus.valueOf(o.optString("status")) }.getOrDefault(LastStatus.UNKNOWN),
            statusAt = o.optLong("statusAt"), statusManual = o.optBoolean("statusManual"), statusNote = o.optString("statusNote"),
            protocol = o.optString("proto", PROTO_SSTP).ifEmpty { PROTO_SSTP }, psk = o.optString("psk", "vpn"),
            ovpnProto = o.optString("ovpnProto"), source = o.optString("source"), dlKbps = o.optInt("dl", -1),
        )
    }
}

/**
 * Thread-safe, process-wide server list (shared by the UI and the VPN service).
 * All mutations persist immediately and notify listeners on the main thread.
 */
object Store {
    private lateinit var sp: SharedPreferences
    private val list = ArrayList<ServerEntry>()
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    private val main = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor { r -> Thread(r, "store-io").apply { isDaemon = true } }
    private val geo = Executors.newFixedThreadPool(2) { r -> Thread(r, "geoip").apply { isDaemon = true } }
    private var ready = false

    /** v1.5: every server is its own file: files/servers/<id>.json (+ <id>.ovpn for OpenVPN profiles). */
    private lateinit var dir: File
    private val written = HashMap<String, String>()   // id -> JSON last written (skip unchanged files)

    @Synchronized fun init(ctx: Context) {
        if (ready) return
        sp = ctx.applicationContext.getSharedPreferences("sstp_settings", Context.MODE_PRIVATE)
        dir = File(ctx.applicationContext.filesDir, "servers").apply { mkdirs() }
        val legacy = sp.getString("servers", null)
        if (legacy != null) {
            // migrate the single JSON list used up to v1.4 into per-server files, then drop it
            val arr = try { JSONArray(legacy) } catch (_: Exception) { JSONArray() }
            for (i in 0 until arr.length()) runCatching { list += ServerEntry.fromJson(arr.getJSONObject(i)) }
        } else {
            val order = sp.getString("server_order", "")!!.split(',').filter { it.isNotEmpty() }
            val files = dir.listFiles { f -> f.name.endsWith(".json") }?.associateBy { it.name.removeSuffix(".json") } ?: emptyMap()
            val ids = order.filter { it in files } + (files.keys - order.toSet()).sorted()
            for (id in ids) runCatching {
                val txt = files[id]!!.readText()
                list += ServerEntry.fromJson(JSONObject(txt)); written[id] = txt
            }
        }
        // remove orphans (e.g. a profile whose entry was deleted while the app was killed)
        val keep = list.map { it.id }.toSet()
        dir.listFiles()?.forEach { f -> if (f.name.substringBefore('.') !in keep) f.delete() }
        ready = true
        Flags.init(ctx)
        Lifetime.init(ctx)
        // fill in missing flags for servers saved by older versions
        list.filter { it.countryCode.isEmpty() }.forEach { s ->
            Flags.codeForName(s.country)?.let { s.countryCode = it } ?: lookupLocation(s.id)
        }
        save()
        if (legacy != null) io.execute { sp.edit().remove("servers").apply() }
    }

    // ---- OpenVPN profile text (own file, deleted together with the entry)
    fun profileFile(id: String) = File(dir, "$id.ovpn")
    fun readProfile(id: String): String? = runCatching { profileFile(id).readText() }.getOrNull()
    fun writeProfile(id: String, text: String) { profileFile(id).writeText(text) }

    // ---- v2.3: WireGuard config text (own file, deleted together with the entry)
    fun wgFile(id: String) = File(dir, "$id.conf")
    fun readWg(id: String): String? = runCatching { wgFile(id).readText() }.getOrNull()
    fun writeWg(id: String, text: String) { wgFile(id).writeText(text) }
    fun wgConfig(id: String): com.tunnelix.core.WgConfig? =
        readWg(id)?.let { runCatching { com.tunnelix.core.WgConfig.parseConf(it) }.getOrNull() }

    /** Bytes used on disk by all saved configs. */
    fun storageBytes(): Long = dir.listFiles()?.sumOf { it.length() } ?: 0L

    fun addListener(l: () -> Unit) = listeners.add(l)
    fun removeListener(l: () -> Unit) = listeners.remove(l)

    @Synchronized fun all(): List<ServerEntry> = list.map { it.copy() }
    @Synchronized fun get(id: String?): ServerEntry? = list.firstOrNull { it.id == id }?.copy()
    @Synchronized fun count() = list.size
    @Synchronized fun keys(protocol: String = PROTO_SSTP): Set<String> = list.filter { it.protocol == protocol }.map { "${it.host.lowercase()}:${it.port}" }.toSet()
    @Synchronized fun of(protocol: String): List<ServerEntry> = list.filter { it.protocol == protocol }.map { it.copy() }

    fun add(s: ServerEntry, geoLookup: Boolean = true) {
        synchronized(this) { list += s }
        changed()
        if (geoLookup && s.countryCode.isEmpty()) lookupLocation(s.id)
    }

    fun addAll(items: List<ServerEntry>) {
        if (items.isEmpty()) return
        synchronized(this) { list.addAll(items) }
        changed()
    }

    fun update(s: ServerEntry) {
        var hostChanged = false
        synchronized(this) {
            val i = list.indexOfFirst { it.id == s.id }
            if (i < 0) return
            hostChanged = list[i].host != s.host
            list[i] = s.copy()
        }
        changed()
        if (hostChanged) lookupLocation(s.id)
    }

    fun remove(ids: Collection<String>) {
        if (ids.isEmpty()) return
        synchronized(this) { list.removeAll { it.id in ids } }
        changed()
    }
    fun clear() { synchronized(this) { list.clear() }; changed() }

    /** v1.5: clears ✓/✗ marks of one protocol. */
    fun clearAllStatus(protocol: String) {
        synchronized(this) { list.filter { it.protocol == protocol }.forEach { it.status = LastStatus.UNKNOWN; it.statusAt = 0; it.statusManual = false; it.statusNote = "" } }
        changed()
    }

    fun move(id: String, toTop: Boolean) {
        synchronized(this) {
            val i = list.indexOfFirst { it.id == id }; if (i < 0) return
            val s = list.removeAt(i)
            if (toTop) list.add(0, s) else list.add(s)
        }
        changed()
    }

    fun sort(cmp: Comparator<ServerEntry>) { synchronized(this) { list.sortWith(cmp) }; changed() }

    /** Automatic status update (connection attempt / test). Overrides a manual mark. */
    fun setStatus(id: String, st: LastStatus, note: String = "") {
        synchronized(this) {
            val s = list.firstOrNull { it.id == id } ?: return
            s.status = st; s.statusAt = System.currentTimeMillis(); s.statusManual = false; s.statusNote = note.take(160)
        }
        changed()
    }

    /** v2.3: WireGuard – the handshake time of a test is shown as the ping. */
    fun setPing(id: String, ms: Int) {
        synchronized(this) { list.firstOrNull { it.id == id }?.pingMs = ms }
        changed()
    }

    /** v2.2: result of a download speed test (kbit/s, -2 = failed). */
    fun setSpeed(id: String, kbps: Int) {
        synchronized(this) { list.firstOrNull { it.id == id }?.dlKbps = kbps }
        changed()
    }

    /** User tapped the status mark: ✓ → ✗ → ✓ (unknown → ✓). */
    fun toggleStatusManually(id: String) {
        synchronized(this) {
            val s = list.firstOrNull { it.id == id } ?: return
            s.status = if (s.status == LastStatus.OK) LastStatus.FAILED else LastStatus.OK
            s.statusAt = System.currentTimeMillis(); s.statusManual = true; s.statusNote = "Set manually"
        }
        changed()
    }

    fun clearStatus(id: String) {
        synchronized(this) { list.firstOrNull { it.id == id }?.apply { status = LastStatus.UNKNOWN; statusAt = 0; statusManual = false; statusNote = "" } }
        changed()
    }

    private fun changed() {
        save()
        main.post { listeners.forEach { runCatching { it() } } }
    }

    private fun save() {
        val snap = synchronized(this) { list.map { it.id to it.toJson().toString() } }
        io.execute { writeFiles(snap) }
    }

    private fun writeFiles(snap: List<Pair<String, String>>) = synchronized(written) {
        val ids = snap.map { it.first }.toSet()
        for ((id, json) in snap) {
            if (written[id] == json) continue
            try {
                val tmp = File(dir, "$id.json.tmp"); tmp.writeText(json)
                if (!tmp.renameTo(File(dir, "$id.json"))) { File(dir, "$id.json").writeText(json); tmp.delete() }
                written[id] = json
            } catch (e: Exception) { VpnHub.w("Saving server $id failed: ${e.message}") }
        }
        // really delete removed configs (entry + profile) from the device
        for (id in written.keys - ids) { File(dir, "$id.json").delete(); profileFile(id).delete(); wgFile(id).delete() }
        written.keys.retainAll(ids)
        sp.edit().putString("server_order", snap.joinToString(",") { it.first }).apply()
    }

    /** v1.5.3: the server's country from the built-in offline database (no request to a lookup service). */
    fun lookupLocation(id: String) {
        val s = get(id) ?: return
        geo.execute {
            val code = com.tunnelix.core.GeoDb.countryOfHost(s.host)
            if (code == null) { VpnHub.d("Location lookup for ${s.host}: unknown"); return@execute }
            synchronized(this) {
                list.firstOrNull { it.id == id }?.apply { countryCode = code; if (country.isEmpty()) country = Flags.nameFor(code) }
            }
            changed()
        }
    }
}

/** Country flags bundled in assets/flags (60×40 PNG, public domain) + ISO code ↔ name mapping. */
object Flags {
    private lateinit var app: Context
    private val cache = HashMap<String, Bitmap?>()
    private val names = HashMap<String, String>()      // code -> name
    private val byName = HashMap<String, String>()     // normalized name -> code

    private val aliases = mapOf(
        "korea republic of" to "KR", "republic of korea" to "KR", "south korea" to "KR", "korea" to "KR",
        "viet nam" to "VN", "russian federation" to "RU", "russia" to "RU", "united states" to "US", "usa" to "US",
        "united kingdom" to "GB", "uk" to "GB", "great britain" to "GB", "iran islamic republic of" to "IR", "iran" to "IR",
        "taiwan province of china" to "TW", "taiwan" to "TW", "hong kong" to "HK", "macao" to "MO",
        "moldova republic of" to "MD", "tanzania united republic of" to "TZ", "venezuela bolivarian republic of" to "VE",
        "bolivia plurinational state of" to "BO", "syrian arab republic" to "SY", "lao peoples democratic republic" to "LA",
        "czechia" to "CZ", "czech republic" to "CZ", "turkey" to "TR", "turkiye" to "TR", "north macedonia" to "MK",
        "macedonia" to "MK", "palestine state of" to "PS", "brunei darussalam" to "BN", "cote divoire" to "CI",
    )

    fun init(ctx: Context) {
        if (::app.isInitialized) return
        app = ctx.applicationContext
        try {
            val o = JSONObject(app.assets.open("countries.json").bufferedReader().use { it.readText() })
            o.keys().forEach { k -> val n = o.getString(k); names[k.uppercase()] = n; byName[norm(n)] = k.uppercase() }
        } catch (_: Exception) {}
    }

    private fun norm(s: String) = s.lowercase().replace(Regex("[^a-z ]"), "").replace(Regex("\\s+"), " ").trim()

    fun codeForName(name: String): String? {
        if (name.isBlank()) return null
        val n = norm(name)
        return aliases[n] ?: byName[n] ?: byName.entries.firstOrNull { n.startsWith(it.key) || it.key.startsWith(n) }?.value
    }

    fun nameFor(code: String): String = names[code.uppercase()] ?: code

    @Synchronized fun bitmap(code: String): Bitmap? {
        if (code.length != 2 || !::app.isInitialized) return null
        val c = code.lowercase()
        return cache.getOrPut(c) { runCatching { app.assets.open("flags/$c.png").use { BitmapFactory.decodeStream(it) } }.getOrNull() }
    }
}
