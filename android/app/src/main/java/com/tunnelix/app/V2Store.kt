package com.tunnelix.app

import android.content.Context
import android.os.Handler
import android.os.Looper
import com.tunnelix.core.V2Link
import com.tunnelix.core.V2Server
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** v1.4: a V2Ray subscription (URL that returns share links, plain or Base64). */
class V2Sub(
    val id: String = UUID.randomUUID().toString().replace("-", ""),
    var name: String = "",
    var url: String = "",
    var autoUpdate: Boolean = true,
    var updated: Long = 0L,
    var count: Int = 0,
    var error: String = "",
) {
    fun toJson(): JSONObject = JSONObject().put("id", id).put("name", name).put("url", url).put("auto", autoUpdate)
        .put("updated", updated).put("count", count).put("error", error)

    companion object {
        fun fromJson(o: JSONObject) = V2Sub(o.optString("id").ifEmpty { UUID.randomUUID().toString().replace("-", "") }, o.optString("name"),
            o.optString("url"), o.optBoolean("auto", true), o.optLong("updated"), o.optInt("count"), o.optString("error"))
    }
}

/**
 * v1.4: V2Ray server + subscription store. Completely separate from the SSTP [Store]; saved to files/v2ray.json
 * (it can hold thousands of servers, too big for SharedPreferences). All public methods are thread-safe.
 */
object V2Store {
    private val list = ArrayList<V2Server>()
    private val subs = ArrayList<V2Sub>()
    @Volatile var selectedId = ""; private set
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    private val main = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "v2store-io").apply { isDaemon = true } }
    private val net = Executors.newFixedThreadPool(2) { r -> Thread(r, "v2store-net").apply { isDaemon = true } }
    private lateinit var file: File
    private var ready = false
    @Volatile private var savePending = false
    @Volatile private var notifyPending = false

    val presets = listOf(
        "barry-far · all configs" to "https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt",
        "barry-far · small mix (Sub1)" to "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt",
        "barry-far · VLESS only" to "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/vless.txt",
        "barry-far · VMess only" to "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/vmess.txt",
        "barry-far · Trojan only" to "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/trojan.txt",
        "barry-far · Shadowsocks only" to "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/ss.txt",
    )

    @Synchronized fun init(ctx: Context) {
        if (ready) return
        file = File(ctx.applicationContext.filesDir, "v2ray.json")
        try {
            if (file.exists()) {
                val o = JSONObject(file.readText())
                val arr = o.optJSONArray("servers") ?: JSONArray()
                for (i in 0 until arr.length()) runCatching { list += V2Server.fromJson(arr.getJSONObject(i)) }
                val sa = o.optJSONArray("subs") ?: JSONArray()
                for (i in 0 until sa.length()) runCatching { subs += V2Sub.fromJson(sa.getJSONObject(i)) }
                selectedId = o.optString("selected")
            }
        } catch (e: Exception) { VpnHub.w("Could not read v2ray.json: ${e.message}") }
        // names saved with flag emoji (older builds / manual edits): the app draws its own flag
        var migrated = false
        for (s in list) {
            val cc = V2Link.flagCode(s.name)
            if (cc != null) { if (s.countryCode.isEmpty()) s.countryCode = cc; V2Link.stripFlags(s.name).takeIf { it.isNotEmpty() }?.let { s.name = it }; migrated = true }
        }
        ready = true
        Flags.init(ctx)
        if (migrated) save()
        geoLookup(list.filter { it.countryCode.isEmpty() }.map { it.id })
    }

    fun addListener(l: () -> Unit) = listeners.add(l)
    fun removeListener(l: () -> Unit) = listeners.remove(l)

    @Synchronized fun all(): List<V2Server> = ArrayList(list)
    @Synchronized fun count() = list.size
    @Synchronized fun get(id: String?): V2Server? = list.firstOrNull { it.id == id }
    @Synchronized fun selected(): V2Server? = list.firstOrNull { it.id == selectedId } ?: list.firstOrNull()
    @Synchronized fun subs(): List<V2Sub> = ArrayList(subs)
    @Synchronized fun sub(id: String): V2Sub? = subs.firstOrNull { it.id == id }
    @Synchronized fun subName(id: String): String = subs.firstOrNull { it.id == id }?.name ?: ""
    /** Servers that belong to [subId] ("" = added by hand, outside any subscription). */
    @Synchronized fun countIn(subId: String): Int = list.count { it.subId == subId }

    fun select(id: String) { synchronized(this) { selectedId = id }; changed() }

    class AddResult(val added: Int, val dup: Int, val unsupported: Int, val bad: Int)

    /** Adds every share link found in [text] (clipboard, QR text, subscription body…). */
    fun addLinks(text: String, subId: String = ""): AddResult {
        val r = V2Link.parseMany(text)
        val fresh = synchronized(this) {
            val f = V2Link.dedup(r.ok, list)
            f.forEach { it.subId = subId }
            list.addAll(0, f)
            if (selectedId.isEmpty() && list.isNotEmpty()) selectedId = list[0].id
            f
        }
        changed()
        geoLookup(fresh.filter { it.countryCode.isEmpty() }.map { it.id })
        return AddResult(fresh.size, r.ok.size - fresh.size, r.unsupported, r.bad)
    }

    /** v2.2: a server entered by hand (editor) – added at the top like pasted links. */
    fun addServer(s: V2Server) {
        synchronized(this) { list.add(0, s); if (selectedId.isEmpty()) selectedId = s.id }
        changed()
    }

    /** v2.3: scanner "Create servers" – appended at the END (the order of the list never changes), duplicates skipped. */
    fun appendServers(items: List<V2Server>): Int {
        val fresh = synchronized(this) {
            val f = V2Link.dedup(items, list)
            list.addAll(f)
            if (selectedId.isEmpty() && list.isNotEmpty()) selectedId = list[0].id
            f
        }
        if (fresh.isEmpty()) return 0
        changed()
        geoLookup(fresh.filter { it.countryCode.isEmpty() }.map { it.id })
        return fresh.size
    }

    fun lookupCountry(id: String) = geoLookup(listOf(id))

    fun update(s: V2Server) {
        synchronized(this) { val i = list.indexOfFirst { it.id == s.id }; if (i < 0) return; list[i] = s }
        changed()
    }

    fun remove(ids: Collection<String>) {
        val set = ids.toHashSet()
        synchronized(this) { list.removeAll { it.id in set }; if (get(selectedId) == null) selectedId = list.firstOrNull()?.id ?: "" }
        changed()
    }

    fun clear(subId: String? = null) {
        synchronized(this) {
            if (subId == null) list.clear() else list.removeAll { it.subId == subId }
            if (get(selectedId) == null) selectedId = list.firstOrNull()?.id ?: ""
        }
        changed()
    }

    fun sort(cmp: Comparator<V2Server>) { synchronized(this) { list.sortWith(cmp) }; changed() }

    fun setPing(id: String, ms: Int) { synchronized(this) { list.firstOrNull { it.id == id }?.apply { pingMs = ms; testedAt = System.currentTimeMillis() } }; changed(light = true) }
    fun setDelay(id: String, ms: Int) { synchronized(this) { list.firstOrNull { it.id == id }?.apply { delayMs = ms; testedAt = System.currentTimeMillis() } }; changed(light = true) }
    fun setSpeed(id: String, kbps: Int) { synchronized(this) { list.firstOrNull { it.id == id }?.apply { dlKbps = kbps; testedAt = System.currentTimeMillis() } }; changed(light = true) }
    fun clearTests() { synchronized(this) { list.forEach { it.pingMs = -1; it.delayMs = -1; it.dlKbps = -1; it.testedAt = 0 } }; changed() }
    fun removeFailed(): Int {
        val n: Int
        synchronized(this) { val before = list.size; list.removeAll { it.delayMs == -2 || (it.delayMs == -1 && it.pingMs == -2) }; n = before - list.size
            if (get(selectedId) == null) selectedId = list.firstOrNull()?.id ?: "" }
        changed(); return n
    }

    // ------------------------------------------------------------------ subscriptions

    /** [url] may be empty: then the subscription is a named group the user fills with pasted links. */
    fun addSub(name: String, url: String): V2Sub {
        val s = V2Sub(name = name.ifBlank { runCatching { URL(url).host }.getOrDefault("Subscription") }, url = url.trim())
        synchronized(this) { subs += s }
        changed()
        return s
    }

    fun editSub(id: String, name: String, url: String, auto: Boolean) {
        synchronized(this) { subs.firstOrNull { it.id == id }?.apply { this.name = name; this.url = url; this.autoUpdate = auto } }
        changed()
    }

    fun removeSub(id: String, removeServers: Boolean) {
        synchronized(this) {
            subs.removeAll { it.id == id }
            if (removeServers) list.removeAll { it.subId == id } else list.filter { it.subId == id }.forEach { it.subId = "" }
            if (get(selectedId) == null) selectedId = list.firstOrNull()?.id ?: ""
        }
        changed()
    }

    private fun download(url: String, prefs: Prefs): String = open(url, prefs).let { c -> try { c.inputStream.bufferedReader().use { it.readText() } } finally { c.disconnect() } }

    /** GET [url] (redirects followed) through the user's fetch proxy or – while connected in proxy mode – the tunnel. */
    internal fun open(url: String, prefs: Prefs, readTimeout: Int = 40000): HttpURLConnection {
        val userProxy = prefs.fetchUseProxy && prefs.proxyEnabled && prefs.proxyHost.isNotBlank()
        val (tunnelProxy, tunnelAuth) = if (userProxy) null to null else AppNet.proxy()   // v1.5.3: connected → through the tunnel
        val proxy = if (userProxy) Proxy(Proxy.Type.HTTP, InetSocketAddress.createUnresolved(prefs.proxyHost.trim(), prefs.proxyPort))
            else tunnelProxy ?: Proxy.NO_PROXY
        var u = URL(url)
        repeat(5) {
            val c = u.openConnection(proxy) as HttpURLConnection
            c.connectTimeout = 15000; c.readTimeout = readTimeout; c.instanceFollowRedirects = false
            c.setRequestProperty("User-Agent", "v2rayNG/1.9 Tunnelix")
            if (userProxy && prefs.proxyUser.isNotEmpty())
                c.setRequestProperty("Proxy-Authorization", "Basic " + com.tunnelix.core.B64.encode("${prefs.proxyUser}:${prefs.proxyPass}".toByteArray()))
            else if (tunnelAuth != null) c.setRequestProperty("Proxy-Authorization", "Basic $tunnelAuth")
            val code = c.responseCode
            if (code in 300..399) { u = URL(u, c.getHeaderField("Location") ?: throw java.io.IOException("redirect without location")); c.disconnect(); return@repeat }
            if (code != 200) { c.disconnect(); throw java.io.IOException("HTTP $code") }
            return c
        }
        throw java.io.IOException("too many redirects")
    }

    /** Downloads the subscription and replaces its servers (test results of servers that stay are kept). Blocking. */
    fun updateSub(subId: String, prefs: Prefs): String {
        val sub = sub(subId) ?: return "Subscription removed"
        if (sub.url.isBlank()) return "${sub.name}: no link – add servers by pasting them while this subscription is selected on Home"
        return try {
            val body = download(sub.url, prefs)
            val r = V2Link.parseMany(body)
            val fresh = V2Link.dedup(r.ok)
            if (fresh.isEmpty()) throw java.io.IOException("no supported servers found (${r.unsupported} unsupported, ${r.bad} invalid lines)")
            var msg: String
            val needGeo: List<String>
            synchronized(this) {
                val old = list.filter { it.subId == sub.id }.associateBy { it.key }
                val others = list.filter { it.subId != sub.id }.mapTo(HashSet()) { it.key }
                val merged = ArrayList<V2Server>()
                for (s in fresh) {
                    if (s.key in others) continue
                    val o = old[s.key]
                    if (o != null) { o.name = s.name; o.link = s.link; if (o.countryCode.isEmpty()) o.countryCode = s.countryCode; merged += o }
                    else { s.subId = sub.id; merged += s }
                }
                var at = list.indexOfFirst { it.subId == sub.id }
                list.removeAll { it.subId == sub.id }
                if (at < 0 || at > list.size) at = list.size
                list.addAll(at, merged)
                if (get(selectedId) == null) selectedId = list.firstOrNull()?.id ?: ""
                sub.updated = System.currentTimeMillis(); sub.count = merged.size; sub.error = ""
                val added = merged.count { it.key !in old }
                msg = "${sub.name}: ${merged.size} servers, $added new" + if (r.unsupported > 0) ", ${r.unsupported} unsupported skipped" else ""
                needGeo = merged.filter { it.countryCode.isEmpty() }.map { it.id }
            }
            changed()
            geoLookup(needGeo)
            VpnHub.i("Subscription updated – $msg")
            msg
        } catch (e: Exception) {
            synchronized(this) { sub.error = e.message ?: e.javaClass.simpleName; sub.updated = System.currentTimeMillis() }
            changed()
            VpnHub.w("Subscription ${sub.name} failed: ${e.message}")
            "${sub.name}: ${e.message}"
        }
    }

    /** Updates subscriptions whose auto-update interval has passed (called when the app opens). */
    fun autoUpdate(prefs: Prefs) {
        val hours = prefs.v2SubHours
        if (hours <= 0) return
        val due = subs().filter { it.url.isNotBlank() && it.autoUpdate && System.currentTimeMillis() - it.updated > hours * 3600_000L }
        if (due.isNotEmpty()) net.execute { due.forEach { updateSub(it.id, prefs) } }
    }

    // ------------------------------------------------------------------ persistence / notify

    /** [light]: test results – the list is saved and redrawn at most every ~0.5 s (thousands of updates per test run). */
    private fun changed(light: Boolean = false) {
        save(if (light) 3000 else 600)
        if (light) {
            if (notifyPending) return
            notifyPending = true
            main.postDelayed({ notifyPending = false; listeners.forEach { runCatching { it() } } }, 350)
        } else main.post { listeners.forEach { runCatching { it() } } }
    }

    private fun save(delayMs: Long = 600) {
        if (!ready || savePending) return
        savePending = true
        io.schedule({
            savePending = false
            try {
                val json = synchronized(this) {
                    JSONObject().put("selected", selectedId)
                        .put("servers", JSONArray().apply { list.forEach { put(it.toJson()) } })
                        .put("subs", JSONArray().apply { subs.forEach { put(it.toJson()) } }).toString()
                }
                val tmp = File(file.path + ".tmp")
                tmp.writeText(json)
                if (!tmp.renameTo(file)) { file.delete(); tmp.renameTo(file) }
            } catch (e: Exception) { VpnHub.e("Could not save v2ray.json: ${e.message}") }
        }, delayMs, TimeUnit.MILLISECONDS)
    }

    /** v1.5.3: country for servers without a flag in their name – built-in offline database, no lookup service. */
    private val geoPool = java.util.concurrent.Executors.newFixedThreadPool(4) { r -> Thread(r, "v2-geo").apply { isDaemon = true } }
    private val geoPending = java.util.concurrent.atomic.AtomicInteger()
    fun geoLookup(ids: List<String>) {
        for (id in ids) {
            if (get(id)?.countryCode?.isEmpty() != true) continue
            geoPending.incrementAndGet()
            geoPool.execute {
                try {
                    val s = get(id)?.takeIf { it.countryCode.isEmpty() }
                    val code = s?.let { com.tunnelix.core.GeoDb.countryOfHost(it.host) }
                    if (s != null && code != null) synchronized(this) { s.countryCode = code.lowercase(); s.country = Flags.nameFor(code) }
                } catch (e: Exception) { VpnHub.d("Flag lookup: ${e.message}") }
                finally { val left = geoPending.decrementAndGet(); if (left == 0 || left % 25 == 0) changed(light = true) }
            }
        }
    }
}
