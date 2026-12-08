package com.tunnelix.app

import android.graphics.Bitmap
import android.graphics.Canvas
import android.os.Looper
import android.view.View
import com.tunnelix.core.NegotiatedInfo
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File
import java.net.InetAddress

/** Renders every page in dark and light theme to PNG files (build/shots) for visual review. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w400dp-h880dp-xxhdpi")
class ScreenshotTest {
    private fun snap(a: MainActivity, file: File) {
        shadowOf(Looper.getMainLooper()).idle()
        val v: View = a.window.decorView
        v.measure(View.MeasureSpec.makeMeasureSpec(1200, View.MeasureSpec.EXACTLY), View.MeasureSpec.makeMeasureSpec(2640, View.MeasureSpec.EXACTLY))
        v.layout(0, 0, 1200, 2640)
        val bmp = Bitmap.createBitmap(1200, 2640, Bitmap.Config.ARGB_8888)
        v.draw(Canvas(bmp))
        file.outputStream().use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test fun shots() {
        Ui.noAnim = true
        println("SHOT: start")
        val app = RuntimeEnvironment.getApplication()
        val servers = """[
          {"id":"a","name":"Japan · vpn632254640","host":"vpn632254640.opengw.net","port":1822,"country":"Japan","cc":"JP","speed":858.9,"ping":12,"status":"OK","statusAt":${System.currentTimeMillis() - 120000}},
          {"id":"b","name":"Korea · vpn413896691","host":"vpn413896691.opengw.net","port":1472,"country":"Korea Republic of","cc":"KR","speed":412.3,"ping":31,"status":"FAILED","statusAt":${System.currentTimeMillis() - 7200000}},
          {"id":"c","name":"My server","host":"vpn154774581.opengw.net","port":1968,"country":"United States","cc":"US","speed":0,"ping":-1,"status":"OK","statusAt":${System.currentTimeMillis() - 30000},"statusManual":true},
          {"id":"d","name":"Thailand · public-vpn-189","host":"219.100.37.180","port":443,"country":"Thailand","cc":"TH","speed":96.4,"ping":48},
          {"id":"e","name":"Germany · vpn998877","host":"vpn998877.opengw.net","port":995,"country":"Germany","cc":"DE","speed":220.0,"ping":160},
          {"id":"l1","name":"Japan · public-vpn-178","host":"219.100.37.178","port":500,"country":"Japan","cc":"JP","speed":120.5,"ping":9,"proto":"l2tp","psk":"vpn","status":"OK","statusAt":${System.currentTimeMillis() - 60000}},
          {"id":"l2","name":"Office L2TP","host":"vpn.example.org","port":500,"country":"Germany","cc":"DE","proto":"l2tp","psk":"secret"},
          {"id":"o1","name":"Japan · public-vpn-25 · TCP","host":"219.100.37.25","port":443,"country":"Japan","cc":"JP","speed":310.2,"ping":7,"proto":"ovpn","ovpnProto":"tcp","status":"OK","statusAt":${System.currentTimeMillis() - 30000}},
          {"id":"o2","name":"Korea · vpn413896691 · UDP","host":"121.140.12.9","port":1195,"country":"Korea Republic of","cc":"KR","speed":88.0,"ping":40,"proto":"ovpn","ovpnProto":"udp","status":"FAILED","statusAt":${System.currentTimeMillis() - 900000}}
        ]"""
        app.getSharedPreferences("sstp_settings", 0).edit().putString("servers", servers).putString("selected", "a").commit()
        val out = File("build/shots").apply { mkdirs() }
        // v1.4: V2Ray servers (written before V2Store.init runs in MainActivity.onCreate)
        val vmess = "vmess://" + com.tunnelix.core.B64.encode("""{"v":"2","ps":"\uD83C\uDDE8\uD83C\uDDE6 Canada VMess","add":"ca.example.com","port":"8443","id":"6b1f6c2e-3f6a-4d8e-9a51-1c2b3d4e5f60","aid":"0","net":"httpupgrade","path":"/hu","host":"ca.example.com","tls":"tls","sni":"ca.example.com"}""".toByteArray())
        val links = listOf(
            "vless://11111111-2222-3333-4444-555555555555@104.21.32.1:443?type=ws&security=tls&path=%2Fws&host=de.example.com&sni=de.example.com#%F0%9F%87%A9%F0%9F%87%AA%20Germany%20%C2%B7%20WS%20CDN",
            "vless://11111111-2222-3333-4444-555555555556@203.0.113.10:443?type=tcp&security=reality&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=ab12&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#%F0%9F%87%B3%F0%9F%87%B1%20Netherlands%20REALITY",
            "trojan://secret@fi.example.org:443?security=tls&sni=fi.example.org&type=grpc&serviceName=gr#%F0%9F%87%AB%F0%9F%87%AE%20Finland%20gRPC",
            "hysteria2://pw@jp.example.net:443/?sni=jp.example.net&obfs=salamander&obfs-password=x#%F0%9F%87%AF%F0%9F%87%B5%20Tokyo%20Hysteria2",
            vmess,
            "ss://YWVzLTI1Ni1nY206cGFzcw@198.51.100.7:8388#%F0%9F%87%BA%F0%9F%87%B8%20US%20Shadowsocks",
            "vless://11111111-2222-3333-4444-555555555557@tr.example.com:2053?type=xhttp&security=tls&path=%2Fx&sni=tr.example.com#%F0%9F%87%B9%F0%9F%87%B7%20Turkey%20XHTTP",
        )
        val v2list = links.mapNotNull { com.tunnelix.core.V2Link.parse(it) }
        check(v2list.size == links.size) { "only ${v2list.size} of ${links.size} sample links parsed" }
        val delays = listOf(312, 188, 905, 1240, -2, -1, 655); val pings = listOf(41, 63, 120, -1, -2, 88, 97)
        v2list.forEachIndexed { i, sv -> sv.delayMs = delays[i]; sv.pingMs = pings[i]; sv.subId = if (i < 4) "sub1" else "" }
        val subJson = org.json.JSONObject().put("id", "sub1").put("name", "barry-far · all configs").put("url", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt")
            .put("auto", true).put("updated", System.currentTimeMillis() - 5_400_000).put("count", 3674).put("error", "")
        val sub2 = org.json.JSONObject().put("id", "sub2").put("name", "My provider").put("url", "https://example.com/sub/very/long/path/token-abcdef0123456789")
            .put("auto", false).put("updated", System.currentTimeMillis() - 86_400_000).put("count", 0).put("error", "HTTP 403")
        File(app.filesDir, "v2ray.json").writeText(org.json.JSONObject().put("selected", v2list[1].id)
            .put("servers", org.json.JSONArray().apply { v2list.forEach { put(it.toJson()) } })
            .put("subs", org.json.JSONArray().put(subJson).put(sub2)).toString())
        for (theme in listOf("dark", "light")) {
            app.getSharedPreferences("sstp_settings", 0).edit().putString("homeTab", "sstp").putString("discoverTab", "sstp").commit()
            app.getSharedPreferences("sstp_settings", 0).edit().putString("theme", theme)
                .putString("connMode", if (theme == "light") "proxy" else "vpn")
                .putString("appFilterMode", if (theme == "dark") "allow" else "all").putString("appFilterList", "org.telegram.messenger,com.android.chrome")
                .putString("mirrorList", "http://150.40.105.16:33958/en/\tCroatia\nhttp://160.251.62.107:46080/en/\tJapan")
                .putLong("mirrorsUpdated", System.currentTimeMillis() - 3_600_000).commit()
            if (theme == "dark") {
                val srv = ServerEntry(id = "a", name = "Japan · vpn632254640", host = "vpn632254640.opengw.net", port = 1822)
                val info = NegotiatedInfo(InetAddress.getByName("10.244.156.110") as java.net.Inet4Address, InetAddress.getByName("1.0.0.1") as java.net.Inet4Address, null,
                    listOf(InetAddress.getByName("10.244.254.254"), InetAddress.getByName("8.8.8.8")), 1400, InetAddress.getByName("115.36.180.110"),
                    "vpn632254640.opengw.net", "TLSv1.3", "TLS_AES_256_GCM_SHA384", "MS-CHAPv2")
                VpnHub.setState(VpnState.CONNECTED, srv, info)
                VpnHub.setStats(184_320_000, 12_400_000, 2_450_000, 186_000)
            } else VpnHub.setState(VpnState.DISCONNECTED)
            VpnHub.i("Connecting to vpn632254640.opengw.net:1822 (TLS=Auto, auth=Auto)")
            VpnHub.w("Attempt with SNI=(server host) failed: SocketTimeoutException")
            VpnHub.e("Connection failed: Connection lost")
            VpnHub.d("LCP: accepted server options (auth=MsChapV2, peer MRU=1500)")
            println("SHOT: building activity $theme")
            val ctl = Robolectric.buildActivity(MainActivity::class.java).setup()
            println("SHOT: activity ready")
            val a = ctl.get()
            val show = MainActivity::class.java.getDeclaredMethod("showPage", Int::class.java, Boolean::class.java).apply { isAccessible = true }
            val logsTab = MainActivity::class.java.getDeclaredMethod("showLogsTab", Int::class.java).apply { isAccessible = true }
            for (page in 0..4) {
                if (page == 4) logsTab.invoke(a, 1) else show.invoke(a, page, false)
                shadowOf(Looper.getMainLooper()).idle()
                val v: View = a.window.decorView
                val w = 1200; val h = 2640
                v.measure(View.MeasureSpec.makeMeasureSpec(w, View.MeasureSpec.EXACTLY), View.MeasureSpec.makeMeasureSpec(h, View.MeasureSpec.EXACTLY))
                v.layout(0, 0, w, h)
                val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
                v.draw(Canvas(bmp))
                println("SHOT: rendered $theme-$page")
                File(out, "$theme-$page.png").outputStream().use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
            }
            // Discover with results (long values to check that nothing overflows)
            val f = MainActivity::class.java.getDeclaredField("fetched").apply { isAccessible = true }
            fun g(cc: String, country: String, host: String, port: Int, sp: Double, ping: Int, sess: Int, users: Long, tr: String, pol: String) =
                com.tunnelix.core.VpnGateServer(country, host, "219.100.37.${port % 250}", "", host, port, sess, "12 days", users, sp, ping, tr, pol, "op", 100, cc)
            f.set(a, listOf(
                g("JP", "Japan", "vpn632254640.opengw.net", 1822, 1858.9, 12, 211, 4_812_333, "93,212.55 GB", "Logs deleted in 2 weeks"),
                g("KR", "Korea Republic of", "vpn413896691.opengw.net", 1472, 412.3, 31, 48, 120_000, "1,024.10 GB", "Logs deleted in 2 weeks"),
                g("US", "United States", "public-vpn-1234567890123.opengw.net", 443, 96.4, -1, 5, 900, "12.00 GB", ""),
                g("TH", "Thailand", "vpn998877.opengw.net", 995, 8.2, 160, 1, 12, "", "No logs")))
            val fa = MainActivity::class.java.getDeclaredField("fetchAdapter").apply { isAccessible = true }.get(a) as android.widget.BaseAdapter
            show.invoke(a, 1, false)
            fa.notifyDataSetChanged()
            MainActivity::class.java.getDeclaredMethod("updateFetchBar").apply { isAccessible = true }.invoke(a)
            snap(a, File(out, "$theme-discover.png"))
            // full-length settings page
            show.invoke(a, 2, false)
            shadowOf(Looper.getMainLooper()).idle()
            val pagesF = MainActivity::class.java.getDeclaredField("pages").apply { isAccessible = true }
            val sv = (pagesF.get(a) as Array<*>)[2] as android.widget.ScrollView
            val child = sv.getChildAt(0)
            child.measure(View.MeasureSpec.makeMeasureSpec(1200, View.MeasureSpec.EXACTLY), View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
            child.layout(0, 0, 1200, child.measuredHeight)
            val bmp2 = Bitmap.createBitmap(1200, child.measuredHeight, Bitmap.Config.ARGB_8888)
            Canvas(bmp2).apply { drawColor(Ui.p.bg); child.draw(this) }
            File(out, "$theme-settings-full.png").outputStream().use { bmp2.compress(Bitmap.CompressFormat.PNG, 100, it) }
            println("SHOT: extra $theme done")
            // ---- v1.4: V2Ray pages
            if (theme == "dark") {
                VpnHub.setStateV2(VpnState.CONNECTED, v2list[1])
                VpnHub.v2Info = "Protocol   : VLESS · RAW+REALITY\nServer     : 203.0.113.10:443\nSNI        : www.microsoft.com\nCore       : Xray 26.11.9\nDNS        : https://1.1.1.1/dns-query, 8.8.8.8\nIP         : IPv4 (IPv6 blocked)\nExtras     : TLS fragment\n"
                VpnHub.setStats(96_120_000, 7_400_000, 1_250_000, 96_000)
            } else VpnHub.setStateV2(VpnState.DISCONNECTED)
            val now = System.currentTimeMillis()
            listOf("www.google.com:443" to com.tunnelix.core.RequestAction.PROXIED, "api.telegram.org:443" to com.tunnelix.core.RequestAction.PROXIED,
                "www.digikala.com:443" to com.tunnelix.core.RequestAction.DIRECT, "8.8.8.8:53" to com.tunnelix.core.RequestAction.PROXIED,
                "[2a00:1450:4001:82b::200e]:443" to com.tunnelix.core.RequestAction.BLOCKED, "i.ytimg.com:443" to com.tunnelix.core.RequestAction.PROXIED,
                "aparat.com:443" to com.tunnelix.core.RequestAction.DIRECT, "connectivitycheck.gstatic.com:80" to com.tunnelix.core.RequestAction.PROXIED)
                .forEachIndexed { i, (d, act) -> VpnHub.addRequest(com.tunnelix.core.RequestEntry(now - (8 - i) * 1700L, d, if (d.endsWith(":53")) "UDP" else "TCP", act, "tun-in")) }
            val setTab = MainActivity::class.java.getDeclaredMethod("setHomeTab", String::class.java).apply { isAccessible = true }
            show.invoke(a, 0, false); setTab.invoke(a, "v2")
            snap(a, File(out, "$theme-v2-home.png"))
            a.openDiscover("v2")
            snap(a, File(out, "$theme-v2-discover.png"))
            show.invoke(a, 3, false); logsTab.invoke(a, 2)
            snap(a, File(out, "$theme-v2-requests.png"))
            // ---- v1.5: L2TP / OpenVPN tabs
            show.invoke(a, 0, false); setTab.invoke(a, "l2tp"); snap(a, File(out, "$theme-l2tp-home.png"))
            setTab.invoke(a, "ovpn"); snap(a, File(out, "$theme-ovpn-home.png"))
            a.openDiscover("ovpn")
            fun go(cc: String, country: String, host: String, ip: String, tcp: Int, udp: Int, sp: Double, ping: Int) =
                com.tunnelix.core.VpnGateServer(country, host, ip, "", "", 0, 20, "3 days", 5000, sp, ping, "", "Logs deleted in 2 weeks", "op", 100, cc,
                    hasSstp = false, ovpnTcpPort = tcp, ovpnUdpPort = udp)
            val fb = MainActivity::class.java.getDeclaredField("fetchedBy").apply { isAccessible = true }.get(a) as HashMap<String, List<com.tunnelix.core.VpnGateServer>>
            fb["ovpn"] = listOf(go("JP", "Japan", "public-vpn-178.opengw.net", "219.100.37.178", 443, 1195, 812.0, 9),
                go("KR", "Korea Republic of", "vpn413896691.opengw.net", "121.140.12.9", 1472, 0, 120.0, 33), go("US", "United States", "vpn1.opengw.net", "8.8.4.4", 0, 1194, 40.0, -1))
            val pr = MainActivity::class.java.getDeclaredField("probeResults").apply { isAccessible = true }.get(a) as java.util.concurrent.ConcurrentHashMap<String, Pair<String, Boolean>>
            pr["219.100.37.178"] = "Active · UDP 96 ms · TCP 120 ms" to true; pr["8.8.4.4"] = "No answer · UDP ✗" to false
            MainActivity::class.java.getDeclaredMethod("applyFetchSort").apply { isAccessible = true }.invoke(a)
            MainActivity::class.java.getDeclaredMethod("updateFetchBar").apply { isAccessible = true }.invoke(a)
            snap(a, File(out, "$theme-ovpn-discover.png"))
            show.invoke(a, 3, false); logsTab.invoke(a, 0); snap(a, File(out, "$theme-status.png"))
            setTab.invoke(a, "sstp")
            println("SHOT: v15 $theme done " + java.io.File(app.filesDir, "servers").list()?.size)
            logsTab.invoke(a, 0)
            snap(a, File(out, "$theme-v2-status.png"))
            // V2Ray settings section (end of the settings page)
            show.invoke(a, 2, false)
            shadowOf(Looper.getMainLooper()).idle()
            child.measure(View.MeasureSpec.makeMeasureSpec(1200, View.MeasureSpec.EXACTLY), View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
            child.layout(0, 0, 1200, child.measuredHeight)
            val hh = minOf(2640, child.measuredHeight)
            val bmp3 = Bitmap.createBitmap(1200, hh, Bitmap.Config.ARGB_8888)
            Canvas(bmp3).apply { drawColor(Ui.p.bg); translate(0f, -(child.measuredHeight - hh).toFloat()); child.draw(this) }
            File(out, "$theme-v2-settings.png").outputStream().use { bmp3.compress(Bitmap.CompressFormat.PNG, 100, it) }
            VpnHub.setStateV2(VpnState.DISCONNECTED)
            println("SHOT: v2 $theme done")
            ctl.pause().stop().destroy()
        }
    }
}
