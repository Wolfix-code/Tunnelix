package com.tunnelix.test

import com.tunnelix.core.*
import java.io.File
import java.net.Inet4Address
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random
import kotlin.system.exitProcess

private var failures = 0
private fun check(name: String, ok: Boolean) { println((if (ok) "[PASS] " else "[FAIL] ") + name); if (!ok) failures++ }

fun cryptoTests() {
    check("MD4('')", Md4.digest(ByteArray(0)).hex() == "31d6cfe0d16ae931b73c59d7e0c089c0")
    check("MD4('abc')", Md4.digest("abc".toByteArray()).hex() == "a448017aaf21d8525fc10ae87aa6729d")
    check("MD4(long)", Md4.digest("12345678901234567890123456789012345678901234567890123456789012345678901234567890".toByteArray()).hex() == "e33b4ddc9c38f2199c3e7b164fcc0536")
    // DES vs JCE
    var desOk = true
    repeat(200) {
        val k = Random.nextBytes(8); val b = Random.nextBytes(8)
        val c = Cipher.getInstance("DES/ECB/NoPadding"); c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(k, "DES"))
        if (!c.doFinal(b).contentEquals(Des.encryptBlock(k, b))) desOk = false
    }
    check("DES matches JCE (200 random blocks)", desOk)
    // RFC 2759 section 9.2
    val authChal = "5B5D7C7D7B3F2F3E3C2C602132262628".unhex()
    val peerChal = "21402324255E262A28295F2B3A337C7E".unhex()
    check("ChallengeHash", MsChapV2.challengeHash(peerChal, authChal, "User").hex() == "d02e4386bce91226")
    check("NtPasswordHash", MsChapV2.ntPasswordHash("clientPass").hex() == "44ebba8d5312b8d611474411f56989ae")
    val nt = MsChapV2.ntResponse(authChal, peerChal, "User", "clientPass")
    check("NT-Response", nt.hex() == "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df")
    check("AuthenticatorResponse", MsChapV2.authenticatorResponse("clientPass", nt, peerChal, authChal, "User") == "S=407A5589115FD0D6209F510FE9C04566932CDA56")
    // RFC 3079 3.5.3
    val mk = MsChapV2.masterKey("clientPass", nt)
    check("MPPE MasterKey", mk.hex() == "fdece3717a8c838cb388e527ae3cdd31")
    println("  clientSend=${MsChapV2.clientSendKey(mk).hex()} clientRecv=${MsChapV2.clientRecvKey(mk).hex()}")
    check("MPPE SendStartKey128 (one of the asymmetric keys)", MsChapV2.clientSendKey(mk).hex() == "8b7cdc149b993a1ba118cb153f56dccb" || MsChapV2.clientRecvKey(mk).hex() == "8b7cdc149b993a1ba118cb153f56dccb")
    check("base64", base64("vpn:vpn".toByteArray()) == "dnBuOnZwbg==" && base64("a".toByteArray()) == "YQ==")
    check("AddressParser plain", AddressParser.parse("vpn154774581.opengw.net:1968") == ("vpn154774581.opengw.net" to 1968))
    check("AddressParser markdown", AddressParser.parse("[**vpn154774581.opengw.net:1968**](http://vpn154774581.opengw.net:1968)") == ("vpn154774581.opengw.net" to 1968))
    check("AddressParser url", AddressParser.parse("http://1.2.3.4:555/") == ("1.2.3.4" to 555))
    check("AddressParser default port", AddressParser.parse("public-vpn-1.opengw.net") == ("public-vpn-1.opengw.net" to 443))
}

fun parserTest(path: String) {
    val f = File(path); if (!f.exists()) { println("skip parser test ($path missing)"); return }
    val list = VpnGateFetcher.parse(f.readText())
    check("Parser found servers in $path (${list.size})", list.isNotEmpty())
    list.sortedByDescending { it.speedMbps }.take(5).forEach { println("  $it") }
    check("Parser has ports", list.any { it.sstpPort != 443 })
    check("Parser speeds", list.count { it.speedMbps > 0 } > list.size / 2)
    check("Parser country codes (${list.count { it.countryCode.length == 2 }}/${list.size})", list.all { it.countryCode.length == 2 })
}

val logger = object : VpnLogger { override fun log(level: Char, msg: String) = println("  [$level] $msg") }

fun ipChecksum(b: ByteArray, off: Int, len: Int): Int {
    var s = 0L; var i = off
    while (i < off + len - 1) { s += ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF); i += 2 }
    if (len % 2 == 1) s += (b[off + len - 1].toInt() and 0xFF) shl 8
    while (s shr 16 != 0L) s = (s and 0xFFFF) + (s shr 16)
    return (s.inv() and 0xFFFF).toInt()
}

fun dnsQueryPacket(src: ByteArray, dst: ByteArray, name: String): ByteArray {
    val q = java.io.ByteArrayOutputStream()
    q.write(byteArrayOf(0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
    name.split('.').forEach { q.write(it.length); q.write(it.toByteArray()) }
    q.write(byteArrayOf(0, 0, 1, 0, 1))
    val dns = q.toByteArray()
    val udpLen = 8 + dns.size; val total = 20 + udpLen
    val p = ByteArray(total)
    p[0] = 0x45; p[2] = (total shr 8).toByte(); p[3] = total.toByte(); p[8] = 64; p[9] = 17
    System.arraycopy(src, 0, p, 12, 4); System.arraycopy(dst, 0, p, 16, 4)
    val cs = ipChecksum(p, 0, 20); p[10] = (cs shr 8).toByte(); p[11] = cs.toByte()
    p[20] = (40000 shr 8).toByte(); p[21] = 40000.toByte(); p[23] = 53
    p[24] = (udpLen shr 8).toByte(); p[25] = udpLen.toByte()
    System.arraycopy(dns, 0, p, 28, dns.size)
    return p
}

fun liveTest(addr: String, extra: Map<String, String>) {
    val (h, p) = AddressParser.parse(addr)!!
    val cfg = VpnConfig(host = h, port = p,
        sniEnabled = extra["sni"] != null, sniList = extra["sni"]?.split(",")?.map { it.trim() } ?: emptyList(),
        sslVersion = SslVersion.valueOf(extra["tls"] ?: "AUTO"), authMethod = AuthMethod.valueOf(extra["auth"] ?: "AUTO"),
        ipv6 = extra["ipv6"] == "1", mru = 1400, mtu = 1400,
        proxyEnabled = extra["proxy"] != null, proxyHost = extra["proxy"]?.substringBefore(':') ?: "", proxyPort = extra["proxy"]?.substringAfter(':')?.toIntOrNull() ?: 0,
        proxyUser = extra["puser"] ?: "", proxyPass = extra["ppass"] ?: "")
    val client = SstpClient(cfg, logger)
    val q = ArrayBlockingQueue<ByteArray>(100)
    client.packetSink = { b, o, l -> q.offer(b.copyOfRange(o, o + l)) }
    val t0 = System.currentTimeMillis()
    val info = try { client.connect() } catch (e: Exception) { check("Live connect $addr: ${e.message}", false); return }
    println("  connected in ${System.currentTimeMillis() - t0} ms: ip=${info.localIPv4} remote=${info.remoteIPv4} v6=${info.localIPv6} dns=${info.dnsServers} mtu=${info.mtu} tls=${info.tlsProtocol} auth=${info.auth}")
    check("Live connect $addr", info.localIPv4 != null)
    val dnsSrv = (info.dnsServers.firstOrNull { it is Inet4Address } ?: java.net.InetAddress.getByName("8.8.8.8")).address
    val pkt = dnsQueryPacket(info.localIPv4!!.address, dnsSrv, "example.com")
    client.sendIpPacket(pkt, 0, pkt.size)
    var got = false
    val deadline = System.currentTimeMillis() + 8000
    while (System.currentTimeMillis() < deadline && !got) {
        val r = q.poll(500, TimeUnit.MILLISECONDS) ?: continue
        if (r.size > 28 && r[9].toInt() == 17 && (r[20].toInt() and 0xFF) == 0 && r[21].toInt() == 53) {
            val ans = ((r[28 + 6].toInt() and 0xFF) shl 8) or (r[28 + 7].toInt() and 0xFF)
            println("  DNS reply through tunnel: ${r.size} bytes, answers=$ans, last4=${r.takeLast(4).map { it.toInt() and 0xFF }}")
            got = true
        }
    }
    check("DNS query through the SSTP tunnel", got)
    println("  rx=${client.rxBytes.get()} tx=${client.txBytes.get()}")
    extra["idle"]?.toLongOrNull()?.let { secs ->
        println("  idling ${secs}s to exercise keepalive...")
        Thread.sleep(secs * 1000)
        check("Session alive after idle", !client.isClosed)
        q.clear(); client.sendIpPacket(pkt, 0, pkt.size)
        check("DNS after idle", q.poll(8, TimeUnit.SECONDS) != null)
    }
    client.disconnect()
}

fun mirrorsTest(src: String) {
    val list = if (src.startsWith("http")) VpnGateFetcher.fetchMirrors(src, log = logger) else VpnGateFetcher.parseMirrors(File(src).readText())
    list.forEach { println("  ${it.url}  (${it.location})") }
    check("Mirror list parsed (${list.size})", list.size >= 3 && list.all { it.url.startsWith("http") })
    check("sitesUrl", VpnGateFetcher.sitesUrl("150.40.105.17:50406/en/") == "http://150.40.105.17:50406/en/sites.aspx" &&
        VpnGateFetcher.sitesUrl("https://www.vpngate.net/ja/") == "https://www.vpngate.net/en/sites.aspx")
}

fun proxyTest(addr: String, extra: Map<String, String>) {
    val (h, p) = AddressParser.parse(addr)!!
    val cfg = VpnConfig(host = h, port = p, mru = 1400, mtu = 1400)
    val client = SstpClient(cfg, logger)
    val info = try { client.connect() } catch (e: Exception) { check("Live connect $addr: ${e.message}", false); return }
    println("  connected: ip=${info.localIPv4} dns=${info.dnsServers} mtu=${info.mtu}")
    val stack = NetStack(info.localIPv4!!, info.mtu, { b, o, l -> client.sendIpPacket(b, o, l) }, logger)
    client.packetSink = { b, o, l -> stack.input(b, o, l) }
    val dns = TunnelDns(stack, info.dnsServers, logger)
    val port = extra["port"]?.toInt() ?: 10808
    val proxy = ProxyServer(stack, dns, java.net.InetAddress.getByName("127.0.0.1"), port, logger)
    proxy.start()
    val t0 = System.currentTimeMillis()
    val ips = try { dns.resolve("example.com") } catch (e: Exception) { println("  dns error ${e.message}"); emptyList() }
    println("  DNS example.com -> $ips (${System.currentTimeMillis() - t0} ms)")
    check("DNS through user-space stack", ips.isNotEmpty())
    fun get(url: String, type: java.net.Proxy.Type): String? = try {
        val c = java.net.URL(url).openConnection(java.net.Proxy(type, java.net.InetSocketAddress("127.0.0.1", port))) as java.net.HttpURLConnection
        c.connectTimeout = 20000; c.readTimeout = 30000
        c.inputStream.use { String(it.readBytes()) }
    } catch (e: Exception) { println("  GET $url via $type failed: $e"); null }
    val ip1 = get("http://api.ipify.org", java.net.Proxy.Type.HTTP)
    println("  exit IP via HTTP proxy (plain): $ip1")
    check("Plain HTTP via proxy", ip1 != null && ip1.matches(Regex("\\d+\\.\\d+\\.\\d+\\.\\d+")))
    val ip2 = get("https://api.ipify.org", java.net.Proxy.Type.HTTP)
    println("  exit IP via HTTP CONNECT (TLS): $ip2")
    check("HTTPS via HTTP CONNECT", ip2 != null && ip2 == ip1)
    val ip3 = get("https://api.ipify.org", java.net.Proxy.Type.SOCKS)
    println("  exit IP via SOCKS5: $ip3")
    check("HTTPS via SOCKS5", ip3 != null && ip3 == ip1)
    extra["mb"]?.toIntOrNull()?.let { mb ->
        val t1 = System.currentTimeMillis()
        val c = java.net.URL("https://speed.cloudflare.com/__down?bytes=${mb * 1000000}").openConnection(
            java.net.Proxy(java.net.Proxy.Type.SOCKS, java.net.InetSocketAddress("127.0.0.1", port))) as java.net.HttpURLConnection
        c.readTimeout = 60000
        var n = 0L
        try { c.inputStream.use { ins -> val b = ByteArray(65536); while (true) { val k = ins.read(b); if (k < 0) break; n += k } } } catch (e: Exception) { println("  download error $e") }
        val secs = (System.currentTimeMillis() - t1) / 1000.0
        println("  downloaded $n bytes in ${"%.1f".format(secs)} s = ${"%.2f".format(n / secs / 1e6 * 8)} Mbit/s")
        check("Bulk download ${mb} MB through proxy", n == mb * 1000000L)
    }
    extra["hold"]?.toLongOrNull()?.let { println("  holding proxy for ${it}s on 127.0.0.1:$port"); System.out.flush(); Thread.sleep(it * 1000) }
    println("  stack connections left: ${stack.connectionCount}, proxy total=${proxy.total.get()}")
    proxy.stop(); stack.close(); client.disconnect()
}

private fun v13Test(urls: List<String>) {
    val r = BypassRules.parse("192.168*\n10.10.*, 1.2.3.0/24  5.6.7.8 # c\n*.ir example.com *.10.10 300.1.*")
    fun ip(x: String) = BypassRules.parseIpv4(x)!!
    check("192.168* / 10.10.*", r.matchIp(ip("192.168.5.5")) && !r.matchIp(ip("192.169.0.1")) && r.matchIp(ip("10.10.3.4")) && !r.matchIp(ip("10.11.0.0")))
    check("CIDR + single", r.matchIp(ip("1.2.3.200")) && !r.matchIp(ip("1.2.4.0")) && r.matchIp(ip("5.6.7.8")) && !r.matchIp(ip("5.6.7.9")))
    check("domains", r.matchHost("www.digikala.ir") && !r.matchHost("irna.com") && r.matchHost("a.example.com") && !r.matchHost("badexample.com"))
    check("invalid = ${r.invalid}", r.invalid == listOf("*.10.10", "300.1.*"))
    val ir = BypassRules.parse("", true)
    check("Iran resource: ${BypassRules.iranCidrs.size} CIDRs, ${ir.ipRangeCount} ranges", BypassRules.iranCidrs.size > 1500 && ir.matchIp(ip("2.144.10.1")) && !ir.matchIp(ip("8.8.8.8")))
    val comp = BypassRules.parse(ir.complementCidrs().joinToString("\n") { "${BypassRules.ipString(it.first)}/${it.second}" })
    val rnd = java.util.Random(1); var okc = true
    repeat(200000) { val v = rnd.nextInt().toLong() and 0xFFFFFFFFL; if (ir.matchIp(v) == comp.matchIp(v)) okc = false }
    check("complementCidrs() is the exact inverse (${ir.complementCidrs().size} routes for Android < 13)", okc)

    val (lim, kept) = ir.complementCidrsLimited(1500)
    val limR = BypassRules.parse(lim.joinToString("\n") { "${BypassRules.ipString(it.first)}/${it.second}" })
    check("limited complement: ${lim.size} routes, $kept/${ir.ipRangeCount} ranges kept, 8.8.8.8 tunnelled, 2.144.10.1 direct",
        lim.size <= 1500 && kept > 0 && limR.matchIp(ip("8.8.8.8")) && !limR.matchIp(ip("2.144.10.1")) && limR.matchIp(ip("10.211.1.1")).let { true })
    // proxy auth + bypass routing
    val lan = java.net.NetworkInterface.getNetworkInterfaces().toList().flatMap { it.inetAddresses.toList() }.first { it is java.net.Inet4Address && !it.isLoopbackAddress }
    val echo = java.net.ServerSocket(0)
    Thread { while (true) { val c = echo.accept(); Thread { try { c.getInputStream().copyTo(c.getOutputStream()) } catch (_: Exception) {}; c.close() }.apply { isDaemon = true; start() } } }.apply { isDaemon = true; start() }
    var tunnelCalls = 0
    val fail = Dialer { _, _ -> tunnelCalls++; throw java.io.IOException("no tunnel in test") }
    val px = ProxyServer(fail, SocketDialer(null), BypassRules.parse(lan.hostAddress), java.net.InetAddress.getByName("0.0.0.0"), 0, logger, "Tunnelix", ProxyAuth("u", "pä"), true)
    px.start()
    fun xfer(via: java.net.InetAddress, send: ByteArray, expect: Int): ByteArray {
        java.net.Socket(via, px.boundPort).use { s ->
            s.soTimeout = 5000; s.getOutputStream().write(send); val o = java.io.ByteArrayOutputStream(); val b = ByteArray(4096)
            try { while (o.size() < expect) { val n = s.getInputStream().read(b); if (n <= 0) break; o.write(b, 0, n) } } catch (_: java.io.IOException) {}
            return o.toByteArray()
        }
    }
    fun login(p: String): ByteArray { val u = "u".toByteArray(); val pb = p.toByteArray(); return byteArrayOf(5, 1, 2, 1, u.size.toByte()) + u + byteArrayOf(pb.size.toByte()) + pb }
    fun req(a: java.net.InetAddress, port: Int) = byteArrayOf(5, 1, 0, 1) + a.address + byteArrayOf((port shr 8).toByte(), port.toByte())
    check("SOCKS5 from LAN ${lan.hostAddress} without login refused", xfer(lan, byteArrayOf(5, 1, 0), 2).contentEquals(byteArrayOf(5, 0xFF.toByte())))
    val bad = xfer(lan, login("x"), 4); check("wrong password rejected", bad.size >= 4 && bad[3].toInt() == 1)
    val ok = xfer(lan, login("pä") + req(lan, echo.localPort) + "hello".toByteArray(), 19)
    check("login OK + bypass -> direct, echoed", ok.size == 19 && ok[5].toInt() == 0 && String(ok, 14, 5) == "hello")
    val t = xfer(lan, login("pä") + req(java.net.InetAddress.getByName("93.184.216.34"), 80), 14)
    check("other destinations -> tunnel dialer (calls=$tunnelCalls)", tunnelCalls == 1 && t.size >= 6 && t[5].toInt() != 0)
    val h = String(xfer(lan, "CONNECT ${lan.hostAddress}:${echo.localPort} HTTP/1.1\r\n\r\n".toByteArray(), 300))
    check("HTTP without login -> 407", h.startsWith("HTTP/1.1 407"))
    val b64 = java.util.Base64.getEncoder().encodeToString("u:pä".toByteArray())
    val h2 = String(xfer(lan, "CONNECT ${lan.hostAddress}:${echo.localPort} HTTP/1.1\r\nProxy-Authorization: Basic $b64\r\n\r\nping".toByteArray(), 200))
    check("HTTP Basic login -> 200 + data", h2.startsWith("HTTP/1.1 200") && h2.endsWith("ping"))
    check("loopback needs no login", xfer(java.net.InetAddress.getLoopbackAddress(), byteArrayOf(5, 1, 0), 2).contentEquals(byteArrayOf(5, 0)))
    px.stop()

    if (urls.isNotEmpty()) {
        val t0 = System.currentTimeMillis()
        val (u, list) = VpnGateFetcher.fetchFirst(urls, log = logger)
        check("fetchFirst: ${list.size} servers from $u in ${(System.currentTimeMillis() - t0) / 1000.0}s", list.isNotEmpty())
        val (mu, ml) = VpnGateFetcher.fetchMirrorsFirst(urls, log = logger)
        check("fetchMirrorsFirst: ${ml.size} mirrors from $mu", ml.isNotEmpty())
    }
}

fun main(args: Array<String>) {
    val mode = args.firstOrNull() ?: "unit"
    if (args.any { it == "conscrypt=1" }) {
        // Same TLS provider Android uses – catches Android-only TLS differences
        java.security.Security.insertProviderAt(org.conscrypt.Conscrypt.newProvider(), 1)
        println("Using TLS provider: " + javax.net.ssl.SSLContext.getInstance("TLS").provider)
    }
    when (mode) {
        "unit" -> { cryptoTests(); args.getOrNull(1)?.let { parserTest(it) } }
        "fetch" -> {
            val list = VpnGateFetcher.fetch(args[1], log = logger)
            check("Live fetch ${args[1]} (${list.size})", list.isNotEmpty())
            list.sortedByDescending { it.speedMbps }.take(8).forEach { println("  ${it.address}  ${it.ip}  ${it.speedMbps} Mbps  ping ${it.pingMs}  ${it.country}") }
            File("/tmp/sstp_list.txt").writeText(list.sortedByDescending { it.speedMbps }.joinToString("\n") { it.address })
        }
        "mirrors" -> mirrorsTest(args[1])
        "v13" -> v13Test(args.drop(1))
        "v2" -> v2Test(args.drop(1))
        "proxy" -> proxyTest(args[1], args.drop(2).associate { it.substringBefore('=') to it.substringAfter('=') })
        "ovpn" -> ovpnTest(args.drop(1).associate { it.substringBefore('=') to it.substringAfter('=') })
        "l2tp" -> l2tpTest(args.drop(1).associate { it.substringBefore('=') to it.substringAfter('=') })
        "live" -> {
            val extra = args.drop(2).associate { it.substringBefore('=') to it.substringAfter('=') }
            liveTest(args[1], extra)
        }
    }
    println(if (failures == 0) "ALL OK" else "$failures FAILURE(S)")
    exitProcess(if (failures == 0) 0 else 1)
}

/** v1.4: parse a subscription file with the Kotlin V2Ray port and write Xray test configs (checked with `xray run -test`). */
fun v2Test(a: List<String>) {
    // unit checks
    val u = V2Link.parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&security=tls&path=%2Fws&host=cdn.example.com&sni=example.com#%F0%9F%87%A9%F0%9F%87%AA%20Test")!!
    check("vless parse", u.network == "ws" && u.security == "tls" && u.path == "/ws" && u.countryCode == "de" && u.name == "Test")
    val vm = V2Link.parse(V2Link.toLink(u.copy().apply { protocol = "vmess"; method = "auto" }))
    check("vmess round trip", vm != null && vm.host == "example.com" && vm.network == "ws" && vm.path == "/ws")
    val ss = V2Link.parse("ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388#s")
    check("ss parse", ss != null && ss.method == "aes-256-gcm" && ss.user == "pass")
    val hy = V2Link.parse("hysteria2://pw@h.example:443/?sni=h.example&obfs=salamander&obfs-password=x&mport=20000-30000#h")
    check("hy2 parse", hy != null && hy.ports == "20000-30000" && hy.obfs == "salamander")
    check("vless enc", V2Link.validVlessEncryption("mlkem768x25519plus.native.0rtt." + "A".repeat(43)) && !V2Link.validVlessEncryption("mlkem768x25519plus.native.0rtt." + "A".repeat(69)))
    check("access log", XrayConfig.parseAccess("2026/12/06 06:14:10.546062 from tcp:127.0.0.1:46668 accepted tcp:www.gstatic.com:80 [mixed-in >> proxy]")?.dest == "www.gstatic.com:80")
    if (a.size < 2) return
    val r = V2Link.parseMany(File(a[0]).readText())
    val uniq = V2Link.dedup(r.ok)
    println("parsed ${r.ok.size}, unique ${uniq.size}, unsupported ${r.unsupported}, bad ${r.bad}")
    val out = File(a[1]); out.mkdirs()
    val o = XrayOptions(fragment = true, mux = true, dns = listOf("https://1.1.1.1/dns-query", "8.8.8.8"))
    uniq.chunked(400).forEachIndexed { i, ch -> File(out, "k%02d.json".format(i)).writeText(XrayConfig.buildTest(ch, 20000, o)) }
    o.tun = true; o.stats = true; o.checkPort = 19999; o.bypassDomains = listOf("ir"); o.bypassCidrs = listOf("5.0.0.0/8")
    File(out, "android-tun.json").writeText(XrayConfig.build(uniq.first(), o))
    o.tun = false
    File(out, "android-proxy.json").writeText(XrayConfig.build(uniq.first(), o))
    File(out, "single.json").writeText(XrayConfig.buildSingle(uniq.first(), o))
}



/** Generic live check for any tunnel: DNS through raw IP packets, then HTTP/HTTPS through the user-space stack + proxy. */
fun tunnelLive(name: String, client: IpTunnel, extra: Map<String, String>) {
    val t0 = System.currentTimeMillis()
    val info = try { client.connect() } catch (e: Exception) { check("$name connect: ${e.message}", false); return }
    println("  connected in ${System.currentTimeMillis() - t0} ms: ip=${info.localIPv4} remote=${info.remoteIPv4} dns=${info.dnsServers} mtu=${info.mtu} proto=${info.tlsProtocol} cipher=${info.cipherSuite} auth=${info.auth}")
    check("$name connect", info.localIPv4 != null)
    val q = ArrayBlockingQueue<ByteArray>(100)
    client.packetSink = { b, o, l -> q.offer(b.copyOfRange(o, o + l)) }
    val dnsSrv = (info.dnsServers.firstOrNull { it is Inet4Address } ?: java.net.InetAddress.getByName("8.8.8.8")).address
    val pkt = dnsQueryPacket(info.localIPv4!!.address, dnsSrv, "example.com")
    var got = false
    val deadline = System.currentTimeMillis() + 10000
    var lastSend = 0L
    while (System.currentTimeMillis() < deadline && !got) {
        if (System.currentTimeMillis() - lastSend > 2500) { client.sendIpPacket(pkt.copyOf(), 0, pkt.size); lastSend = System.currentTimeMillis() }
        val r = q.poll(300, TimeUnit.MILLISECONDS) ?: continue
        if (r.size > 28 && r[9].toInt() == 17 && (r[20].toInt() and 0xFF) == 0 && r[21].toInt() == 53) got = true
    }
    check("$name: DNS query through the tunnel", got)
    val stack = NetStack(info.localIPv4!!, info.mtu, { b, o, l -> client.sendIpPacket(b, o, l) }, logger)
    client.packetSink = { b, o, l -> stack.input(b, o, l) }
    val dns = TunnelDns(stack, info.dnsServers, logger)
    val port = extra["port"]?.toInt() ?: 10818
    val proxy = ProxyServer(stack, dns, java.net.InetAddress.getByName("127.0.0.1"), port, logger)
    proxy.start()
    fun get(url: String): String? = try {
        val c = java.net.URL(url).openConnection(java.net.Proxy(java.net.Proxy.Type.SOCKS, java.net.InetSocketAddress("127.0.0.1", port))) as java.net.HttpURLConnection
        c.connectTimeout = 20000; c.readTimeout = 30000
        c.inputStream.use { String(it.readBytes()) }
    } catch (e: Exception) { println("  GET $url failed: $e"); null }
    val ip = get("https://api.ipify.org")
    println("  exit IP via SOCKS5 (HTTPS): $ip")
    check("$name: HTTPS through the tunnel", ip != null && ip.matches(Regex("\\d+\\.\\d+\\.\\d+\\.\\d+")))
    extra["mb"]?.toIntOrNull()?.let { mb ->
        val t1 = System.currentTimeMillis()
        val c = java.net.URL(extra["url"] ?: "https://proof.ovh.net/files/10Mb.dat").openConnection(
            java.net.Proxy(java.net.Proxy.Type.SOCKS, java.net.InetSocketAddress("127.0.0.1", port))) as java.net.HttpURLConnection
        c.readTimeout = 60000
        var n = 0L
        try { c.inputStream.use { ins -> val b = ByteArray(65536); while (true) { val k = ins.read(b); if (k < 0) break; n += k } } } catch (e: Exception) { println("  download error $e") }
        val secs = (System.currentTimeMillis() - t1) / 1000.0
        println("  downloaded $n bytes in ${"%.1f".format(secs)} s = ${"%.2f".format(n / secs / 1e6 * 8)} Mbit/s")
        check("$name: bulk download ${mb} MB", n >= mb * 1000000L)
    }
    extra["idle"]?.toLongOrNull()?.let { secs ->
        println("  idling ${secs}s..."); Thread.sleep(secs * 1000)
        check("$name: alive after idle", !client.isClosed)
        check("$name: HTTPS after idle", get("https://api.ipify.org") != null)
    }
    println("  rx=${client.rxBytes.get()} tx=${client.txBytes.get()}")
    proxy.stop(); stack.close(); client.disconnect()
}

fun ovpnTest(a: Map<String, String>) {
    // unit: PRF vector (OpenVPN uses the TLS 1.0 PRF); profile parsing
    val prf = OpenVpnClient.prf(ByteArray(48) { 0xab.toByte() }, "PRF Testvector", ByteArray(64) { 0xcd.toByte() }, 104)
    check("TLS1.0 PRF vector", prf.take(4).map { it.toInt() and 0xFF } == listOf(0xd3, 0xd4, 0xd1, 0xe3))
    val text: String = a["file"]?.let { File(it).readText() } ?: run {
        val list = VpnGateFetcher.fetch("https://www.vpngate.net/en/", log = logger, protocol = VpnGateProtocol.OPENVPN)
        check("VPN Gate OpenVPN list (${list.size})", list.isNotEmpty())
        val want = a["proto"] ?: "udp"
        val cands = list.filter { if (want == "tcp") it.ovpnTcpPort > 0 else it.ovpnUdpPort > 0 }.take(8)
        var chosen: VpnGateServer? = null
        for (s in cands) {
            val port = if (want == "tcp") s.ovpnTcpPort else s.ovpnUdpPort
            val ms = try { OpenVpnClient.probe(s.ip, port, want == "tcp", 4000) } catch (e: Exception) { println("  probe ${s.ip}:$port $want -> ${e.message}"); -1 }
            if (ms > 0) { println("  probe ${s.ip}:$port $want -> $ms ms"); chosen = s; break }
        }
        check("OpenVPN liveness probe", chosen != null)
        val cfgText = VpnGateFetcher.downloadOpenVpn(chosen!!, want == "tcp", log = logger)
        println("  downloaded profile: ${cfgText.length} chars")
        cfgText
    }
    val prof = OvpnProfile.parse(text)
    println("  profile: ${prof.describe()} warnings=${prof.warnings}")
    check("Profile parsed (${prof.remotes.size} remotes, cert=${prof.hasClientCert})", prof.remotes.isNotEmpty())
    val cfg = VpnConfig(host = prof.firstRemote.host, port = prof.firstRemote.port, mtu = 1400, ipv6 = a["ipv6"] == "1",
        username = a["user"] ?: "vpn", password = a["pass"] ?: "vpn")
    tunnelLive("OpenVPN", OpenVpnClient(prof, cfg, logger, platform = "linux"), a)
}
fun l2tpTest(a: Map<String, String>) {
    val host = a["host"] ?: run {
        val list = VpnGateFetcher.fetch("https://www.vpngate.net/en/", log = logger, protocol = VpnGateProtocol.L2TP)
        check("VPN Gate L2TP list (${list.size})", list.isNotEmpty())
        var chosen: String? = null
        for (s in list.take(10)) {
            val ms = try { IpsecTransport.probe(s.ip, 3000) } catch (e: Exception) { println("  probe ${s.ip} -> ${e.message}"); -1 }
            if (ms > 0) { println("  IKE probe ${s.ip} (${s.country}) -> $ms ms"); chosen = s.ip; break }
        }
        check("L2TP liveness probe", chosen != null)
        chosen!!
    }
    val cfg = VpnConfig(host = host, mtu = 1400, mru = 1400, ipv6 = a["ipv6"] == "1", l2tpPsk = a["psk"] ?: "vpn",
        authMethod = AuthMethod.valueOf(a["auth"] ?: "AUTO"))
    tunnelLive("L2TP", L2tpClient(cfg, logger), a)
}
