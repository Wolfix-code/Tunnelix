package com.tunnelix.app

import android.app.Dialog
import android.content.ClipboardManager
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.text.Editable
import android.text.InputType
import android.text.TextUtils
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.AbsListView
import android.widget.BaseAdapter
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.PopupMenu
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import com.tunnelix.app.Ui.MP
import com.tunnelix.app.Ui.WC
import com.tunnelix.app.Ui.dp
import com.tunnelix.app.Ui.lp
import com.tunnelix.core.RequestAction
import com.tunnelix.core.RequestEntry
import com.tunnelix.core.V2Link
import com.tunnelix.core.V2Server
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * v1.4: all V2Ray screens (kept out of MainActivity so SSTP and V2Ray stay separate):
 * the V2Ray part of Home (header, filters, list), the V2Ray part of Discover (subscriptions),
 * the Requests tab of Status & log and the V2Ray section of Settings.
 */
class V2Pages(private val a: MainActivity, private val prefs: Prefs) {
    private val p get() = Ui.p
    private val ctx: Context get() = a

    // =================================================================== HOME

    lateinit var homeHeader: LinearLayout; private set
    lateinit var emptyCard: View; private set
    private lateinit var count: TextView
    private lateinit var search: EditText
    private val protoChips = ArrayList<TextView>()
    private var protoFilter = ""          // "", vless, vmess, trojan, ss, hysteria2
    private var workingOnly = false
    private lateinit var workingChip: TextView
    private lateinit var subChip: TextView
    val adapter = ServerAdapter()

    fun buildHomeHeader(): LinearLayout {
        val v = Ui.vbox(ctx)
        val sh = Ui.hbox(ctx)
        sh.addView(Ui.title(ctx, "V2Ray servers", 19f))
        count = Ui.text(ctx, "0", 12f, p.accent, bold = true).apply { background = Ui.round(p.accent.alpha(0.15f), 9f); setPadding(dp(8), dp(3), dp(8), dp(3)) }
        sh.addView(count, lp(WC, WC, l = 8))
        sh.addView(View(ctx), lp(0, 1, 1f))
        sh.addView(Anim.pressable(Ui.iconButton(ctx, R.drawable.ic_bolt, p.orange, sizeDp = 40) { testMenu(it) }, 0.88f))
        sh.addView(View(ctx), lp(dp(8), 1).apply { width = dp(8) })
        sh.addView(Anim.pressable(Ui.iconButton(ctx, R.drawable.ic_sort, p.text, sizeDp = 40) { sortMenu(it) }, 0.88f))
        sh.addView(View(ctx), lp(dp(8), 1).apply { width = dp(8) })
        sh.addView(Anim.pressable(Ui.iconButton(ctx, R.drawable.ic_more_vert, p.text, sizeDp = 40) { bulkMenu(it) }, 0.88f))
        sh.addView(View(ctx), lp(dp(8), 1).apply { width = dp(8) })
        sh.addView(Anim.pressable(Ui.iconButton(ctx, R.drawable.ic_add, Color.WHITE, p.accent, 40) { addMenu(it) }, 0.88f))
        v.addView(sh, lp(MP, WC, t = 14, b = 8))

        search = Ui.input(ctx, "Search name, host, protocol…", "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
        search.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun afterTextChanged(s: Editable?) { refresh() }
        })
        v.addView(search)
        // which subscription's servers are listed: all of them, one subscription, or the ones added by hand
        subChip = Ui.text(ctx, "", 13.5f, p.text, bold = true).apply {
            setPadding(dp(14), dp(10), dp(14), dp(10)); maxLines = 1; ellipsize = TextUtils.TruncateAt.END
            background = Ui.ripple(Ui.round(p.surface, 14f, p.stroke, 1f), 14f)
            setCompoundDrawablesRelative(tinted(R.drawable.ic_link, p.accent), null, tinted(R.drawable.ic_more_vert, p.faint), null)
            compoundDrawablePadding = dp(8); gravity = Gravity.CENTER_VERTICAL
            setOnClickListener { subFilterMenu(it) }
        }
        Anim.pressable(subChip, 0.97f)
        v.addView(subChip, lp(MP, WC, t = 10))
        val hs = HorizontalScrollView(ctx).apply { isHorizontalScrollBarEnabled = false }
        val row = Ui.hbox(ctx).apply { setPadding(0, dp(10), 0, dp(4)) }
        listOf("" to "All", "vless" to "VLESS", "vmess" to "VMess", "trojan" to "Trojan", "ss" to "Shadowsocks", "hysteria2" to "Hysteria2").forEach { (k, label) ->
            val c = chip(label) { protoFilter = k; styleChips(); refresh() }
            c.tag = k; protoChips += c; row.addView(c, lp(WC, WC, r = 8))
        }
        workingChip = chip("✓ Working") { workingOnly = !workingOnly; styleChips(); refresh() }
        row.addView(workingChip, lp(WC, WC, r = 8))
        hs.addView(row)
        v.addView(hs)
        styleChips()

        emptyCard = Ui.card(ctx, 22).apply {
            gravity = Gravity.CENTER_HORIZONTAL
            addView(Ui.icon(ctx, R.drawable.ic_flash_on, p.faint, 40))
            addView(Ui.text(ctx, "No V2Ray servers yet", 16f, p.text, bold = true), lp(WC, WC, t = 10))
            addView(Ui.text(ctx, "Paste share links or add a subscription.", 13f, p.dim).apply { gravity = Gravity.CENTER }, lp(MP, WC, t = 6))
            val r = Ui.hbox(ctx).apply { gravity = Gravity.CENTER }
            r.addView(Ui.button(ctx, "Paste", R.drawable.ic_content_copy) { pasteClipboard() })
            r.addView(Ui.button(ctx, "Subscriptions", R.drawable.ic_public, primary = false) { a.openDiscover("v2") }, lp(WC, WC, l = 10))
            addView(r, lp(MP, WC, t = 16))
        }
        v.addView(emptyCard, lp(MP, WC, t = 10, b = 8))
        homeHeader = v
        return v
    }

    private fun tinted(res: Int, color: Int) = ctx.getDrawable(res)?.mutate()?.apply { setTint(color); setBounds(0, 0, dp(18), dp(18)) }

    /** Current subscription filter, reset to "all" when its subscription was deleted. */
    private fun subFilter(): String {
        val f = prefs.v2SubFilter
        if (f.isNotEmpty() && f != "-" && V2Store.sub(f) == null) { prefs.v2SubFilter = ""; return "" }
        return f
    }

    private fun subFilterLabel(f: String) = when (f) { "" -> "All subscriptions"; "-" -> "Added by hand"; else -> V2Store.subName(f).ifEmpty { "Subscription" } }

    private fun subFilterMenu(anchor: View) {
        val m = PopupMenu(ctx, anchor)
        val keys = ArrayList<String>()
        fun add(key: String, label: String) { m.menu.add(0, keys.size, keys.size, label).apply { isCheckable = true; isChecked = subFilter() == key }; keys += key }
        add("", "All subscriptions  (${V2Store.count()})")
        V2Store.subs().forEach { add(it.id, "${it.name}  (${V2Store.countIn(it.id)})") }
        val manual = V2Store.countIn("")
        if (manual > 0 || subFilter() == "-") add("-", "Added by hand  ($manual)")
        m.menu.setGroupCheckable(0, true, true)
        m.setOnMenuItemClickListener { showSub(keys[it.itemId]); true }
        m.show()
    }

    /** Shows only the servers of one subscription on Home ("" = all, "-" = added by hand). */
    fun showSub(key: String) { prefs.v2SubFilter = key; refresh() }

    private fun chip(label: String, onClick: () -> Unit) = Ui.text(ctx, label, 13f, p.text, bold = true).apply {
        setPadding(dp(14), dp(8), dp(14), dp(8)); isClickable = true; setOnClickListener { onClick() }
        Anim.pressable(this, 0.92f)
    }

    private fun styleChip(c: TextView, sel: Boolean) {
        c.background = if (sel) Ui.gradient(p.accent, p.accent2, 18f, android.graphics.drawable.GradientDrawable.Orientation.LEFT_RIGHT) else Ui.ripple(Ui.round(p.surface, 18f, p.stroke, 1f), 18f)
        c.setTextColor(if (sel) Color.WHITE else p.text)
    }

    private fun styleChips() {
        protoChips.forEach { styleChip(it, it.tag == protoFilter) }
        if (::workingChip.isInitialized) styleChip(workingChip, workingOnly)
    }

    fun refresh() {
        if (!::count.isInitialized) return
        val sf = subFilter()
        subChip.text = subFilterLabel(sf)
        val all = V2Store.all().let { l -> when (sf) { "" -> l; "-" -> l.filter { it.subId.isEmpty() }; else -> l.filter { it.subId == sf } } }
        val q = search.text.toString().trim().lowercase()
        val activeId = if (VpnHub.kind == "v2" && VpnHub.state != VpnState.DISCONNECTED) VpnHub.serverId else ""
        val items = all.filter { s ->
            (protoFilter.isEmpty() || s.protocol == protoFilter) &&
                (!workingOnly || s.delayMs > 0 || s.id == activeId) &&
                (q.isEmpty() || s.name.lowercase().contains(q) || s.host.lowercase().contains(q) || s.protocolLabel.lowercase().contains(q) ||
                    s.transportLabel.lowercase().contains(q) || s.countryCode == q || s.country.lowercase().contains(q))
        }
        // v2.2: the order never changes on connect – the connected server stays where it is
        adapter.items = items
        adapter.notifyDataSetChanged()
        count.text = if (items.size == all.size) all.size.toString() else "${items.size} / ${all.size}"
        Anim.show(emptyCard, V2Store.count() == 0)
    }

    private fun testMenu(anchor: View) {
        if (V2Tester.isBusy) { V2Tester.cancel(); a.toast("Test cancelled"); return }
        val m = PopupMenu(ctx, anchor)
        m.menu.add(0, 0, 0, "Smart test (ping → real delay)")
        m.menu.add(0, 1, 1, "Real delay – all shown")
        m.menu.add(0, 2, 2, "Ping (TCP) – all shown")
        m.menu.add(0, 5, 2, "Download speed test – all shown")
        m.menu.add(0, 6, 2, "Download speed test – working ✓ only")
        m.menu.add(0, 3, 3, "Remove failed servers")
        m.menu.add(0, 4, 4, "Clear test results")
        m.setOnMenuItemClickListener {
            val list = adapter.items
            when (it.itemId) {
                0, 1, 2 -> if (list.isEmpty()) a.toast("No servers to test") else V2Tester.test(ctx, prefs, list, when (it.itemId) { 0 -> "smart"; 1 -> "delay"; else -> "ping" })
                5, 6 -> {
                    val l = if (it.itemId == 6) list.filter { s -> s.delayMs > 0 } else list
                    if (l.isEmpty()) a.toast(if (it.itemId == 6) "No working servers – run Real delay first" else "No servers to test") else speedTest(l)
                }
                3 -> a.confirm("Remove every server whose last test failed?", "Remove") { a.toast("${V2Store.removeFailed()} server(s) removed") }
                4 -> V2Store.clearTests()
            }
            true
        }
        m.show()
    }

    /** v1.5: bulk delete (same entries as the Windows ⋮ menu). The connected server is never deleted. */
    private fun bulkMenu(anchor: View) {
        val all = V2Store.all()
        val shown = adapter.items
        val activeId = if (VpnHub.kind == "v2" && VpnHub.state != VpnState.DISCONNECTED) VpnHub.serverId else ""
        val marked = all.filter { it.delayMs <= 0 }                       // ✗ failed + untested
        val failed = all.filter { it.delayMs == -2 || it.pingMs == -2 }   // failed real delay or no ping
        val m = PopupMenu(ctx, anchor)
        m.menu.add(0, 0, 0, "Delete marked – ✗ and untested (${marked.size})")
        m.menu.add(0, 1, 1, "Delete failed / no ping (${failed.size})")
        m.menu.add(0, 2, 2, "Delete shown (${shown.size})").isEnabled = shown.size != all.size
        m.menu.add(0, 3, 3, "Delete all V2Ray servers (${all.size})")
        m.menu.add(0, 4, 4, "Clear test results")
        fun del(list: List<V2Server>, what: String) {
            val d = list.filter { it.id != activeId }
            val kept = list.size - d.size
            if (d.isEmpty()) { a.toast(if (kept > 0) "The connected server is never deleted" else "Nothing to delete"); return }
            val run = {
                V2Store.remove(d.map { it.id })
                VpnHub.i("Deleted ${d.size} $what V2Ray server(s)" + if (kept > 0) " (connected server kept)" else "")
                a.toast("Deleted ${d.size} server(s)" + if (kept > 0) " · connected server kept" else "")
            }
            if (d.size == 1) run() else a.confirm("Delete ${d.size} $what servers?" + if (kept > 0) "\n\nThe connected server is kept." else "", "Delete") { run() }
        }
        m.setOnMenuItemClickListener {
            when (it.itemId) {
                0 -> del(marked, "marked (✗ and untested)")
                1 -> del(failed, "failed / no-ping")
                2 -> del(shown, "shown")
                3 -> del(all, "all")
                4 -> V2Store.clearTests()
            }
            true
        }
        m.show()
    }

    private fun sortMenu(anchor: View) {
        val m = PopupMenu(ctx, anchor)
        val opts = listOf("Lowest real delay", "Lowest ping", "Name", "Country", "Protocol", "Fastest download (tested)")
        opts.forEachIndexed { i, s -> m.menu.add(0, i, i, s) }
        m.setOnMenuItemClickListener { item ->
            fun d(v: Int) = if (v > 0) v else Int.MAX_VALUE - (if (v == -1) 1 else 0)
            V2Store.sort(when (item.itemId) {
                0 -> compareBy<V2Server> { d(it.delayMs) }.thenBy { d(it.pingMs) }
                1 -> compareBy { d(it.pingMs) }
                2 -> compareBy { it.name.lowercase() }
                3 -> compareBy<V2Server> { it.countryCode.ifEmpty { "zz" } }.thenBy { d(it.delayMs) }
                5 -> compareByDescending<V2Server> { it.dlKbps }.thenBy { d(it.delayMs) }
                else -> compareBy<V2Server> { it.protocol }.thenBy { d(it.delayMs) }
            })
            prefs.v2Sort = item.itemId
            true
        }
        m.show()
    }

    private fun addMenu(anchor: View) {
        val m = PopupMenu(ctx, anchor)
        m.menu.add(0, 0, 0, "Paste from clipboard")
        m.menu.add(0, 1, 1, "Type or paste links…")
        m.menu.add(0, 3, 2, "Scan QR code")
        m.menu.add(0, 4, 2, "QR code from a picture…")
        m.menu.add(0, 5, 2, "Add a server by hand…")
        m.menu.add(0, 2, 3, "Subscriptions…")
        m.setOnMenuItemClickListener {
            when (it.itemId) {
                0 -> pasteClipboard(); 1 -> linksDialog(); 2 -> a.openDiscover("v2")
                3 -> try { a.startActivityForResult(android.content.Intent(a, QrScanActivity::class.java), MainActivity.REQ_QR_SCAN) } catch (e: Exception) { a.toast("Cannot open the camera: ${e.message}") }
                4 -> try {
                    a.startActivityForResult(android.content.Intent(android.content.Intent.ACTION_GET_CONTENT).setType("image/*").addCategory(android.content.Intent.CATEGORY_OPENABLE), MainActivity.REQ_QR_IMAGE)
                } catch (e: Exception) { a.toast("No picture picker available") }
                5 -> editDialog(null)
            }
            true
        }
        m.show()
    }

    fun pasteClipboard() {
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val text = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(ctx)?.toString().orEmpty()
        if (text.isBlank()) { a.toast("Clipboard is empty"); return }
        addText(text)
    }

    private fun addText(text0: String) {
        // v2.3: wireguard:// lines go to the WireGuard list
        var text = text0
        val wgLines = text.lines().filter { l -> l.trim().let { it.startsWith("wireguard://", true) || it.startsWith("wg://", true) } }
        if (wgLines.isNotEmpty()) {
            a.addWgText(wgLines.joinToString("\n"), "V2Ray paste")
            text = text.lines().filter { it !in wgLines }.joinToString("\n")
            if (text.isBlank()) return
        }
        val group = subFilter().takeIf { it.isNotEmpty() && it != "-" && V2Store.sub(it)?.url.isNullOrBlank() } ?: ""
        Thread {
            val r = V2Store.addLinks(text, group)
            a.runOnUiThread {
                val msg = when {
                    r.added > 0 -> "${r.added} server(s) added" + (if (r.dup > 0) ", ${r.dup} already in the list" else "") + (if (r.unsupported > 0) ", ${r.unsupported} unsupported" else "")
                    r.dup > 0 -> "Already in the list"
                    r.unsupported > 0 -> "Unsupported link type (VLESS, VMess, Trojan, Shadowsocks and Hysteria2 are supported)"
                    else -> "No valid share links found"
                }
                a.toast(if (group.isNotEmpty() && r.added > 0) "$msg to ${V2Store.subName(group)}" else msg)
                if (r.added > 0) { VpnHub.i("V2Ray: $msg"); refreshSubs() }
            }
        }.start()
    }

    private fun linksDialog() {
        val d = Dialog(ctx)
        val v = Ui.vbox(ctx, 22).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        v.addView(Ui.title(ctx, "Add V2Ray servers", 20f))
        v.addView(Ui.text(ctx, "One share link per line: vless://  vmess://  trojan://  ss://  hysteria2://  (Base64 blocks work too)", 13f, p.dim), lp(MP, WC, t = 4, b = 14))
        val et = Ui.input(ctx, "vless://…", "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS, mono = true).apply {
            minLines = 4; maxLines = 10; gravity = Gravity.TOP or Gravity.START; textSize = 12f
        }
        v.addView(et)
        val btns = Ui.hbox(ctx).apply { gravity = Gravity.END }
        btns.addView(Ui.button(ctx, "Cancel", primary = false) { d.dismiss() })
        btns.addView(Ui.button(ctx, "Add", R.drawable.ic_check) { val t = et.text.toString(); if (t.isNotBlank()) addText(t); d.dismiss() }, lp(WC, WC, l = 10))
        v.addView(btns, lp(MP, WC, t = 18))
        showDialog(d, v)
        et.requestFocus()
    }

    private fun showDialog(d: Dialog, v: View) {
        d.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        d.setContentView(v)
        d.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        d.window?.setWindowAnimations(R.style.DialogAnim)
        d.window?.setLayout((a.resources.displayMetrics.widthPixels * 0.92f).toInt().coerceAtMost(dp(560)), WC)
        d.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_VISIBLE)
        d.show()
    }

    private fun speedTest(list: List<V2Server>) {
        if (VpnHub.state != VpnState.DISCONNECTED) a.toast("Tip: disconnect first – otherwise the test runs through the active VPN")
        else a.toast("Downloading up to ${SpeedTest.MAX_MS / 1000} s per server, one server at a time")
        V2Tester.test(ctx, prefs, list, "speed")
    }

    private fun itemMenu(anchor: View, s: V2Server) {
        val m = PopupMenu(ctx, anchor)
        val connected = VpnHub.kind == "v2" && VpnHub.state != VpnState.DISCONNECTED && VpnHub.serverId == s.id
        m.menu.add(0, 0, 0, if (connected) "Disconnect" else "Connect")
        m.menu.add(0, 1, 1, "Real delay test")
        m.menu.add(0, 2, 2, "Ping test")
        m.menu.add(0, 7, 2, "Download speed test")
        m.menu.add(0, 3, 3, "Copy share link")
        m.menu.add(0, 8, 3, "Show QR code")
        m.menu.add(0, 4, 4, "Details")
        m.menu.add(0, 9, 4, "Edit")
        m.menu.add(0, 10, 4, "Scan IPs for this config…")
        m.menu.add(0, 5, 5, "Rename")
        m.menu.add(0, 6, 6, "Delete")
        m.setOnMenuItemClickListener {
            when (it.itemId) {
                0 -> if (connected) V2VpnService.disconnect(a) else a.connectV2(s.id)
                1 -> V2Tester.testOne(ctx, prefs, s, "delay")
                2 -> V2Tester.testOne(ctx, prefs, s, "ping")
                7 -> speedTest(listOf(s))
                3 -> a.copy(s.link.ifEmpty { V2Link.toLink(s) })
                4 -> details(s)
                5 -> rename(s)
                6 -> a.confirm("Delete ${s.name}?", "Delete") { V2Store.remove(listOf(s.id)) }
                8 -> qrDialog(s)
                9 -> editDialog(s)
                10 -> a.openScanner(s)
            }
            true
        }
        m.show()
    }

    private fun details(s: V2Server) {
        val sb = StringBuilder()
        fun r(k: String, v: String) { if (v.isNotEmpty()) sb.append(k).append(": ").append(v).append('\n') }
        r("Name", s.name); r("Protocol", s.protocolLabel); r("Transport", s.transportLabel); r("Address", s.address)
        if (s.ports.isNotEmpty()) r("Port hopping", s.ports)
        r("Security", s.security); r("SNI", s.sni); r("ALPN", s.alpn); r("Fingerprint", s.fingerprint)
        r("Path", s.path); r("Host header", s.hostHeader); r("Service", s.serviceName)
        if (s.flow.isNotEmpty()) r("Flow", s.flow)
        if (s.obfs.isNotEmpty()) r("Obfs", s.obfs)
        if (s.pinSha256.isNotEmpty()) r("Pinned cert", s.pinSha256.take(16) + "…")
        r("Country", s.country.ifEmpty { if (s.countryCode.isNotEmpty()) Flags.nameFor(s.countryCode) else "" })
        r("Subscription", V2Store.subName(s.subId))
        r("Real delay", when { s.delayMs > 0 -> "${s.delayMs} ms"; s.delayMs == -2 -> "failed"; else -> "not tested" })
        r("Ping", when { s.pingMs > 0 -> "${s.pingMs} ms"; s.pingMs == -2 -> "failed"; else -> if (s.protocol == "hysteria2") "UDP – use real delay" else "not tested" })
        android.app.AlertDialog.Builder(ctx, if (p.dark) android.R.style.Theme_Material_Dialog_Alert else android.R.style.Theme_Material_Light_Dialog_Alert)
            .setTitle(s.name).setMessage(sb.toString().trimEnd()).setPositiveButton("OK", null)
            .setNeutralButton("Copy link") { _, _ -> a.copy(s.link.ifEmpty { V2Link.toLink(s) }) }.show()
    }

    private fun rename(s: V2Server) {
        val d = Dialog(ctx)
        val v = Ui.vbox(ctx, 22).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        v.addView(Ui.title(ctx, "Rename", 20f))
        val et = Ui.input(ctx, "Name", s.name)
        v.addView(et, lp(MP, WC, t = 14))
        val btns = Ui.hbox(ctx).apply { gravity = Gravity.END }
        btns.addView(Ui.button(ctx, "Cancel", primary = false) { d.dismiss() })
        btns.addView(Ui.button(ctx, "Save", R.drawable.ic_check) { s.name = et.text.toString().trim().ifEmpty { s.name }; V2Store.update(s); d.dismiss() }, lp(WC, WC, l = 10))
        v.addView(btns, lp(MP, WC, t = 18))
        showDialog(d, v)
    }

    // =================================================================== v2.2: QR codes, manual entry, editing

    /** Text read from QR codes (camera or picture): share links, or one subscription address. */
    fun addQrCodes(codes: List<String>, where: String) {
        if (codes.isEmpty()) { a.toast("No QR code found${if (where.isNotEmpty()) " $where" else ""}"); return }
        VpnHub.i("QR code: ${codes.size} code(s) read")
        val one = codes[0].trim()
        if (codes.size == 1 && !V2Link.looksLikeLink(one) && (one.startsWith("https://", true) || one.startsWith("http://", true))) {
            val host = runCatching { java.net.URL(one).host }.getOrNull()
            if (host.isNullOrEmpty()) { a.toast("The QR code holds no V2Ray share link"); return }
            if (V2Store.subs().any { it.url.trim().equals(one, true) }) { a.toast("This subscription is already added"); return }
            val add = {
                val sub = V2Store.addSub(host, one)
                VpnHub.i("Subscription added from a QR code: $host")
                a.toast("Subscription $host added – downloading…")
                Thread {
                    val msg = V2Store.updateSub(sub.id, prefs)
                    a.runOnUiThread { a.toast(msg); refreshSubsIfShown() }
                }.start()
            }
            if (one.startsWith("http://", true))
                a.confirm("The QR code holds an http:// subscription ($host). http:// is not encrypted: anyone on the network path can read or change the server list. Add it anyway?", "Add") { add() }
            else a.confirm("Add the subscription $host from the QR code?", "Add") { add() }
            return
        }
        val text = codes.joinToString("\n")
        if (V2Link.parseMany(text).ok.isEmpty() && codes.none { V2Link.looksLikeLink(it) }) { a.toast("The QR code holds no V2Ray share link"); return }
        addText(text)
    }

    private fun refreshSubsIfShown() { runCatching { refreshSubs() } }

    private fun linkOf(s: V2Server) = s.link.ifEmpty { V2Link.toLink(s) }

    private fun qrDialog(s: V2Server) {
        val link = linkOf(s)
        val bmp = try { Qr.encode(link, 900) } catch (e: Exception) { a.toast("QR code: ${e.message}"); return }
        val d = Dialog(ctx)
        val v = Ui.vbox(ctx, 22).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        v.addView(Ui.title(ctx, s.name, 19f).apply { maxLines = 2; ellipsize = TextUtils.TruncateAt.END })
        v.addView(Ui.text(ctx, "${s.protocolLabel} · ${s.transportLabel} · scan with another Tunnelix or V2Ray app", 12.5f, p.dim), lp(MP, WC, t = 4))
        val img = ImageView(ctx).apply {
            setImageBitmap(bmp); adjustViewBounds = true; scaleType = ImageView.ScaleType.FIT_CENTER
            background = Ui.round(Color.WHITE, 16f); setPadding(dp(8), dp(8), dp(8), dp(8))
        }
        v.addView(img, lp(MP, WC, t = 14))
        v.addView(Ui.text(ctx, link, 11f, p.faint, mono = true).apply { maxLines = 2; ellipsize = TextUtils.TruncateAt.MIDDLE }, lp(MP, WC, t = 10))
        v.addView(Ui.text(ctx, "Anyone who sees this code can use the server.", 12f, p.orange), lp(MP, WC, t = 6))
        val btns = Ui.hbox(ctx).apply { gravity = Gravity.END }
        btns.addView(Ui.button(ctx, "Close", primary = false) { d.dismiss() })
        btns.addView(Ui.button(ctx, "Copy link", primary = false) { a.copy(link) }, lp(WC, WC, l = 8))
        btns.addView(Ui.button(ctx, "Share", R.drawable.ic_link) { shareQr(bmp, s.name) }, lp(WC, WC, l = 8))
        v.addView(btns, lp(MP, WC, t = 16))
        showDialog(d, v)
        d.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_HIDDEN)
    }

    /** Shares the QR picture (through the app's own file provider – no storage permission needed). */
    private fun shareQr(bmp: android.graphics.Bitmap, name: String) {
        try {
            val dir = java.io.File(ctx.cacheDir, "updates").apply { mkdirs() }
            val f = java.io.File(dir, "tunnelix-qr.png")
            f.outputStream().use { bmp.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it) }
            val uri = android.net.Uri.parse("content://${ctx.packageName}.updates/${f.name}")
            val i = android.content.Intent(android.content.Intent.ACTION_SEND).setType("image/png")
                .putExtra(android.content.Intent.EXTRA_STREAM, uri).putExtra(android.content.Intent.EXTRA_SUBJECT, name)
                .addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
            a.startActivity(android.content.Intent.createChooser(i, "Share QR code"))
        } catch (e: Exception) { a.toast("Cannot share: ${e.message}") }
    }

    /** Field-by-field editor; [orig] null = new server added by hand. Only fields that matter for the choices are shown. */
    private fun editDialog(orig: V2Server?) {
        val isNew = orig == null
        val s = orig?.copy() ?: V2Server(protocol = "vless", port = 443, network = "tcp", security = "tls", encryption = "none")
        val protos = listOf("vless" to "VLESS", "vmess" to "VMess", "trojan" to "Trojan", "ss" to "Shadowsocks", "hysteria2" to "Hysteria2")
        val nets = listOf("tcp" to "TCP", "ws" to "WebSocket", "grpc" to "gRPC", "httpupgrade" to "HTTPUpgrade", "xhttp" to "XHTTP", "kcp" to "mKCP")
        val secs = listOf("none" to "None", "tls" to "TLS", "reality" to "REALITY")
        var proto = s.protocol.takeIf { pr -> protos.any { it.first == pr } } ?: "vless"
        var net = s.network.takeIf { n -> nets.any { it.first == n } } ?: "tcp"
        var sec = s.security.takeIf { x -> secs.any { it.first == x } } ?: "none"

        val d = Dialog(ctx)
        val outer = Ui.vbox(ctx, 22).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        outer.addView(Ui.title(ctx, if (isNew) "Add V2Ray server" else "Edit V2Ray server", 20f))
        if (!isNew && s.subId.isNotEmpty() && !V2Store.sub(s.subId)?.url.isNullOrBlank())
            outer.addView(Ui.text(ctx, "From the subscription \"${V2Store.subName(s.subId)}\" – its next update brings back the original server.", 12.5f, p.orange), lp(MP, WC, t = 4))
        val form = Ui.vbox(ctx)
        val sv = ScrollView(ctx).apply { isVerticalScrollBarEnabled = false; addView(form) }

        class F(val block: View, val et: EditText, val show: () -> Boolean)
        val fields = ArrayList<F>()
        val blocks = ArrayList<Pair<View, () -> Boolean>>()
        fun std() = proto == "vless" || proto == "vmess" || proto == "trojan"
        fun block(caption: String, content: View): LinearLayout = Ui.vbox(ctx).apply {
            addView(Ui.caption(ctx, caption), lp(MP, WC, t = 12, b = 6)); addView(content)
        }
        fun field(caption: String, value: String, hint: String = "", numeric: Boolean = false, show: () -> Boolean = { true }): EditText {
            val et = Ui.input(ctx, hint, value, if (numeric) InputType.TYPE_CLASS_NUMBER else InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
            val b = block(caption, et); form.addView(b); fields += F(b, et, show); return et
        }
        lateinit var update: () -> Unit
        fun chooser(caption: String, items: () -> List<Pair<String, String>>, get: () -> String, set: (String) -> Unit, show: () -> Boolean): TextView {
            val tv = Ui.text(ctx, "", 15f, p.text).apply {
                setPadding(dp(14), dp(12), dp(14), dp(12)); background = Ui.ripple(Ui.round(p.surface2, 14f, p.stroke, 1f), 14f)
                setCompoundDrawablesRelativeWithIntrinsicBounds(0, 0, R.drawable.ic_arrow_downward, 0); compoundDrawablePadding = dp(8)
                compoundDrawablesRelative[2]?.setTint(p.dim)
            }
            tv.setOnClickListener {
                val m = PopupMenu(ctx, tv)
                val list = items()
                list.forEachIndexed { i, (_, label) -> m.menu.add(0, i, i, label) }
                m.setOnMenuItemClickListener { mi -> set(list[mi.itemId].first); update(); true }
                m.show()
            }
            val b = block(caption, tv); form.addView(b); blocks += b to show
            tv.tag = { tv.text = items().firstOrNull { it.first == get() }?.second ?: get() }
            return tv
        }
        val protoTv = chooser("Protocol", { protos }, { proto }, { proto = it }, { true })
        val name = field("Name", s.name, "My server")
        val host = field("Address", s.host, "example.com or 1.2.3.4")
        val port = field("Port", s.port.toString(), "443", numeric = true)
        val ports = field("Port hopping", s.ports, "20000-30000,443 (optional)") { proto == "hysteria2" }
        val user = field("UUID", s.user, "")
        val userCaption = (user.parent as LinearLayout).getChildAt(0) as TextView
        val encryption = field("Encryption", s.encryption, "none") { proto == "vless" }
        val flow = field("Flow", s.flow, "xtls-rprx-vision (optional)") { proto == "vless" && net == "tcp" && sec != "none" }
        val method = field("Cipher", s.method, "") { proto == "ss" || proto == "vmess" }
        val alterId = field("Alter ID", s.alterId.toString(), "0", numeric = true) { proto == "vmess" }
        val netTv = chooser("Transport", { nets }, { net }, { net = it }, { std() })
        val headerType = field("Header type", s.headerType, "none / http") { std() && (net == "tcp" || net == "kcp") }
        val hostHeader = field("Host header", s.hostHeader, "(optional)") { std() && net in setOf("tcp", "ws", "httpupgrade", "xhttp") }
        val path = field("Path", s.path, "/") { std() && net in setOf("ws", "httpupgrade", "xhttp") }
        val serviceName = field("Service name", s.serviceName, "") { std() && net == "grpc" }
        val mode = field("Mode", s.mode, "(optional)") { std() && (net == "grpc" || net == "xhttp") }
        val extra = field("Extra (XHTTP)", s.extra, "JSON (optional)") { std() && net == "xhttp" }
        val seed = field("Seed (mKCP)", s.seed, "(optional)") { std() && net == "kcp" }
        val secTv = chooser("Security", { if (proto == "vmess") secs.take(2) else secs }, { sec }, { sec = it }, { std() })
        val sni = field("SNI", s.sni, "(optional)") { proto == "hysteria2" || std() && sec != "none" }
        val alpn = field("ALPN", s.alpn, "h2,http/1.1 (optional)") { proto == "hysteria2" || std() && sec == "tls" }
        val fp = field("Fingerprint", s.fingerprint, "chrome (optional)") { std() && sec != "none" }
        val pbk = field("Public key (pbk)", s.publicKey, "") { std() && sec == "reality" }
        val sid = field("Short ID (sid)", s.shortId, "(optional)") { std() && sec == "reality" }
        val spx = field("SpiderX (spx)", s.spiderX, "(optional)") { std() && sec == "reality" }
        val pqv = field("ML-DSA-65 verify (pqv)", s.mldsa65Verify, "(optional)") { std() && sec == "reality" }
        val ech = field("ECH config", s.ech, "(optional)") { std() && sec == "tls" }
        val obfs = field("Obfs", s.obfs, "salamander (optional)") { proto == "hysteria2" }
        val obfsPass = field("Obfs password", s.obfsPassword, "(optional)") { proto == "hysteria2" }
        val pin = field("Pinned certificate", s.pinSha256, "hex SHA-256 (optional)") { proto == "hysteria2" || std() && sec == "tls" }
        var insecure = s.insecure
        val insecureRow = a.settingRow("Allow insecure certificate", "Skips the certificate check. Only for servers you trust.", Toggle(ctx, insecure) { insecure = it }, compact = true)
        form.addView(insecureRow)
        update = {
            if (proto == "vmess" && sec == "reality") sec = "tls"
            for (tv in listOf(protoTv, netTv, secTv)) @Suppress("UNCHECKED_CAST") (tv.tag as () -> Unit)()
            for ((b, show) in blocks) b.visibility = if (show()) View.VISIBLE else View.GONE
            for (f in fields) f.block.visibility = if (f.show()) View.VISIBLE else View.GONE
            insecureRow.visibility = if (proto == "hysteria2" || std() && sec == "tls") View.VISIBLE else View.GONE
            userCaption.text = (if (proto == "vless" || proto == "vmess") "UUID" else "Password").uppercase()
            method.hint = if (proto == "ss") "aes-128-gcm, chacha20-ietf-poly1305 …" else "auto"
        }
        update()
        outer.addView(sv, lp(MP, 0, 1f, t = 4))

        fun err(et: EditText, msg: String): Boolean { et.error = msg; et.requestFocus(); return false }
        fun save(): Boolean {
            val h = host.text.toString().trim().trim('[', ']')
            if (h.isEmpty() || h.contains(' ') || h.contains('/')) return err(host, "Enter a host name or IP")
            val pt = port.text.toString().trim().toIntOrNull()
            if (pt == null || pt !in 1..65535) return err(port, "1 – 65535")
            if (user.text.isBlank()) return err(user, if (proto == "vless" || proto == "vmess") "Enter the UUID" else "Enter the password")
            if (proto == "ss" && method.text.isBlank()) return err(method, "Enter the cipher")
            val aid = if (proto == "vmess") alterId.text.toString().trim().ifEmpty { "0" }.toIntOrNull() ?: return err(alterId, "0 – 65535") else 0
            val std = std()
            val n = if (std) net else if (proto == "hysteria2") "hysteria" else "tcp"
            val sc = if (std) sec else if (proto == "hysteria2") "tls" else "none"
            if (sc == "reality" && pbk.text.isBlank()) return err(pbk, "REALITY needs the public key")
            fun v(et: EditText) = if (fields.first { it.et === et }.show()) et.text.toString().trim() else ""
            val hostChanged = !s.host.equals(h, true)
            s.protocol = proto; s.host = h; s.port = pt; s.user = user.text.toString().trim()
            s.name = name.text.toString().trim().ifEmpty { h }
            s.ports = v(ports)
            s.encryption = if (proto == "vless") v(encryption).ifEmpty { "none" } else "none"
            s.flow = v(flow); s.method = v(method).ifEmpty { if (proto == "vmess") "auto" else "" }; s.alterId = aid
            s.network = n; s.security = sc
            s.headerType = v(headerType); s.hostHeader = v(hostHeader); s.path = v(path); s.serviceName = v(serviceName)
            s.mode = v(mode); s.extra = v(extra); s.seed = v(seed)
            s.sni = v(sni); s.alpn = v(alpn); s.fingerprint = v(fp)
            s.publicKey = v(pbk); s.shortId = v(sid); s.spiderX = v(spx); s.mldsa65Verify = v(pqv); s.ech = v(ech)
            s.obfs = v(obfs); s.obfsPassword = v(obfsPass); s.pinSha256 = v(pin)
            s.insecure = insecureRow.visibility == View.VISIBLE && insecure
            if (hostChanged) { s.countryCode = ""; s.country = "" }
            s.pingMs = -1; s.delayMs = -1; s.dlKbps = -1; s.testedAt = 0
            s.link = ""; s.link = V2Link.toLink(s)
            val dup = V2Store.all().any { it.id != s.id && it.key == s.key }
            if (isNew) {
                if (dup) { a.toast("This server is already in the list"); return false }
                val group = subFilter().takeIf { it.isNotEmpty() && it != "-" && V2Store.sub(it)?.url.isNullOrBlank() } ?: ""
                s.subId = group
                V2Store.addServer(s)
                a.toast("${s.name} added")
            } else {
                V2Store.update(s)
                a.toast(when {
                    dup -> "Saved. Another server in the list has the same settings"
                    VpnHub.kind == "v2" && VpnHub.state != VpnState.DISCONNECTED && VpnHub.serverId == s.id -> "Saved – reconnect to use the changes"
                    else -> "Saved"
                })
            }
            if (hostChanged || isNew) V2Store.lookupCountry(s.id)
            return true
        }
        val btns = Ui.hbox(ctx).apply { gravity = Gravity.END }
        btns.addView(Ui.button(ctx, "Cancel", primary = false) { d.dismiss() })
        btns.addView(Ui.button(ctx, if (isNew) "Add" else "Save", R.drawable.ic_check) { if (save()) d.dismiss() }, lp(WC, WC, l = 10))
        outer.addView(btns, lp(MP, WC, t = 14))
        showDialog(d, outer)
        d.window?.setLayout((a.resources.displayMetrics.widthPixels * 0.94f).toInt().coerceAtMost(dp(560)), (a.resources.displayMetrics.heightPixels * 0.86f).toInt())
        d.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE or WindowManager.LayoutParams.SOFT_INPUT_STATE_HIDDEN)
    }

    private fun delayColor(ms: Int) = when { ms <= 0 -> p.red; ms < 700 -> p.green; ms < 1500 -> p.orange; else -> p.red }

    inner class ServerAdapter : BaseAdapter() {
        var items: List<V2Server> = emptyList()
        override fun getCount() = items.size
        override fun getItem(position: Int) = items[position]
        override fun getItemId(position: Int) = items[position].id.hashCode().toLong()

        private inner class Holder(val root: LinearLayout) {
            val card = Ui.hbox(a).apply { setPadding(dp(14), dp(12), dp(4), dp(12)) }
            val flag = Ui.flag(a, "", 30, 20)
            val name = Ui.text(a, "", 15f, p.text, bold = true).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.END }
            val addr = Ui.text(a, "", 12f, p.dim).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.MIDDLE }
            val badges = FlowLayout(a)
            val delay = Ui.text(a, "", 13f, p.green, bold = true).apply { gravity = Gravity.CENTER }
            val spin = ProgressBar(a).apply { isIndeterminate = true; indeterminateTintList = ColorStateList.valueOf(p.accent) }
            init {
                card.addView(flag)
                val col = Ui.vbox(a)
                col.addView(name); col.addView(addr, lp(MP, WC, t = 3)); col.addView(badges, lp(MP, WC, t = 6))
                card.addView(col, lp(0, WC, 1f, l = 12, r = 4))
                val box = FrameLayout(a)
                box.addView(delay, FrameLayout.LayoutParams(MP, WC, Gravity.CENTER))
                box.addView(spin, FrameLayout.LayoutParams(dp(20), dp(20), Gravity.CENTER))
                card.addView(box, LinearLayout.LayoutParams(dp(64), dp(40)))
                val more = FrameLayout(a).apply { background = Ui.ripple(null, 20f) }
                more.addView(Ui.icon(a, R.drawable.ic_more_vert, p.dim, 22), FrameLayout.LayoutParams(dp(22), dp(22), Gravity.CENTER))
                card.addView(more, LinearLayout.LayoutParams(dp(36), dp(44)))
                root.addView(card, lp(MP, WC, l = 16, r = 16, t = 4, b = 4))
                Anim.pressable(card, 0.975f)
                more.setOnClickListener { v -> (root.tag as? V2Server)?.let { itemMenu(v, it) } }
                card.setOnLongClickListener { v -> (root.tag as? V2Server)?.let { itemMenu(v, it) }; true }
                card.setOnClickListener {
                    (root.tag as? V2Server)?.let { s ->
                        when {
                            // v1.5.2: connected (any protocol) and tapped another server -> switch the tunnel to it
                            a.sessionLive() && !a.isLive(true, s.id) -> a.connectV2(s.id)
                            V2Store.selectedId == s.id && VpnHub.state == VpnState.DISCONNECTED -> a.connectV2(s.id)
                            else -> V2Store.select(s.id)
                        }
                    }
                }
            }
        }

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val root = (convertView as? LinearLayout) ?: LinearLayout(a).also { it.setTag(R.id.holder, Holder(it)); it.layoutParams = AbsListView.LayoutParams(MP, WC) }
            val h = root.getTag(R.id.holder) as Holder
            val s = items[position]
            root.tag = s
            val selected = s.id == (V2Store.selected()?.id ?: "")
            val active = VpnHub.kind == "v2" && VpnHub.state != VpnState.DISCONNECTED && VpnHub.serverId == s.id
            val activeCol = if (VpnHub.state == VpnState.CONNECTED) p.green else p.orange
            h.card.background = Ui.ripple(Ui.round(if (selected) p.accent.alpha(if (p.dark) 0.10f else 0.06f) else p.surface, 18f,
                when { active -> activeCol; selected -> p.accent; else -> p.stroke }, if (selected || active) 1.6f else 1f), 18f)
            h.name.text = s.name.ifEmpty { s.address }
            h.addr.text = "${s.protocolLabel} · ${s.transportLabel}  ·  ${s.address}"
            Ui.setFlag(h.flag, s.countryCode)
            h.badges.removeAllViews()
            if (active) h.badges.addView(Ui.badge(a, VpnHub.state.label.trimEnd('…'), activeCol))
            if (s.pingMs > 0) h.badges.addView(Ui.badge(a, "ping ${s.pingMs} ms", p.accent, R.drawable.ic_schedule))
            else if (s.pingMs == -2) h.badges.addView(Ui.badge(a, "no ping", p.red))
            if (s.dlKbps > 0) h.badges.addView(Ui.badge(a, "↓ " + SpeedTest.format(s.dlKbps), p.green, R.drawable.ic_arrow_downward))
            else if (s.dlKbps == -2) h.badges.addView(Ui.badge(a, "speed test failed", p.red, R.drawable.ic_arrow_downward))
            val sub = V2Store.subName(s.subId)
            if (sub.isNotEmpty()) h.badges.addView(Ui.text(a, sub, 11.5f, p.faint).apply { setSingleLine(true); setPadding(0, dp(4), 0, dp(4)) })
            h.badges.visibility = if (h.badges.childCount == 0) View.GONE else View.VISIBLE
            val testing = s.id in V2Tester.running
            h.spin.visibility = if (testing) View.VISIBLE else View.GONE
            h.delay.visibility = if (testing) View.GONE else View.VISIBLE
            when {
                s.delayMs > 0 -> { h.delay.text = "${s.delayMs} ms"; h.delay.setTextColor(delayColor(s.delayMs)) }
                s.delayMs == -2 -> { h.delay.text = "✗"; h.delay.setTextColor(p.red) }
                else -> { h.delay.text = "–"; h.delay.setTextColor(p.faint) }
            }
            return root
        }
    }

    // =================================================================== DISCOVER

    private lateinit var subsBox: LinearLayout
    private lateinit var subStatus: TextView

    fun buildDiscover(): View {
        val sv = ScrollView(ctx).apply { isVerticalScrollBarEnabled = false; isFillViewport = true }
        val v = Ui.vbox(ctx).apply { setPadding(dp(16), dp(6), dp(16), dp(24)) }
        Anim.smoothLayout(v)
        sv.addView(v)

        val card = Ui.card(ctx, 18)
        Anim.smoothLayout(card)
        val ch = Ui.hbox(ctx)
        val ic = FrameLayout(ctx).apply { background = Ui.round(p.accent.alpha(0.16f), 12f) }
        ic.addView(Ui.icon(ctx, R.drawable.ic_link, p.accent, 20), FrameLayout.LayoutParams(dp(20), dp(20), Gravity.CENTER))
        ch.addView(ic, LinearLayout.LayoutParams(dp(38), dp(38)))
        val tcol = Ui.vbox(ctx)
        tcol.addView(Ui.title(ctx, "V2Ray subscription", 17f))
        tcol.addView(Ui.text(ctx, "VLESS · VMess · Trojan · Shadowsocks · Hysteria2", 12.5f, p.dim), lp(MP, WC, t = 3))
        ch.addView(tcol, lp(0, WC, 1f, l = 12))
        card.addView(ch)
        card.addView(Ui.caption(ctx, "Name"), lp(MP, WC, t = 16, b = 6))
        val etName = Ui.input(ctx, "My subscription", "")
        card.addView(etName)
        card.addView(Ui.caption(ctx, "Link (optional)"), lp(MP, WC, t = 12, b = 6))
        val etUrl = Ui.input(ctx, "https://…/sub.txt", "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        card.addView(etUrl)
        var allowHttp = false
        lateinit var httpToggle: Toggle
        httpToggle = Toggle(ctx, false) { on ->
            if (!on) { allowHttp = false; return@Toggle }
            httpToggle.set(false)
            a.confirm("http:// links are not encrypted: anyone on the network path can read or change the server list. Use them at your own risk.", "Allow") { allowHttp = true; httpToggle.set(true) }
        }
        card.addView(a.settingRow("Allow http:// link", "Not encrypted – at your own risk", httpToggle, compact = true), lp(MP, WC, t = 4))
        card.addView(Ui.text(ctx, "Without a link the subscription is a named group: select it on Home and paste servers into it.", 12f, p.faint).apply { setLineSpacing(0f, 1.2f) }, lp(MP, WC, t = 2))
        val add = Ui.button(ctx, "Add subscription", R.drawable.ic_add) {
            val name = etName.text.toString().trim()
            val url = etUrl.text.toString().trim()
            val err = checkSub(name, url, allowHttp, null)
            if (err != null) { if (name.isEmpty()) etName.error = err else etUrl.error = err; return@button }
            val s = V2Store.addSub(name, url)
            etUrl.setText(""); etName.setText(""); a.hideKeyboard()
            if (url.isNotEmpty()) updateSub(s.id) else { refreshSubs(); a.toast("$name added – select it on Home and paste servers into it") }
        }
        Anim.pressable(add)
        card.addView(add, lp(MP, WC, t = 14))
        subStatus = Ui.text(ctx, "", 12.5f, p.dim).apply { gravity = Gravity.CENTER; visibility = View.GONE }
        card.addView(subStatus, lp(MP, WC, t = 10))
        card.addView(Ui.caption(ctx, "Ready-made lists (barry-far)"), lp(MP, WC, t = 16, b = 8))
        val flow = FlowLayout(ctx, 8, 8)
        V2Store.presets.forEach { (name, url) ->
            flow.addView(chip(name.removePrefix("barry-far · ")) {
                if (V2Store.subs().any { it.url == url }) { a.toast("Already added"); return@chip }
                updateSub(V2Store.addSub(name, url).id)
            }.also { styleChip(it, false) })
        }
        card.addView(flow)
        v.addView(card)

        val sh = Ui.hbox(ctx)
        sh.addView(Ui.title(ctx, "Subscriptions", 17f), lp(0, WC, 1f))
        sh.addView(Ui.text(ctx, "Update all", 13.5f, p.accent, bold = true).apply {
            setPadding(dp(10), dp(8), dp(10), dp(8)); background = Ui.ripple(null, 10f)
            setOnClickListener { val all = V2Store.subs().filter { it.url.isNotBlank() }; if (all.isEmpty()) a.toast("No subscriptions with a link yet") else all.forEach { updateSub(it.id) } }
        })
        v.addView(sh, lp(MP, WC, t = 20, b = 6))
        subsBox = Ui.vbox(ctx)
        Anim.smoothLayout(subsBox)
        v.addView(subsBox)

        val note = Ui.text(ctx, (if (prefs.v2SubHours > 0) "Auto-update every ${prefs.v2SubHours} h (Settings → Auto-update)" else "Auto-update is off (Settings → Auto-update)") + " · run Smart test on Home after updating.", 12f, p.faint).apply { setLineSpacing(0f, 1.25f) }
        v.addView(note, lp(MP, WC, t = 14))
        refreshSubs()
        return sv
    }

    private val updating = HashSet<String>()

    /** Validation shared by "Add" and "Edit". Returns an error text or null. */
    private fun checkSub(name: String, url: String, allowHttp: Boolean, editing: V2Sub?): String? {
        if (name.isEmpty()) return "Enter a name"
        if (url.isEmpty()) return null
        val u = runCatching { java.net.URL(url) }.getOrNull()
        if (u == null || u.host.isNullOrEmpty() || (u.protocol != "https" && u.protocol != "http")) return "Enter a https:// link"
        if (u.protocol == "http" && !allowHttp && editing?.url != url) return "http:// is not encrypted – turn on \"Allow http:// link\" first"
        if (V2Store.subs().any { it !== editing && it.url.equals(url, true) }) return "This link is already added"
        return null
    }

    private fun editSub(s: V2Sub) {
        val d = Dialog(ctx)
        val v = Ui.vbox(ctx, 22).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        v.addView(Ui.title(ctx, "Edit subscription", 20f))
        v.addView(Ui.caption(ctx, "Name"), lp(MP, WC, t = 14, b = 6))
        val etName = Ui.input(ctx, "My subscription", s.name); v.addView(etName)
        v.addView(Ui.caption(ctx, "Link (optional)"), lp(MP, WC, t = 12, b = 6))
        val etUrl = Ui.input(ctx, "https://…/sub.txt", s.url, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI); v.addView(etUrl)
        var allowHttp = s.url.startsWith("http://")
        v.addView(a.settingRow("Allow http:// link", "Not encrypted – at your own risk", Toggle(ctx, allowHttp) { allowHttp = it }, compact = true), lp(MP, WC, t = 4))
        val btns = Ui.hbox(ctx).apply { gravity = Gravity.END }
        btns.addView(Ui.button(ctx, "Cancel", primary = false) { d.dismiss() })
        btns.addView(Ui.button(ctx, "Save", R.drawable.ic_check) {
            val name = etName.text.toString().trim(); val url = etUrl.text.toString().trim()
            val err = checkSub(name, url, allowHttp, s)
            if (err != null) { if (name.isEmpty()) etName.error = err else etUrl.error = err; return@button }
            val newLink = url != s.url
            V2Store.editSub(s.id, name, url, s.autoUpdate)
            d.dismiss(); refreshSubs(); refresh()
            if (newLink && url.isNotEmpty()) updateSub(s.id)
        }, lp(WC, WC, l = 10))
        v.addView(btns, lp(MP, WC, t = 18))
        showDialog(d, v)
    }

    private fun updateSub(id: String) {
        if (!updating.add(id)) return
        refreshSubs()
        subStatus.visibility = View.VISIBLE; subStatus.setTextColor(p.dim); subStatus.text = "Downloading ${V2Store.sub(id)?.name ?: ""}…"
        Thread {
            val msg = V2Store.updateSub(id, prefs)
            a.runOnUiThread {
                updating.remove(id)
                subStatus.text = msg
                subStatus.setTextColor(if (V2Store.sub(id)?.error.isNullOrEmpty()) p.green else p.red)
                refreshSubs()
            }
        }.start()
    }

    fun refreshSubs() {
        if (!::subsBox.isInitialized) return
        subsBox.removeAllViews()
        val subs = V2Store.subs()
        if (subs.isEmpty()) {
            subsBox.addView(Ui.text(ctx, "No subscriptions yet.", 13f, p.dim).apply { gravity = Gravity.CENTER; setPadding(0, dp(16), 0, dp(16)) })
            return
        }
        for (s in subs) {
            val c = Ui.card(ctx, 14)
            val top = Ui.hbox(ctx)
            val col = Ui.vbox(ctx)
            col.addView(Ui.text(ctx, s.name, 15f, p.text, bold = true).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.END })
            col.addView(Ui.text(ctx, s.url.ifEmpty { "No link · servers added by hand" }, 11.5f, p.faint).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.MIDDLE }, lp(MP, WC, t = 3))
            val local = s.url.isBlank()
            val info = when {
                local -> "${V2Store.countIn(s.id)} servers"
                s.id in updating -> "Updating…"
                s.error.isNotEmpty() -> "✗ ${s.error}"
                s.updated > 0 -> "${s.count} servers · updated ${a.ago(s.updated)}" + if (!s.autoUpdate) " · auto-update off" else ""
                else -> "Not downloaded yet"
            }
            col.addView(Ui.text(ctx, info, 12.5f, if (s.error.isNotEmpty() && s.id !in updating) p.red else p.dim), lp(MP, WC, t = 5))
            top.addView(col, lp(0, WC, 1f, r = 6))
            if (s.id in updating) top.addView(ProgressBar(ctx).apply { isIndeterminate = true; indeterminateTintList = ColorStateList.valueOf(p.accent) }, LinearLayout.LayoutParams(dp(22), dp(22)))
            else if (local) top.addView(Anim.pressable(Ui.iconButton(ctx, R.drawable.ic_home, p.accent, p.accent.alpha(0.14f), 38) { a.openHome("v2"); showSub(s.id) }, 0.88f))
            else top.addView(Anim.pressable(Ui.iconButton(ctx, R.drawable.ic_refresh, p.accent, p.accent.alpha(0.14f), 38) { updateSub(s.id) }, 0.88f))
            top.addView(View(ctx), lp(dp(6), 1).apply { width = dp(6) })
            top.addView(Anim.pressable(Ui.iconButton(ctx, R.drawable.ic_more_vert, p.text, sizeDp = 38) { v -> subMenu(v, s) }, 0.88f))
            c.addView(top)
            subsBox.addView(c, lp(MP, WC, b = 8))
        }
    }

    private fun subMenu(anchor: View, s: V2Sub) {
        val m = PopupMenu(ctx, anchor)
        val local = s.url.isBlank()
        if (!local) m.menu.add(0, 0, 0, "Update now")
        m.menu.add(0, 3, 1, "Show its servers on Home")
        m.menu.add(0, 6, 2, "Edit name / link…")
        if (!local) m.menu.add(0, 1, 3, if (s.autoUpdate) "Turn auto-update off" else "Turn auto-update on")
        if (!local) m.menu.add(0, 2, 4, "Copy link")
        m.menu.add(0, 4, 5, "Delete subscription + servers")
        m.menu.add(0, 5, 6, "Delete subscription, keep servers")
        m.setOnMenuItemClickListener {
            when (it.itemId) {
                0 -> updateSub(s.id)
                1 -> { V2Store.editSub(s.id, s.name, s.url, !s.autoUpdate); refreshSubs() }
                2 -> a.copy(s.url)
                3 -> { a.openHome("v2"); showSub(s.id) }
                6 -> editSub(s)
                4 -> a.confirm("Delete ${s.name} and its ${V2Store.countIn(s.id)} servers?", "Delete") { V2Store.removeSub(s.id, true); refreshSubs(); refresh() }
                5 -> { V2Store.removeSub(s.id, false); refreshSubs(); refresh() }
            }
            true
        }
        m.show()
    }

    // =================================================================== REQUESTS (Status & log)

    private lateinit var reqText: TextView
    private lateinit var reqScroll: android.widget.ScrollView
    private lateinit var reqSummary: TextView
    private lateinit var reqFilter: EditText
    private var reqActionFilter: RequestAction? = null
    private val reqChips = ArrayList<TextView>()
    private val tf = SimpleDateFormat("HH:mm:ss", Locale.US)
    private var reqFollow = true
    private val MAX_REQ_SHOWN = 1500

    private fun reqLine(r: RequestEntry) = "${tf.format(Date(r.time))}  ${when (r.action) { RequestAction.PROXIED -> "PROXY "; RequestAction.DIRECT -> "DIRECT"; RequestAction.BLOCKED -> "BLOCK " }}  ${r.proto.padEnd(3)}  ${r.dest}"

    private fun filteredRequests(): List<RequestEntry> {
        val q = if (::reqFilter.isInitialized) reqFilter.text.toString().trim().lowercase() else ""
        return VpnHub.requests().filter { (reqActionFilter == null || it.action == reqActionFilter) && (q.isEmpty() || it.dest.lowercase().contains(q)) }
    }

    /** v1.5: plain-text export (Copy / Save). */
    fun requestsText(): String = filteredRequests().joinToString("\n") { reqLine(it) }

    /** v1.5: the Requests tab is one continuous monospace log (like the Log tab), coloured by action. */
    fun buildRequests(): View {
        val v = Ui.vbox(ctx).apply { setPadding(dp(16), 0, dp(16), dp(12)) }
        val actions = Ui.hbox(ctx)
        actions.addView(Ui.button(ctx, "Save", R.drawable.ic_save) { a.saveRequests() }, lp(0, WC, 1f, r = 5))
        actions.addView(Ui.button(ctx, "Copy", R.drawable.ic_content_copy, primary = false) { a.copy(requestsText()) }, lp(0, WC, 1f, l = 5, r = 5))
        actions.addView(Ui.button(ctx, "Clear", R.drawable.ic_delete, primary = false) { VpnHub.clearRequests() }, lp(0, WC, 1f, l = 5))
        v.addView(actions)
        reqSummary = Ui.text(ctx, "", 12.5f, p.dim, bold = true)
        v.addView(reqSummary, lp(MP, WC, t = 10))
        reqFilter = Ui.input(ctx, "Filter by domain or IP…", "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
        reqFilter.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun afterTextChanged(s: Editable?) { refreshRequests() }
        })
        v.addView(reqFilter, lp(MP, WC, t = 6))
        val chips = Ui.hbox(ctx).apply { setPadding(0, dp(8), 0, dp(8)) }
        listOf<Pair<RequestAction?, String>>(null to "All", RequestAction.PROXIED to "Proxied", RequestAction.DIRECT to "Direct", RequestAction.BLOCKED to "Blocked").forEach { (k, label) ->
            val c = chip(label) { reqActionFilter = k; reqChips.forEach { x -> styleChip(x, x.tag == reqActionFilter) }; refreshRequests() }
            c.tag = k; reqChips += c; chips.addView(c, lp(WC, WC, r = 8))
        }
        reqChips.forEach { x -> styleChip(x, x.tag == reqActionFilter) }
        val hs = HorizontalScrollView(ctx).apply { isHorizontalScrollBarEnabled = false; addView(chips) }
        v.addView(hs)
        reqScroll = android.widget.ScrollView(ctx).apply {
            isVerticalScrollBarEnabled = true; isFillViewport = true
            background = Ui.round(if (p.dark) 0xFF070A11.toInt() else 0xFF0F172A.toInt(), 18f)
            setOnScrollChangeListenerCompat { atEnd -> reqFollow = atEnd }
        }
        reqText = Ui.text(ctx, "", 11.5f, 0xFFCBD5E1.toInt(), mono = true).apply {
            setTextIsSelectable(true); setLineSpacing(0f, 1.2f); setPadding(dp(14), dp(14), dp(14), dp(14))
        }
        reqScroll.addView(reqText)
        v.addView(reqScroll, lp(MP, 0, 1f))
        refreshRequests()
        return v
    }

    private fun android.widget.ScrollView.setOnScrollChangeListenerCompat(cb: (Boolean) -> Unit) {
        viewTreeObserver.addOnScrollChangedListener {
            val child = getChildAt(0) ?: return@addOnScrollChangedListener
            cb(scrollY + height >= child.height - dp(40))
        }
    }

    fun refreshRequests() {
        if (!::reqText.isInitialized) return
        val all = VpnHub.requests()
        val f = filteredRequests()
        val px = all.count { it.action == RequestAction.PROXIED }; val dr = all.count { it.action == RequestAction.DIRECT }; val bl = all.count { it.action == RequestAction.BLOCKED }
        reqSummary.text = if (all.isEmpty()) "No requests yet" else "${all.size} requests · $px proxied · $dr direct · $bl blocked" +
            if (f.size > MAX_REQ_SHOWN) " · showing last $MAX_REQ_SHOWN" else ""
        if (f.isEmpty()) {
            reqText.text = if (all.isEmpty()) "Connections made through a V2Ray session appear here, one per line:\ntime  action  protocol  destination" else "No request matches the filter."
            return
        }
        val sb = android.text.SpannableStringBuilder()
        val faint = 0xFF64748B.toInt()
        for (r in f.takeLast(MAX_REQ_SHOWN)) {
            val start = sb.length
            sb.append(reqLine(r)).append('\n')
            val col = when (r.action) { RequestAction.PROXIED -> 0xFF4ADE80.toInt(); RequestAction.DIRECT -> 0xFF60A5FA.toInt(); RequestAction.BLOCKED -> 0xFFF87171.toInt() }
            sb.setSpan(android.text.style.ForegroundColorSpan(faint), start, start + 8, 0)
            sb.setSpan(android.text.style.ForegroundColorSpan(col), start + 10, start + 16, 0)
            sb.setSpan(android.text.style.StyleSpan(android.graphics.Typeface.BOLD), start + 10, start + 16, 0)
        }
        reqText.text = sb
        if (reqFollow) reqScroll.post { reqScroll.scrollTo(0, reqText.height) }
    }

    // =================================================================== SETTINGS

    fun buildSettings(v: LinearLayout) {
        val sec = a.section(v, "V2Ray (Xray-core)", R.drawable.ic_flash_on, p.accent2)
        sec.addView(Ui.text(ctx, "Applies to V2Ray servers only. Connection mode, per-app routing, the bypass list, kill switch and auto reconnect above are shared with SSTP.", 12.5f, p.dim).apply { setLineSpacing(0f, 1.25f) },
            lp(MP, WC, l = 16, r = 16, t = 12, b = 4))
        // TLS fragment
        val fragBlock = Ui.vbox(ctx)
        sec.addView(a.settingRow("TLS fragment", "Split the TLS Client Hello into small pieces – helps against SNI filtering (TLS / REALITY over TCP)", Toggle(ctx, prefs.v2Fragment) { prefs.v2Fragment = it; Anim.show(fragBlock, it) }))
        val fr = Ui.hbox(ctx).apply { setPadding(dp(16), dp(2), dp(16), dp(12)) }
        val etLen = Ui.input(ctx, "100-200", prefs.v2FragLengths); val etDel = Ui.input(ctx, "10-20", prefs.v2FragDelays)
        val c1 = Ui.vbox(ctx); c1.addView(Ui.caption(ctx, "Lengths (bytes)"), lp(MP, WC, b = 6)); c1.addView(etLen)
        val c2 = Ui.vbox(ctx); c2.addView(Ui.caption(ctx, "Delays (ms)"), lp(MP, WC, b = 6)); c2.addView(etDel)
        fr.addView(c1, lp(0, WC, 1f, r = 6)); fr.addView(c2, lp(0, WC, 1f, l = 6))
        fragBlock.addView(fr)
        a.watch(etLen) { prefs.v2FragLengths = it.trim() }; a.watch(etDel) { prefs.v2FragDelays = it.trim() }
        fragBlock.visibility = if (prefs.v2Fragment) View.VISIBLE else View.GONE
        sec.addView(fragBlock)
        sec.addView(Ui.divider(ctx))
        // Mux
        val muxBlock = Ui.vbox(ctx)
        sec.addView(a.settingRow("Mux", "Several connections share one tunnel (faster page loads on high-latency servers; not used with XTLS Vision / Hysteria2)", Toggle(ctx, prefs.v2Mux) { prefs.v2Mux = it; Anim.show(muxBlock, it) }))
        val etMux = Ui.input(ctx, "8", prefs.v2MuxConcurrency.toString(), InputType.TYPE_CLASS_NUMBER)
        a.inputBlock(muxBlock, "Concurrency (1–128)", etMux); a.watch(etMux) { it.toIntOrNull()?.let { n -> if (n in 1..128) prefs.v2MuxConcurrency = n } }
        muxBlock.visibility = if (prefs.v2Mux) View.VISIBLE else View.GONE
        sec.addView(muxBlock)
        sec.addView(Ui.divider(ctx))
        // fingerprint
        val fps = listOf("chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized")
        val fpChip = a.valueChip(prefs.v2Fingerprint)
        sec.addView(a.settingRow("TLS fingerprint", "uTLS browser fingerprint for servers that don't set one", fpChip) {
            val m = PopupMenu(ctx, fpChip)
            fps.forEachIndexed { i, s -> m.menu.add(0, i, i, s) }
            m.setOnMenuItemClickListener { item -> prefs.v2Fingerprint = fps[item.itemId]; (fpChip.getChildAt(0) as TextView).text = fps[item.itemId]; true }
            m.show()
        })
        sec.addView(Ui.divider(ctx))
        sec.addView(a.settingRow("Force fingerprint", "Use it even when the share link sets another one", Toggle(ctx, prefs.v2ForceFingerprint) { prefs.v2ForceFingerprint = it }))
        sec.addView(Ui.divider(ctx))
        val etDns = Ui.input(ctx, "https://1.1.1.1/dns-query, 8.8.8.8", prefs.v2Dns, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        a.inputBlock(sec, "DNS (DoH https://, tls:// or IP – resolved through the tunnel)", etDns); a.watch(etDns) { prefs.v2Dns = it }
        sec.addView(Ui.divider(ctx))
        sec.addView(a.settingRow("IPv6", "Send IPv6 through the server (off: IPv6 is blocked so nothing leaks)", Toggle(ctx, prefs.v2IPv6) { prefs.v2IPv6 = it }))
        sec.addView(Ui.divider(ctx))
        sec.addView(a.settingRow("Automatic failover", "If the server stops answering, switch to the next server with the best real delay", Toggle(ctx, prefs.v2Failover) { prefs.v2Failover = it }))
        sec.addView(Ui.divider(ctx))
        val etUrl = Ui.input(ctx, "http://www.gstatic.com/generate_204", prefs.v2TestUrl, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        a.inputBlock(sec, "Real-delay test URL", etUrl); a.watch(etUrl) { prefs.v2TestUrl = it.trim() }
        val tr = Ui.hbox(ctx).apply { setPadding(dp(16), dp(2), dp(16), dp(14)) }
        val etPar = Ui.input(ctx, "16", prefs.v2TestParallel.toString(), InputType.TYPE_CLASS_NUMBER)
        val d1 = Ui.vbox(ctx); d1.addView(Ui.caption(ctx, "Parallel tests"), lp(MP, WC, b = 6)); d1.addView(etPar)
        tr.addView(d1, lp(MP, WC))
        sec.addView(tr)
        a.watch(etPar) { it.toIntOrNull()?.let { n -> if (n in 2..64) prefs.v2TestParallel = n } }
    }
}
