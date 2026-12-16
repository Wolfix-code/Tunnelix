package com.tunnelix.app

import android.app.Activity
import android.app.Dialog
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.text.InputType
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.AbsListView
import android.widget.BaseAdapter
import android.widget.EditText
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
import com.tunnelix.core.B64
import com.tunnelix.core.SocketProtector
import com.tunnelix.core.WgConfig
import com.tunnelix.core.WireGuardClient
import com.tunnelix.core.X25519
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

// =====================================================================================================
// v2.3: WireGuard screens – Home actions (add / import / paste / QR / export / edit), the editor with the
// anti-filter options and Discover › WireGuard (free Cloudflare WARP + public GitHub lists). Same features
// as the desktop's AppCore.WireGuard.cs. The configs are stored as files/servers/<id>.conf (see Store).
// =====================================================================================================

/** WireGuard entries in the shared server store. */
object WgServers {
    class Result(val added: Int, val dup: Int, val first: ServerEntry?)

    /** A server entry for [c] (updates a copy of [into] when given). */
    fun entry(c: WgConfig, into: ServerEntry? = null, source: String = ""): ServerEntry {
        if (c.name.isEmpty()) c.name = WgConfig.defaultName(c)
        val (h, p) = WgConfig.splitEndpoint(c.endpoint)
        return into?.copy(name = c.name, host = h, port = p, protocol = PROTO_WG)
            ?: ServerEntry(name = c.name, host = h, port = p, username = "", password = "", protocol = PROTO_WG, psk = "", source = source)
    }

    fun keys(): Set<String> = Store.of(PROTO_WG).mapNotNull { Store.wgConfig(it.id)?.dedupKey }.toHashSet()

    /** Adds at the end of the list (the order never changes), skipping duplicates and broken configs. */
    fun add(list: List<WgConfig>, errors: MutableList<String>, source: String, prefs: Prefs): Result {
        val have = keys().toHashSet()
        val fresh = ArrayList<ServerEntry>()
        var dup = 0
        for (c in list) {
            val err = c.validate()
            if (err != null) { errors += "${c.name.ifEmpty { c.endpoint }}: $err"; continue }
            if (!have.add(c.dedupKey)) { dup++; continue }
            val e = entry(c, null, source)
            Store.writeWg(e.id, c.toConf())
            fresh += e
        }
        if (fresh.isNotEmpty()) {
            Store.addAll(fresh)
            if (Store.get(prefs.selectedIdFor(PROTO_WG))?.protocol != PROTO_WG) prefs.setSelected(PROTO_WG, fresh[0].id)
            fresh.forEach { Store.lookupLocation(it.id) }
        }
        return Result(fresh.size, dup, fresh.firstOrNull())
    }

    /** Saves an edited config; status, ping and flag are reset when the server or keys changed. */
    fun save(s: ServerEntry, c: WgConfig) {
        val old = Store.wgConfig(s.id)
        val moved = old == null || !old.endpoint.equals(c.endpoint, true) || old.publicKey != c.publicKey || old.privateKey != c.privateKey
        Store.writeWg(s.id, c.toConf())
        val e = entry(c, Store.get(s.id) ?: s)
        if (moved) { e.countryCode = ""; e.country = ""; e.status = LastStatus.UNKNOWN; e.statusAt = 0; e.statusNote = ""; e.statusManual = false; e.pingMs = -1; e.dlKbps = -1 }
        Store.update(e)
        if (moved) Store.lookupLocation(e.id)
    }

    fun looksLike(text: String) = Regex("(wireguard|wg)://|\\[Interface]", RegexOption.IGNORE_CASE).containsMatchIn(text)
}

class WgPages(private val a: MainActivity, private val prefs: Prefs) {
    companion object {
        const val REQ_FILES = 19
        const val REQ_EXPORT = 20
    }

    private val p get() = Ui.p
    private val ctx: Context get() = a
    private var exportText = ""

    // =================================================================== adding

    /** wireguard:// links or .conf text (clipboard, QR, V2Ray tab paste). Returns the number added. */
    fun addText(text: String, source: String, quiet: Boolean = false): Int {
        val errs = ArrayList<String>()
        val list = WgConfig.parseMany(text, errs)
        if (list.isEmpty()) {
            if (!quiet) a.toast(errs.firstOrNull() ?: "No WireGuard config found – use wireguard:// links or the text of a .conf file")
            return 0
        }
        return addConfigs(list, errs, source, quiet)
    }

    fun addConfigs(list: List<WgConfig>, errs: MutableList<String> = ArrayList(), source: String = "import", quiet: Boolean = false): Int {
        val r = WgServers.add(list, errs, source, prefs)
        val msg = "${r.added} WireGuard config(s) added" + (if (r.dup > 0) ", ${r.dup} already in the list" else "") + (if (errs.isNotEmpty()) ", ${errs.size} skipped" else "")
        VpnHub.i("WireGuard ($source): $msg" + if (errs.isNotEmpty()) " – " + errs.take(6).joinToString("; ") else "")
        if (!quiet) a.toast(msg + (if (errs.isNotEmpty()) " (see Log)" else "") + if (r.added > 0 && prefs.homeTab != PROTO_WG) " – on Home › WireGuard" else "")
        refreshDiscover()
        return r.added
    }

    /** "+" of the WireGuard list. */
    fun addMenu(anchor: View?) {
        if (anchor == null) { editDialog(null); return }
        val m = PopupMenu(ctx, anchor)
        m.menu.add(0, 0, 0, "Add manually…")
        m.menu.add(0, 1, 1, "Import .conf file(s)…")
        m.menu.add(0, 2, 2, "Paste links / .conf…")
        m.menu.add(0, 3, 3, "Scan a QR code (camera)")
        m.menu.add(0, 4, 4, "QR code from a picture…")
        m.menu.add(0, 5, 5, "Free WARP config (Discover)…")
        m.setOnMenuItemClickListener {
            when (it.itemId) {
                0 -> editDialog(null)
                1 -> pickFiles()
                2 -> pasteDialog()
                3 -> try { a.startActivityForResult(Intent(a, QrScanActivity::class.java), MainActivity.REQ_QR_SCAN) } catch (e: Exception) { a.toast("Cannot open the camera: ${e.message}") }
                4 -> try {
                    a.startActivityForResult(Intent(Intent.ACTION_GET_CONTENT).setType("image/*").addCategory(Intent.CATEGORY_OPENABLE), MainActivity.REQ_QR_IMAGE)
                } catch (_: Exception) { a.toast("No picture picker available") }
                5 -> a.openDiscover(PROTO_WG)
            }
            true
        }
        m.show()
    }

    private fun pickFiles() {
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*").putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
        try { a.startActivityForResult(i, REQ_FILES) } catch (_: Exception) { a.toast("No file picker available – paste the config instead") }
    }

    private fun clipboard(): String {
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        return cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(ctx)?.toString().orEmpty()
    }

    private fun pasteDialog() {
        val d = Dialog(ctx)
        val v = Ui.vbox(ctx, 22).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        v.addView(Ui.title(ctx, "Add WireGuard configs", 20f))
        v.addView(Ui.text(ctx, "wireguard:// links (one per line) or the text of one or more .conf files", 13f, p.dim), lp(MP, WC, t = 4, b = 14))
        val clip = clipboard()
        val et = Ui.input(ctx, "wireguard://…   or   [Interface] …", if (WgServers.looksLike(clip)) clip.trim() else "",
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS, mono = true).apply {
            minLines = 4; maxLines = 10; gravity = Gravity.TOP or Gravity.START; textSize = 12f
        }
        v.addView(et)
        val btns = Ui.hbox(ctx).apply { gravity = Gravity.END }
        btns.addView(Ui.button(ctx, "Cancel", primary = false) { d.dismiss() })
        btns.addView(Ui.button(ctx, "Add", R.drawable.ic_check) { val t = et.text.toString(); if (t.isNotBlank()) addText(t, "paste"); d.dismiss() }, lp(WC, WC, l = 10))
        v.addView(btns, lp(MP, WC, t = 18))
        showDialog(d, v, true)
    }

    /** MainActivity forwards its activity results; true when the request was one of these. */
    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode != REQ_FILES && requestCode != REQ_EXPORT) return false
        if (resultCode != Activity.RESULT_OK || data == null) return true
        if (requestCode == REQ_EXPORT) {
            val uri = data.data ?: return true
            try { a.contentResolver.openOutputStream(uri)?.use { it.write(exportText.toByteArray()) }; a.toast("WireGuard config saved") }
            catch (e: Exception) { a.toast("Save failed: ${e.message}") }
            return true
        }
        val uris = ArrayList<Uri>()
        data.clipData?.let { c -> for (i in 0 until c.itemCount) c.getItemAt(i).uri?.let { uris += it } }
        if (uris.isEmpty()) data.data?.let { uris += it }
        val all = ArrayList<WgConfig>(); val errs = ArrayList<String>()
        for (u in uris) {
            var name = ""
            try {
                a.contentResolver.query(u, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c -> if (c.moveToFirst()) name = c.getString(0) ?: "" }
                val bytes = a.contentResolver.openInputStream(u)?.use { it.readBytes() } ?: throw java.io.IOException("cannot read the file")
                if (bytes.size > 1024 * 1024) throw java.io.IOException("the file is too large")
                val list = WgConfig.parseMany(String(bytes, Charsets.UTF_8), errs)
                if (list.isEmpty()) errs += "${name.ifEmpty { "file" }}: no WireGuard config found"
                // a single config without a "# Name" gets the file name, like the official app
                if (list.size == 1 && list[0].name.isEmpty() && name.isNotEmpty()) list[0].name = name.substringBeforeLast('.')
                all += list
            } catch (e: Exception) { errs += "${name.ifEmpty { "file" }}: ${e.message}" }
        }
        a.openHome(PROTO_WG)
        if (all.isEmpty()) { a.toast(errs.firstOrNull() ?: "No WireGuard config found"); return true }
        addConfigs(all, errs, "file")
        return true
    }

    // =================================================================== server menu

    fun configOf(s: ServerEntry): WgConfig? = Store.wgConfig(s.id)?.also { if (it.name.isEmpty()) it.name = s.name }

    fun showQr(s: ServerEntry) { val c = configOf(s) ?: return broken(); qrDialog(s.name, c.toLink()) }
    fun copyLink(s: ServerEntry) { val c = configOf(s) ?: return broken(); a.copy(c.toLink()) }
    fun copyConf(s: ServerEntry) { val c = configOf(s) ?: return broken(); a.copy(c.toConf()) }

    fun export(s: ServerEntry) {
        val c = configOf(s) ?: return broken()
        exportText = c.toConf()
        val file = s.name.replace(Regex("[\\\\/:*?\"<>|\\s]+"), "_").trim('_').take(40).ifEmpty { "wireguard" }
        val i = Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE, "$file.conf")
        try { a.startActivityForResult(i, REQ_EXPORT) } catch (_: Exception) { a.toast("No file picker available – copy the .conf text instead") }
    }

    private fun broken() = a.toast("The WireGuard config of this server is missing – import it again")

    private fun qrDialog(name: String, link: String) {
        val bmp = try { Qr.encode(link, 900) } catch (e: Exception) { a.toast("QR code: ${e.message}"); return }
        val d = Dialog(ctx)
        val v = Ui.vbox(ctx, 22).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        v.addView(Ui.title(ctx, name, 19f).apply { maxLines = 2; ellipsize = TextUtils.TruncateAt.END })
        v.addView(Ui.text(ctx, "WireGuard · scan with another Tunnelix, Hiddify or v2rayNG", 12.5f, p.dim), lp(MP, WC, t = 4))
        val img = ImageView(ctx).apply {
            setImageBitmap(bmp); adjustViewBounds = true; scaleType = ImageView.ScaleType.FIT_CENTER
            background = Ui.round(Color.WHITE, 16f); setPadding(dp(8), dp(8), dp(8), dp(8))
        }
        v.addView(img, lp(MP, WC, t = 14))
        v.addView(Ui.text(ctx, link, 11f, p.faint, mono = true).apply { maxLines = 2; ellipsize = TextUtils.TruncateAt.MIDDLE }, lp(MP, WC, t = 10))
        v.addView(Ui.text(ctx, "The code holds your private key – anyone who sees it can use this config.", 12f, p.orange), lp(MP, WC, t = 6))
        val btns = Ui.hbox(ctx).apply { gravity = Gravity.END }
        btns.addView(Ui.button(ctx, "Close", primary = false) { d.dismiss() })
        btns.addView(Ui.button(ctx, "Copy link", primary = false) { a.copy(link) }, lp(WC, WC, l = 8))
        btns.addView(Ui.button(ctx, "Share", R.drawable.ic_link) { shareQr(bmp, name) }, lp(WC, WC, l = 8))
        v.addView(btns, lp(MP, WC, t = 16))
        showDialog(d, v, false)
    }

    private fun shareQr(bmp: android.graphics.Bitmap, name: String) {
        try {
            val dir = java.io.File(ctx.cacheDir, "updates").apply { mkdirs() }
            val f = java.io.File(dir, "tunnelix-qr.png")
            f.outputStream().use { bmp.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it) }
            val uri = Uri.parse("content://${ctx.packageName}.updates/${f.name}")
            val i = Intent(Intent.ACTION_SEND).setType("image/png").putExtra(Intent.EXTRA_STREAM, uri).putExtra(Intent.EXTRA_SUBJECT, name)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            a.startActivity(Intent.createChooser(i, "Share QR code"))
        } catch (e: Exception) { a.toast("Cannot share: ${e.message}") }
    }

    private fun showDialog(d: Dialog, v: View, keyboard: Boolean) {
        d.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        d.setContentView(v)
        d.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        d.window?.setWindowAnimations(R.style.DialogAnim)
        d.window?.setLayout((a.resources.displayMetrics.widthPixels * 0.92f).toInt().coerceAtMost(dp(560)), WC)
        d.window?.setSoftInputMode(if (keyboard) WindowManager.LayoutParams.SOFT_INPUT_STATE_VISIBLE or WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE
            else WindowManager.LayoutParams.SOFT_INPUT_STATE_HIDDEN or WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        d.show()
    }

    // =================================================================== editor

    /** Add ([existing] null) or edit a WireGuard server: interface, peer and the anti-filter options. */
    fun editDialog(existing: ServerEntry?) {
        val isNew = existing == null
        val c0 = existing?.let { configOf(it) }
            ?: if (existing != null) { broken(); return } else WgConfig().apply { privateKey = B64.encode(X25519.newPrivateKey()); addresses = mutableListOf("172.16.0.2/32") }
        if (existing != null) c0.name = existing.name

        val d = Dialog(ctx)
        val outer = Ui.vbox(ctx, 22).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        outer.addView(Ui.title(ctx, if (isNew) "Add WireGuard server" else "Edit WireGuard server", 20f))
        val form = Ui.vbox(ctx)
        val sv = ScrollView(ctx).apply { isVerticalScrollBarEnabled = false; addView(form) }

        fun block(parent: LinearLayout, caption: String, content: View) {
            parent.addView(Ui.caption(ctx, caption), lp(MP, WC, t = 12, b = 6)); parent.addView(content)
        }
        fun input(hint: String, value: String, numeric: Boolean = false, mono: Boolean = false) =
            Ui.input(ctx, hint, value, if (numeric) InputType.TYPE_CLASS_NUMBER else InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD, mono)
        fun pair(parent: LinearLayout, c1: String, e1: EditText, c2: String, e2: EditText) {
            val r = Ui.hbox(ctx).apply { gravity = Gravity.TOP }
            val a1 = Ui.vbox(ctx); block(a1, c1, e1); val a2 = Ui.vbox(ctx); block(a2, c2, e2)
            r.addView(a1, lp(0, WC, 1f, r = 5)); r.addView(a2, lp(0, WC, 1f, l = 5))
            parent.addView(r)
        }
        fun n(v: Long) = if (v != 0L) v.toString() else ""

        val name = input("(optional)", "")
        block(form, "Name", name)
        val endpoint = input("162.159.192.1:2408", "")
        val portChip = Ui.text(ctx, "Port", 13f, p.accent, bold = true).apply {
            background = Ui.ripple(Ui.round(p.accent.alpha(0.12f), 12f), 12f); setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        val epRow = Ui.hbox(ctx); epRow.addView(endpoint, lp(0, WC, 1f, r = 8)); epRow.addView(portChip)
        block(form, "Endpoint (host:port)", epRow)
        portChip.setOnClickListener {
            val (h0, cur) = WgConfig.splitEndpoint(endpoint.text.toString())
            val h = h0.ifEmpty { WgConfig.splitEndpoint(Warp.DEFAULT_ENDPOINT).first }
            val m = PopupMenu(ctx, portChip)
            Warp.PORTS.forEachIndexed { i, port -> m.menu.add(0, i, i, if (port == cur) "$port  ✓" else port.toString()) }
            m.setOnMenuItemClickListener { mi -> endpoint.setText(WgConfig.joinEndpoint(h, Warp.PORTS[mi.itemId])); true }
            m.show()
        }
        val priv = input("base64, 44 characters", "", mono = true)
        val gen = Ui.iconButton(ctx, R.drawable.ic_vpn_key, p.accent, sizeDp = 44) { priv.setText(B64.encode(X25519.newPrivateKey())) }
        val keyRow = Ui.hbox(ctx); keyRow.addView(priv, lp(0, WC, 1f, r = 8)); keyRow.addView(gen)
        block(form, "Private key (🔑 = generate)", keyRow)
        val pubInfo = Ui.text(ctx, "", 12f, p.dim).apply { setTextIsSelectable(true) }
        form.addView(pubInfo, lp(MP, WC, t = 6))
        val peer = input("the server's public key", "", mono = true)
        block(form, "Peer public key", peer)
        val addr = input("172.16.0.2/32, fd01::2/128", "")
        val dns = input("1.1.1.1, 1.0.0.1", "")
        pair(form, "Address", addr, "DNS", dns)
        val mtu = input("1280", "", numeric = true)
        val keep = input("0 = off", "", numeric = true)
        pair(form, "MTU", mtu, "Keepalive (s)", keep)
        val reserved = input("WARP: 1,2,3", "")
        val psk = input("(optional)", "", mono = true)
        pair(form, "Reserved", reserved, "Preshared key", psk)
        val allowed = input("0.0.0.0/0, ::/0", "")
        block(form, "Allowed IPs", allowed)

        // ---- anti-filter
        val adv = Ui.vbox(ctx)
        val nMode = input("random · quic · hex:… · <b 0x…>", ""); val nCount = input("5 or 2-5", "")
        val nSize = input("10-40", ""); val nDelay = input("2-5", "")
        val jc = input("0", "", numeric = true); val jmin = input("0", "", numeric = true); val jmax = input("0", "", numeric = true)
        val s1 = input("0", "", numeric = true); val s2 = input("0", "", numeric = true)
        val h1 = input("1", "", numeric = true); val h2 = input("2", "", numeric = true); val h3 = input("3", "", numeric = true); val h4 = input("4", "", numeric = true)
        val ispec = Ui.input(ctx, "One per line: <b 0x…><r 16><t>", "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS, mono = true).apply {
            minLines = 2; maxLines = 6; gravity = Gravity.TOP or Gravity.START; textSize = 12f
        }
        adv.addView(Ui.text(ctx, "Noise: junk UDP packets before every handshake (Hiddify / WARP style) – needed on many filtered networks, works with any server.", 12f, p.dim), lp(MP, WC, t = 8))
        pair(adv, "Noise", nMode, "Count", nCount)
        pair(adv, "Size (bytes)", nSize, "Delay (ms)", nDelay)
        adv.addView(Ui.text(ctx, "AmneziaWG: only for AmneziaWG servers – S1/S2 and H1–H4 must match the server exactly. Jc junk and I1–I5 work with any server.", 12f, p.dim), lp(MP, WC, t = 14))
        pair(adv, "Jc", jc, "Jmin", jmin)
        pair(adv, "Jmax", jmax, "S1", s1)
        pair(adv, "S2", s2, "H1", h1)
        pair(adv, "H2", h2, "H3", h3)
        block(adv, "H4", h4)
        block(adv, "Special junk I1–I5", ispec)

        fun fill(c: WgConfig) {
            name.setText(c.name); endpoint.setText(c.endpoint); priv.setText(c.privateKey); peer.setText(c.publicKey)
            addr.setText(c.addresses.joinToString(", ")); dns.setText(c.dns.joinToString(", "))
            mtu.setText(if (c.mtu > 0) c.mtu.toString() else ""); keep.setText(if (c.keepalive > 0) c.keepalive.toString() else "")
            reserved.setText(c.reserved?.joinToString(",") { (it.toInt() and 0xff).toString() } ?: "")
            psk.setText(c.presharedKey); allowed.setText(c.allowedIps.joinToString(", "))
            nMode.setText(c.noiseMode); nCount.setText(c.noiseCount); nSize.setText(c.noiseSize); nDelay.setText(c.noiseDelay)
            jc.setText(n(c.jc.toLong())); jmin.setText(n(c.jmin.toLong())); jmax.setText(n(c.jmax.toLong())); s1.setText(n(c.s1.toLong())); s2.setText(n(c.s2.toLong()))
            h1.setText(n(c.h1)); h2.setText(n(c.h2)); h3.setText(n(c.h3)); h4.setText(n(c.h4))
            ispec.setText(c.i.filter { !it.isNullOrBlank() }.joinToString("\n"))
        }
        fill(c0)
        if (isNew) name.setText("")

        var advOn = c0.hasJunk || c0.isAmnezia
        adv.visibility = if (advOn) View.VISIBLE else View.GONE
        val advToggle = Toggle(ctx, advOn) { advOn = it; Anim.show(adv, it) }
        form.addView(a.settingRow("Anti-filter options", "Noise, AmneziaWG", advToggle, compact = true), lp(MP, WC, t = 8))
        val tools = Ui.hbox(ctx)
        tools.addView(Ui.text(ctx, "WARP noise preset", 13f, p.accent, bold = true).apply {
            background = Ui.ripple(Ui.round(p.accent.alpha(0.12f), 12f), 12f); setPadding(dp(12), dp(9), dp(12), dp(9))
            setOnClickListener {
                val t = WgConfig(); Warp.applyDefaultNoise(t)
                nMode.setText(t.noiseMode); nCount.setText(t.noiseCount); nDelay.setText(t.noiseDelay); nSize.setText(t.noiseSize)
                advToggle.set(true, notify = true)
            }
        }, lp(WC, WC, r = 8))
        tools.addView(Ui.text(ctx, "Paste config", 13f, p.accent, bold = true).apply {
            background = Ui.ripple(Ui.round(p.accent.alpha(0.12f), 12f), 12f); setPadding(dp(12), dp(9), dp(12), dp(9))
            setOnClickListener {
                val l = WgConfig.parseMany(clipboard())
                if (l.isEmpty()) { a.toast("The clipboard holds no wireguard:// link or .conf text"); return@setOnClickListener }
                val keepName = name.text.toString().trim()
                if (keepName.isNotEmpty()) l[0].name = keepName
                fill(l[0])
                if (l[0].hasJunk || l[0].isAmnezia) advToggle.set(true, notify = true)
            }
        })
        form.addView(HorizontalScrollView(ctx).apply { isHorizontalScrollBarEnabled = false; addView(tools) }, lp(MP, WC, t = 2))
        form.addView(adv)
        val err = Ui.text(ctx, "", 12.5f, p.red)
        form.addView(err, lp(MP, WC, t = 10))

        fun showPublic() {
            val k = priv.text.toString().trim()
            if (k.isEmpty()) { pubInfo.text = ""; return }
            if (!WgConfig.isKey(k)) { pubInfo.text = "✗ Not a WireGuard key (44 characters of base64)."; pubInfo.setTextColor(p.red); return }
            pubInfo.text = "Your public key (give it to the server's admin): " + runCatching { B64.encode(X25519.publicKey(WgConfig.key(k))) }.getOrDefault("?")
            pubInfo.setTextColor(p.dim)
        }
        a.watch(priv) { showPublic() }
        showPublic()

        fun list(et: EditText) = et.text.toString().split(',', ' ', ';', '\n', '\r', '\t').map { it.trim() }.filter { it.isNotEmpty() }.toMutableList()
        fun int(et: EditText, min: Int, max: Int): Int? {
            val t = et.text.toString().trim()
            if (t.isEmpty()) return 0
            val v = t.toIntOrNull()
            if (v == null || v < min || v > max) { et.error = "$min–$max"; et.requestFocus(); return null }
            return v
        }
        fun save(): Boolean {
            err.text = ""
            val c = WgConfig().apply {
                this.name = name.text.toString().trim(); this.endpoint = endpoint.text.toString().trim()
                privateKey = priv.text.toString().trim(); publicKey = peer.text.toString().trim(); presharedKey = psk.text.toString().trim()
                addresses = list(addr).map { x ->
                    if (x.contains('/')) x else WgConfig.literal(x)?.let { ip -> x + if (ip is java.net.Inet6Address) "/128" else "/32" } ?: x
                }.toMutableList()
                this.dns = list(dns); allowedIps = list(allowed).ifEmpty { mutableListOf("0.0.0.0/0", "::/0") }
                if (advOn) {
                    noiseMode = nMode.text.toString().trim(); noiseCount = nCount.text.toString().trim()
                    noiseSize = nSize.text.toString().trim(); noiseDelay = nDelay.text.toString().trim()
                }
            }
            c.mtu = int(mtu, 0, 9000) ?: return false
            c.keepalive = int(keep, 0, 65535) ?: return false
            if (advOn) {
                c.jc = int(jc, 0, 128) ?: return false; c.jmin = int(jmin, 0, 1280) ?: return false; c.jmax = int(jmax, 0, 1280) ?: return false
                c.s1 = int(s1, 0, 1280) ?: return false; c.s2 = int(s2, 0, 1280) ?: return false
                val hs = listOf(h1, h2, h3, h4).map { et ->
                    val t = et.text.toString().trim()
                    if (t.isEmpty()) 0L else t.toLongOrNull()?.takeIf { it in 0..4294967295L } ?: run { et.error = "0–4294967295"; et.requestFocus(); return false }
                }
                c.h1 = hs[0]; c.h2 = hs[1]; c.h3 = hs[2]; c.h4 = hs[3]
                val specs = ispec.text.toString().split('\n').map { it.trim() }.filter { it.isNotEmpty() }
                if (specs.size > 5) { ispec.error = "At most five lines (I1–I5)"; return false }
                specs.forEachIndexed { i, sp -> c.i[i] = sp.replace(Regex("^I[1-5]\\s*=\\s*", RegexOption.IGNORE_CASE), "") }
            }
            val r = reserved.text.toString().trim()
            if (r.isNotEmpty()) {
                val parts = r.split(',', ' ', '-').filter { it.isNotEmpty() }
                val bytes = parts.mapNotNull { it.toIntOrNull()?.takeIf { v -> v in 0..255 } }
                if (parts.size != 3 || bytes.size != 3) { reserved.error = "Three numbers 0–255, e.g. 12,34,56"; reserved.requestFocus(); return false }
                c.reserved = if (bytes.all { it == 0 }) null else ByteArray(3) { bytes[it].toByte() }
            }
            c.validate()?.let { err.text = "✗ $it"; return false }
            if (c.name.isEmpty()) c.name = WgConfig.defaultName(c)
            if (existing == null) {
                val errs = ArrayList<String>()
                val res = WgServers.add(listOf(c), errs, "Manual", prefs)
                if (res.added == 0) { err.text = if (res.dup > 0) "✗ This server is already in the list." else "✗ " + (errs.firstOrNull() ?: "Could not add"); return false }
                a.toast("${c.name} added")
            } else {
                WgServers.save(existing, c)
                a.toast(if (a.isLive(false, existing.id)) "Saved – reconnect to use the changes" else "Saved")
            }
            return true
        }

        outer.addView(sv, lp(MP, 0, 1f, t = 4))
        val btns = Ui.hbox(ctx).apply { gravity = Gravity.END }
        btns.addView(Ui.button(ctx, "Cancel", primary = false) { d.dismiss() })
        btns.addView(Ui.button(ctx, if (isNew) "Add server" else "Save", R.drawable.ic_check) { if (save()) d.dismiss() }, lp(WC, WC, l = 10))
        outer.addView(btns, lp(MP, WC, t = 14))
        d.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        d.setContentView(outer)
        d.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        d.window?.setWindowAnimations(R.style.DialogAnim)
        d.window?.setLayout((a.resources.displayMetrics.widthPixels * 0.94f).toInt().coerceAtMost(dp(600)), (a.resources.displayMetrics.heightPixels * 0.88f).toInt())
        d.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE or WindowManager.LayoutParams.SOFT_INPUT_STATE_HIDDEN)
        d.show()
    }

    // =================================================================== Discover › WireGuard

    private val fetched = ArrayList<WgConfig>()
    private val checked = HashSet<String>()
    /** dedupKey → handshake ms; -3 testing, -2 no reply. */
    private val probe = ConcurrentHashMap<String, Int>()
    /** v2.3.1: dedupKey → data check ms through the tunnel; -2 no data, -1 not checked. */
    private val dataMs = ConcurrentHashMap<String, Int>()
    private var bottom: View? = null
    private var rows: List<WgConfig> = emptyList()
    private var have: Set<String> = emptySet()
    private var fetching = false
    private var registering = false
    @Volatile private var testGen = 0
    private var testing = false
    private val adapter = RowAdapter()
    private var built = false

    private lateinit var etLicense: EditText
    private lateinit var etEndpoint: EditText
    private lateinit var genBtn: LinearLayout
    private lateinit var fetchBtn: LinearLayout
    private lateinit var warpInfo: TextView
    private lateinit var countLabel: TextView
    private lateinit var testChip: TextView
    private lateinit var addSelChip: TextView
    private lateinit var emptyView: TextView
    private var noise = true

    fun buildDiscover(): View {
        val root = Ui.vbox(ctx)
        val list = ListView(ctx).apply {
            divider = null; dividerHeight = 0; selector = ColorDrawable(Color.TRANSPARENT); cacheColorHint = Color.TRANSPARENT
            isVerticalScrollBarEnabled = false; clipToPadding = false; setPadding(0, 0, 0, dp(8)); itemsCanFocus = false
        }
        list.addHeaderView(header(), null, false)
        list.adapter = adapter
        list.setOnItemClickListener { _, _, pos, _ -> rows.getOrNull(pos - list.headerViewsCount)?.let { c -> if (!checked.remove(c.dedupKey)) checked += c.dedupKey; adapter.notifyDataSetChanged(); updateBar() } }
        list.setOnItemLongClickListener { _, v, pos, _ -> rows.getOrNull(pos - list.headerViewsCount)?.let { rowMenu(v, it) }; true }
        root.addView(list, lp(MP, 0, 1f))
        root.addView(bottomBar().also { bottom = it }, lp(MP, WC))
        built = true
        refreshDiscover()
        return root
    }

    private fun header(): View {
        val v = Ui.vbox(ctx).apply { setPadding(dp(16), 0, dp(16), dp(4)) }
        // ---- WARP
        val wc = a.section(v, "Cloudflare WARP – free", R.drawable.ic_bolt, p.orange)
        val body = Ui.vbox(ctx).apply { setPadding(dp(16), dp(12), dp(16), dp(14)) }
        etLicense = Ui.input(ctx, "WARP+ license key (optional)", "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
        body.addView(etLicense)
        etEndpoint = Ui.input(ctx, Warp.DEFAULT_ENDPOINT, Warp.DEFAULT_ENDPOINT, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        val port = Ui.text(ctx, "Port", 13f, p.accent, bold = true).apply {
            background = Ui.ripple(Ui.round(p.accent.alpha(0.12f), 12f), 12f); setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        port.setOnClickListener {
            val (h0, cur) = WgConfig.splitEndpoint(etEndpoint.text.toString())
            val h = h0.ifEmpty { WgConfig.splitEndpoint(Warp.DEFAULT_ENDPOINT).first }
            val m = PopupMenu(ctx, port)
            Warp.PORTS.forEachIndexed { i, pt -> m.menu.add(0, i, i, if (pt == cur) "$pt  ✓" else pt.toString()) }
            m.setOnMenuItemClickListener { mi -> etEndpoint.setText(WgConfig.joinEndpoint(h, Warp.PORTS[mi.itemId])); true }
            m.show()
        }
        val er = Ui.hbox(ctx); er.addView(etEndpoint, lp(0, WC, 1f, r = 8)); er.addView(port)
        body.addView(er, lp(MP, WC, t = 8))
        wc.addView(body)
        wc.addView(a.settingRow("Anti-filter noise", "Junk packets before each handshake – keep it on in Iran", Toggle(ctx, noise) { noise = it }))
        val br = Ui.hbox(ctx).apply { setPadding(dp(16), dp(2), dp(16), dp(4)) }
        genBtn = Ui.button(ctx, "Generate & add", R.drawable.ic_add) { generate() }
        br.addView(genBtn)
        br.addView(Ui.button(ctx, "Scan endpoints", R.drawable.ic_search, primary = false) { a.openScannerWg(null) }, lp(WC, WC, l = 8))
        wc.addView(HorizontalScrollView(ctx).apply { isHorizontalScrollBarEnabled = false; addView(br) })
        warpInfo = Ui.text(ctx, "A new free Cloudflare WARP account is created. The private key is made on this phone – Cloudflare only receives the public key. " +
            "When the handshake fails try port 500, 1701 or 4500, or scan for a working endpoint.", 12f, p.dim).apply { setLineSpacing(0f, 1.15f) }
        wc.addView(warpInfo, lp(MP, WC, l = 16, r = 16, t = 8, b = 14))

        // ---- public lists
        val lc = a.section(v, "Public WireGuard lists", R.drawable.ic_public, p.accent)
        lc.addView(Ui.text(ctx, "wireguard:// lists on GitHub (wg-config-fetcher): " + Warp.PUBLIC_SOURCES.joinToString(", ") { it.name } +
            ". They are updated often – test before adding.", 12.5f, p.dim), lp(MP, WC, l = 16, r = 16, t = 14))
        fetchBtn = Ui.button(ctx, "Fetch lists", R.drawable.ic_download) { fetch() }
        lc.addView(fetchBtn, lp(WC, WC, l = 16, t = 10, b = 14))
        emptyView = Ui.text(ctx, "No configs fetched yet – press Fetch lists.", 13f, p.faint).apply { gravity = Gravity.CENTER; setPadding(dp(16), dp(26), dp(16), dp(26)) }
        v.addView(emptyView)
        return v
    }

    private fun small(label: String, onClick: (View) -> Unit) = Ui.text(ctx, label, 13f, p.accent, bold = true).apply {
        background = Ui.ripple(Ui.round(p.accent.alpha(0.12f), 12f), 12f); setPadding(dp(14), dp(9), dp(14), dp(9))
        isClickable = true; setOnClickListener { onClick(it) }
    }

    private fun bottomBar(): View {
        val v = Ui.vbox(ctx).apply { setBackgroundColor(p.bg); setPadding(0, dp(6), 0, dp(8)) }
        v.addView(Ui.divider(ctx))
        countLabel = Ui.text(ctx, "", 12f, p.dim)
        v.addView(countLabel, lp(MP, WC, l = 16, r = 16, t = 6))
        val h = Ui.hbox(ctx).apply { setPadding(dp(12), dp(8), dp(12), 0) }
        addSelChip = small("Add selected") { addChosen(fetched.filter { it.dedupKey in checked }) }
        h.addView(addSelChip, lp(WC, WC, r = 8))
        h.addView(small("Add all") { addChosen(fetched.toList()) }, lp(WC, WC, r = 8))
        testChip = small("Test all") { test() }
        h.addView(testChip, lp(WC, WC, r = 8))
        h.addView(small("Select all") { fetched.forEach { checked += it.dedupKey }; adapter.notifyDataSetChanged(); updateBar() }, lp(WC, WC, r = 8))
        h.addView(small("Unselect all") { checked.clear(); adapter.notifyDataSetChanged(); updateBar() }, lp(WC, WC, r = 8))
        h.addView(small("Clear list") { testGen++; testing = false; fetched.clear(); checked.clear(); probe.clear(); dataMs.clear(); refreshDiscover() })
        v.addView(HorizontalScrollView(ctx).apply { isHorizontalScrollBarEnabled = false; addView(h) })
        return v
    }

    private fun addChosen(list: List<WgConfig>) {
        if (list.isEmpty()) { a.toast(if (fetched.isEmpty()) "Fetch the lists first" else "Select configs first (tap the rows)"); return }
        addConfigs(list.map { it.clone() }, ArrayList(), "Discover")
    }

    private fun setBtn(b: LinearLayout, label: String, enabled: Boolean) {
        for (i in 0 until b.childCount) (b.getChildAt(i) as? TextView)?.text = label
        b.isEnabled = enabled; b.alpha = if (enabled) 1f else 0.6f
    }

    private fun generate() {
        if (registering) return
        registering = true
        setBtn(genBtn, "Creating…", false)
        a.hideKeyboard()
        val license = etLicense.text.toString().trim().ifEmpty { null }
        val ep = etEndpoint.text.toString().trim().ifEmpty { null }
        val withNoise = noise
        val proxy = a.fetchProxy()
        VpnHub.i("WARP: registering a new free account…")
        Thread {
            val r = runCatching { Warp.register(license, ep, proxy) }
            a.runOnUiThread {
                r.onFailure { e ->
                    registering = false; setBtn(genBtn, "Generate & add", true)
                    VpnHub.e("WARP: ${e.message}"); a.toast("WARP: ${e.message}")
                }.onSuccess { (cfg, acct) ->
                    if (withNoise) Warp.applyDefaultNoise(cfg)
                    cfg.name = (if (acct.warpPlus) "WARP+ " else "WARP ") + cfg.endpoint
                    VpnHub.i("WARP: account ready (${if (acct.warpPlus) "WARP+" else "free"}), endpoint ${cfg.endpoint}")
                    if (addConfigs(listOf(cfg), ArrayList(), "WARP") == 0) { registering = false; setBtn(genBtn, "Generate & add", true); return@onSuccess }
                    warpInfo.text = "Added – checking the connection…"
                    // quick check (handshake + data) so the user knows right away whether this network lets WARP through
                    Thread {
                        val msg = try {
                            val e = WireGuardClient.resolveEndpoint(cfg) { h -> DohResolver.resolveOne(h, "wg") }
                            val (ms, data) = WireGuardClient.test(cfg, e, 6000, SocketProtector.NONE)
                            VpnHub.i("WARP: handshake with $e OK in $ms ms" + if (data > 0) ", data OK in $data ms" else if (data == -2) ", but no data came back" else "")
                            if (data == -2) "Added. The handshake works, but no data comes back on this network – try another port or scan for a working endpoint."
                            else "✓ Added. WARP works on this network (handshake $ms ms) – connect from Home › WireGuard."
                        } catch (e: Exception) {
                            VpnHub.w("WARP: no handshake reply from ${cfg.endpoint} – ${e.message}")
                            "Added, but the WARP server did not answer the handshake on this network. Try another port, keep the noise on, or scan for a working endpoint."
                        }
                        a.runOnUiThread { warpInfo.text = msg; registering = false; setBtn(genBtn, "Generate & add", true) }
                    }.apply { isDaemon = true }.start()
                }
            }
        }.apply { isDaemon = true }.start()
    }

    private fun fetch() {
        if (fetching) return
        fetching = true
        refreshDiscover()
        val proxy = a.fetchProxy()
        Thread {
            var ok = 0
            val errors = ArrayList<String>()
            for (src in Warp.PUBLIC_SOURCES) {
                try {
                    val list = Warp.fetchList(src.url, proxy)
                    a.runOnUiThread {
                        val keys = fetched.map { it.dedupKey }.toHashSet()
                        for (c in list) if (keys.add(c.dedupKey)) { fetched += c; ok++ }
                        refreshDiscover()
                    }
                    VpnHub.i("WireGuard lists: ${list.size} config(s) from ${src.name}")
                } catch (e: Exception) { errors += "${src.name}: ${e.message}"; VpnHub.w("WireGuard lists: ${src.name} failed – ${e.message}") }
            }
            a.runOnUiThread {
                fetching = false
                refreshDiscover()
                a.toast(if (ok > 0) "$ok WireGuard config(s) fetched" + (if (errors.isNotEmpty()) " (${errors.size} list(s) failed)" else "")
                    else if (errors.isEmpty()) "No new configs" else "No configs fetched: " + errors.joinToString("; "))
            }
        }.apply { isDaemon = true }.start()
    }

    private fun test() {
        if (testing) { testGen++; testing = false; probe.entries.removeAll { it.value == -3 }; refreshDiscover(); return }
        val targets = fetched.filter { checked.isEmpty() || it.dedupKey in checked }
        if (targets.isEmpty()) { a.toast("Nothing to test – fetch the lists first"); return }
        val gen = ++testGen
        testing = true
        targets.forEach { probe[it.dedupKey] = -3; dataMs.remove(it.dedupKey) }
        refreshDiscover()
        // handshake + data check through the tunnel: a handshake alone does not prove that traffic passes
        val pool = Executors.newFixedThreadPool(8) { r -> Thread(r, "wg-test").apply { isDaemon = true } }
        var left = targets.size
        for (c in targets) pool.execute {
            if (gen != testGen) return@execute
            val (ms, data) = try {
                val e = WireGuardClient.resolveEndpoint(c) { h -> DohResolver.resolveOne(h, "wg") }
                WireGuardClient.test(c, e, 5000, SocketProtector.NONE)
            } catch (_: Exception) { -2 to -1 }
            a.runOnUiThread {
                if (gen != testGen) return@runOnUiThread
                probe[c.dedupKey] = if (ms > 0) ms else if (ms == 0) 1 else -2
                dataMs[c.dedupKey] = data
                if (--left == 0) {
                    testing = false
                    val good = targets.count { (probe[it.dedupKey] ?: 0) > 0 }
                    val works = targets.count { (dataMs[it.dedupKey] ?: 0) > 0 }
                    VpnHub.i("WireGuard test: $good of ${targets.size} answered the handshake, $works pass data")
                    if (good > 0 && works == 0 && targets.any { dataMs[it.dedupKey] == -2 })
                        a.toast("The handshakes work but no data comes back – this network drops WireGuard traffic to these servers. Try the IP scanner (WireGuard mode).")
                    refreshDiscover()
                } else adapter.notifyDataSetChanged()
            }
        }
        pool.shutdown()
    }

    private fun rowMenu(anchor: View, c: WgConfig) {
        val m = PopupMenu(ctx, anchor)
        m.menu.add(0, 0, 0, "Add to my servers")
        m.menu.add(0, 1, 1, "Copy wireguard:// link")
        m.menu.add(0, 2, 2, "Show QR code")
        m.setOnMenuItemClickListener {
            when (it.itemId) { 0 -> addChosen(listOf(c)); 1 -> a.copy(c.toLink()); 2 -> qrDialog(c.name, c.toLink()) }
            true
        }
        m.show()
    }

    fun refreshDiscover() {
        if (!built) return
        setBtn(fetchBtn, if (fetching) "Fetching…" else "Fetch lists", !fetching)
        have = WgServers.keys()
        // working ones first (fastest), then handshake only, then the rest in list order
        rows = fetched.withIndex().sortedWith(compareBy(
            { val k = it.value.dedupKey; val d = dataMs[k] ?: -1; val h = probe[k] ?: 0; if (d > 0) 0 else if (h > 0 && d != -2) 1 else 2 },
            { (probe[it.value.dedupKey] ?: 0).let { v -> if (v > 0) v else Int.MAX_VALUE } }, { it.index })).map { it.value }
        checked.retainAll(fetched.map { it.dedupKey }.toSet())
        adapter.notifyDataSetChanged()
        emptyView.text = if (fetching) "Fetching…" else "No configs fetched yet – press Fetch lists."
        emptyView.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
        bottom?.visibility = if (fetched.isEmpty()) View.GONE else View.VISIBLE
        updateBar()
    }

    private fun updateBar() {
        if (!built) return
        val sel = fetched.count { it.dedupKey in checked }
        countLabel.text = if (fetched.isEmpty()) "Select configs to add or test them" else "${fetched.size} configs" + if (sel > 0) "  ·  $sel selected" else ""
        addSelChip.alpha = if (sel > 0) 1f else 0.5f
        testChip.text = if (testing) "Stop test" else if (sel > 0) "Test $sel" else "Test all"
    }

    private inner class RowAdapter : BaseAdapter() {
        override fun getCount() = rows.size
        override fun getItem(position: Int) = rows[position]
        override fun getItemId(position: Int) = position.toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val row = (convertView as? LinearLayout) ?: make()
            val c = rows[position]
            val sel = c.dedupKey in checked
            row.background = android.graphics.drawable.InsetDrawable(
                Ui.ripple(Ui.round(if (sel) p.accent.alpha(0.16f) else p.surface, 16f, if (sel) p.accent else p.stroke, 1f), 16f), dp(16), dp(4), dp(16), dp(4))
            val box = row.getChildAt(0) as ImageView
            box.setImageResource(if (sel) R.drawable.ic_check_circle else R.drawable.ic_check_circle)
            box.setColorFilter(if (sel) p.accent else p.faint); box.alpha = if (sel) 1f else 0.4f
            val col = row.getChildAt(1) as LinearLayout
            (col.getChildAt(0) as TextView).text = c.name.ifEmpty { WgConfig.defaultName(c) }
            val sub = listOf(c.endpoint, c.addresses.joinToString(", "), c.reserved?.let { r -> "reserved " + r.joinToString(",") { (it.toInt() and 0xff).toString() } } ?: "")
                .filter { it.isNotEmpty() }.joinToString("  ·  ")
            (col.getChildAt(1) as TextView).text = sub
            val tags = ArrayList<String>()
            if (c.dedupKey in have) tags += "✓ in list"
            if (c.publicKey.trim() == WgConfig.WARP_PUBLIC_KEY) tags += "WARP"
            if (c.hasJunk) tags += if (c.noiseMode.isNotEmpty()) "noise ${c.noiseMode}" else "noise"
            if (c.isAmnezia) tags += "AmneziaWG"
            (col.getChildAt(2) as TextView).text = tags.joinToString(" · ")
            val right = row.getChildAt(2) as TextView
            when (val v = probe[c.dedupKey]) {
                null -> right.text = ""
                -3 -> { right.text = "…"; right.setTextColor(p.orange) }
                -2 -> { right.text = "✗"; right.setTextColor(p.red) }
                else -> {
                    val d = dataMs[c.dedupKey] ?: -1
                    when {
                        d > 0 -> { right.text = "✓ $d ms"; right.setTextColor(p.green) }
                        d == -2 -> { right.text = "no data"; right.setTextColor(p.red) }
                        else -> { right.text = "$v ms"; right.setTextColor(if (v < 500) p.green else p.orange) }
                    }
                }
            }
            return row
        }

        private fun make(): LinearLayout {
            val row = Ui.hbox(ctx).apply { setPadding(dp(28), dp(14), dp(32), dp(14)) }
            row.addView(ImageView(ctx), LinearLayout.LayoutParams(dp(22), dp(22)))
            val col = Ui.vbox(ctx)
            col.addView(Ui.text(ctx, "", 14.5f, p.text, bold = true).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.END })
            col.addView(Ui.text(ctx, "", 12f, p.dim).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.MIDDLE }, lp(MP, WC, t = 3))
            col.addView(Ui.text(ctx, "", 11.5f, p.accent, bold = true).apply { maxLines = 1 }, lp(MP, WC, t = 3))
            row.addView(col, lp(0, WC, 1f, l = 12, r = 10))
            row.addView(Ui.text(ctx, "", 14f, p.text, bold = true))
            row.layoutParams = AbsListView.LayoutParams(MP, WC)
            return row
        }
    }
}
