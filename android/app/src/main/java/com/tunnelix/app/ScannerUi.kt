package com.tunnelix.app

import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.EditText
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.PopupMenu
import android.widget.ProgressBar
import android.widget.TextView
import com.tunnelix.app.Ui.MP
import com.tunnelix.app.Ui.WC
import com.tunnelix.app.Ui.dp
import com.tunnelix.app.Ui.lp
import com.tunnelix.core.V2Server
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * v2.3: the IP scanner page (own bottom-navigation item). One list view: the ranges / options cards are its header,
 * the results its rows (recycled), the action buttons a bar below it. Engine: [IpScanner].
 */
class ScannerPage(private val a: MainActivity, private val prefs: Prefs) {
    companion object {
        const val REQ_FILE = 17
        const val REQ_EXPORT = 18
        private val SORTS = listOf("Handshake" to 3, "Real delay" to 5, "TCP" to 2, "Speed" to 6, "Loss" to 4, "IP" to 0, "Port" to 1)
    }

    private val ctx: Context get() = a
    private val p get() = Ui.p
    private val S = ScanSettings(a)
    private var template: V2Server? = V2Store.get(S.templateId)
    private val selected = HashSet<String>()
    private var rows: List<ScanResult> = emptyList()
    private var onlyOk = true
    private var exportCsv = true

    private lateinit var etTargets: EditText
    private lateinit var etPorts: EditText
    private lateinit var etSni: EditText
    private lateinit var etHost: EditText
    private lateinit var targetsInfo: TextView
    private lateinit var status: TextView
    private lateinit var countInfo: TextView
    private lateinit var tplDesc: TextView
    private lateinit var startBtn: LinearLayout
    private lateinit var bar: ProgressBar
    private lateinit var optionsBlock: LinearLayout
    private lateinit var optArrow: TextView
    private lateinit var probeChip: LinearLayout
    private lateinit var delayToggle: Toggle
    private lateinit var sortRow: LinearLayout
    private lateinit var emptyView: TextView
    private val adapter = RowAdapter()
    private val listener: () -> Unit = { refresh() }
    private var built = false
    private var pendingPrefill: V2Server? = null
    // v2.3: WireGuard mode (WARP endpoint search by UDP handshake)
    private var wgMode = S.wgMode
    private lateinit var wgBox: LinearLayout
    private lateinit var wgDesc: TextView
    private lateinit var modeRow: LinearLayout
    private lateinit var subtitle: TextView
    private var cdnViews: List<View> = emptyList()

    // =================================================================== build

    fun build(): View {
        IpScanner.loadLast(a)
        val root = Ui.vbox(ctx)
        val list = ListView(ctx).apply {
            divider = null; dividerHeight = 0; selector = ColorDrawable(Color.TRANSPARENT)
            isVerticalScrollBarEnabled = false; clipToPadding = false; setPadding(0, 0, 0, dp(8))
            itemsCanFocus = false
        }
        list.addHeaderView(header(), null, false)
        list.adapter = adapter
        list.setOnItemClickListener { _, _, pos, _ -> rows.getOrNull(pos - list.headerViewsCount)?.let { toggle(it) } }
        list.setOnItemLongClickListener { _, v, pos, _ -> rows.getOrNull(pos - list.headerViewsCount)?.let { rowMenu(v, it) }; true }
        root.addView(list, lp(MP, 0, 1f))
        root.addView(actionBar(), lp(MP, WC))
        built = true
        applyMode(); updateTemplate(); updateTargetsInfo(); refresh()
        pendingPrefill?.let { pendingPrefill = null; useTemplate(it, prefill = true) }
        return root
    }

    /** Call when the page becomes visible / hidden (keeps the live updates off while another page shows). */
    fun onShow() { IpScanner.removeListener(listener); IpScanner.addListener(listener); if (built) { template = template?.let { V2Store.get(it.id) }; updateTemplate(); refresh() } }
    fun onHide() { IpScanner.removeListener(listener) }

    private fun header(): View {
        val v = Ui.vbox(ctx).apply { setPadding(dp(16), 0, dp(16), dp(4)) }
        val th = Ui.hbox(ctx)
        val tcol = Ui.vbox(ctx)
        tcol.addView(Ui.title(ctx, "IP scanner", 22f))
        subtitle = Ui.text(ctx, "", 12.5f, p.dim)
        tcol.addView(subtitle, lp(MP, WC, t = 2))
        th.addView(tcol, lp(0, WC, 1f, r = 10))
        startBtn = Ui.button(ctx, "Start", R.drawable.ic_search) { startStop() }
        th.addView(startBtn)
        v.addView(th, lp(MP, WC, t = 18, b = 2))
        modeRow = Ui.hbox(ctx).apply { setPadding(0, dp(12), 0, 0) }
        modeRow.addView(chip("CDN / V2Ray") { setMode(false) }, lp(WC, WC, r = 8))
        modeRow.addView(chip("WireGuard / WARP") { setMode(true) })
        v.addView(modeRow)

        // ---- ranges
        val rc = a.section(v, "Ranges to scan", R.drawable.ic_public, p.accent)
        val chips = Ui.hbox(ctx).apply { setPadding(dp(12), dp(12), dp(12), dp(4)) }
        for (pr in ScanPresets.ALL) chips.addView(chip(pr.name) { presetMenu(it, pr) }, lp(WC, WC, r = 8))
        chips.addView(chip("My lists") { listsMenu(it) }, lp(WC, WC, r = 8))
        rc.addView(HorizontalScrollView(ctx).apply { isHorizontalScrollBarEnabled = false; addView(chips) })
        etTargets = Ui.input(ctx, "104.16.0.0/13\n1.2.3.10-1.2.3.90\n1.2.3.4   2606:4700::/32   example.com", if (wgMode) S.wgTargets else S.targets,
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS, mono = true).apply {
            minLines = 4; maxLines = 9; gravity = Gravity.TOP or Gravity.START; isSingleLine = false; setHorizontallyScrolling(false)
        }
        rc.addView(etTargets, lp(MP, WC, l = 12, r = 12, t = 8))
        a.watch(etTargets) { if (wgMode) S.wgTargets = it else S.targets = it; targetsInfo.removeCallbacks(infoTask); targetsInfo.postDelayed(infoTask, 450) }
        targetsInfo = Ui.text(ctx, "", 12f, p.dim)
        rc.addView(targetsInfo, lp(MP, WC, l = 16, r = 16, t = 8))
        val src = Ui.hbox(ctx).apply { setPadding(dp(12), dp(10), dp(12), dp(14)) }
        src.addView(small("Paste") { paste() }, lp(WC, WC, r = 8))
        src.addView(small("File") { pickFile() }, lp(WC, WC, r = 8))
        src.addView(small("URL") { urlDialog() }, lp(WC, WC, r = 8))
        src.addView(small("Clear") { etTargets.setText("") }, lp(WC, WC, r = 8))
        rc.addView(HorizontalScrollView(ctx).apply { isHorizontalScrollBarEnabled = false; addView(src) })

        // ---- options (collapsible)
        val oc = a.section(v, "Options", R.drawable.ic_settings, p.accent2)
        optArrow = Ui.text(ctx, "▾", 16f, p.faint, bold = true)
        oc.addView(a.settingRow("Ports, SNI, limits, V2Ray stages", null, optArrow) { showOptions(optionsBlock.visibility != View.VISIBLE) })
        optionsBlock = Ui.vbox(ctx)
        oc.addView(optionsBlock)
        buildOptions(optionsBlock)

        // ---- progress + sort
        val pc = Ui.vbox(ctx).apply { setPadding(dp(4), dp(18), dp(4), dp(6)) }
        status = Ui.text(ctx, "", 13f, p.text, bold = true)
        pc.addView(status)
        bar = ProgressBar(ctx, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 1000; progressTintList = ColorStateList.valueOf(p.accent); progressBackgroundTintList = ColorStateList.valueOf(p.surface2); visibility = View.GONE
        }
        pc.addView(bar, lp(MP, dp(6), t = 8).apply { height = dp(6) })
        val fr = Ui.hbox(ctx)
        fr.addView(Ui.text(ctx, "Only working", 13f, p.dim), lp(0, WC, 1f))
        fr.addView(Toggle(ctx, onlyOk) { onlyOk = it; refresh() })
        pc.addView(fr, lp(MP, WC, t = 10))
        sortRow = Ui.hbox(ctx).apply { setPadding(0, dp(10), 0, dp(4)) }
        pc.addView(HorizontalScrollView(ctx).apply { isHorizontalScrollBarEnabled = false; addView(sortRow) })
        buildSortChips()
        v.addView(pc)
        emptyView = Ui.text(ctx, "No results yet – pick ranges, set the SNI and tap Start.", 13f, p.faint).apply { gravity = Gravity.CENTER; setPadding(dp(16), dp(28), dp(16), dp(28)) }
        v.addView(emptyView)
        return v
    }

    private val infoTask = Runnable { updateTargetsInfo() }

    private fun buildOptions(o: LinearLayout) {
        etPorts = Ui.input(ctx, "443, 2053, 8443, 80", if (wgMode) S.wgPorts else S.ports, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
        a.inputBlock(o, "Ports (comma separated, ranges like 2050-2060)", etPorts); a.watch(etPorts) { if (wgMode) S.wgPorts = it.trim() else S.ports = it.trim() }
        // v2.3: WireGuard mode – the config whose keys are used for the handshakes
        wgBox = Ui.vbox(ctx)
        val wr = Ui.vbox(ctx).apply { setPadding(dp(16), dp(6), dp(14), dp(10)) }
        wr.addView(Ui.text(ctx, "WireGuard config", 15f, p.text, bold = true))
        wgDesc = Ui.text(ctx, "", 12.5f, p.dim)
        wr.addView(wgDesc, lp(MP, WC, t = 3))
        val wb = Ui.hbox(ctx)
        wb.addView(small("Choose…") { chooseWg(it) }, lp(WC, WC, r = 8))
        wb.addView(small("WARP ranges & ports") { etTargets.setText(Warp.ENDPOINT_RANGES.filter { r -> !r.contains(':') }.joinToString("\n")); etPorts.setText(Warp.PORTS.take(12).joinToString(", ")) })
        wr.addView(wb, lp(MP, WC, t = 10))
        wgBox.addView(wr)
        wgBox.addView(Ui.divider(ctx))
        o.addView(wgBox)

        val cdnA = Ui.vbox(ctx); o.addView(cdnA)
        probeChip = a.valueChip(probeLabel(S.probe))
        cdnA.addView(a.settingRow("After the TCP connect", "Auto: HTTP on 80 / 8080 / 8880 / 2052 / 2082 / 2086 / 2095, TLS on the rest", probeChip) {
            val m = PopupMenu(ctx, probeChip)
            val keys = listOf("auto", "tls", "http", "tcp")
            keys.forEachIndexed { i, k -> m.menu.add(0, i, i, probeLabel(k)) }
            m.setOnMenuItemClickListener { S.probe = keys[it.itemId]; (probeChip.getChildAt(0) as TextView).text = probeLabel(S.probe); true }
            m.show()
        })
        cdnA.addView(Ui.divider(ctx))
        etSni = Ui.input(ctx, "your domain on the CDN", S.sni, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        a.inputBlock(cdnA, "SNI for the TLS handshake", etSni); a.watch(etSni) { S.sni = it.trim() }
        etHost = Ui.input(ctx, "empty = the SNI", S.hostHeader, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        a.inputBlock(cdnA, "Host header for HTTP", etHost); a.watch(etHost) { S.hostHeader = it.trim() }
        o.addView(numRow("Max IPs" to S.maxIps, "IPs per /24 (0 = all)" to S.perBlock) { i, n -> if (i == 0) S.maxIps = n.coerceIn(1, 20000) else S.perBlock = n.coerceIn(0, 256) })
        o.addView(numRow("At once (1–256)" to S.concurrency, "Timeout (ms)" to S.timeoutMs) { i, n -> if (i == 0) S.concurrency = n.coerceIn(1, 256) else S.timeoutMs = n.coerceIn(200, 20000) })
        o.addView(numRow("Retries (loss column)" to S.retries, null) { _, n -> S.retries = n.coerceIn(0, 5) })
        val cdnB = Ui.vbox(ctx); o.addView(cdnB)
        cdnB.addView(a.settingRow("Verify the certificate", "Keep only IPs whose certificate is valid for the SNI", Toggle(ctx, S.verifyCert) { S.verifyCert = it }))
        cdnB.addView(Ui.divider(ctx))
        // V2Ray stages
        val tr = Ui.vbox(ctx).apply { setPadding(dp(16), dp(13), dp(14), dp(6)) }
        tr.addView(Ui.text(ctx, "V2Ray config", 15f, p.text, bold = true))
        tplDesc = Ui.text(ctx, "", 12.5f, p.dim)
        tr.addView(tplDesc, lp(MP, WC, t = 3))
        val tb = Ui.hbox(ctx)
        tb.addView(small("Use the selected server") {
            val s = V2Store.selected()
            if (s == null) a.toast("There are no V2Ray servers yet") else useTemplate(s, prefill = false)
        }, lp(WC, WC, r = 8))
        tb.addView(small("None") { useTemplate(null, false) })
        tr.addView(tb, lp(MP, WC, t = 10, b = 4))
        cdnB.addView(tr)
        delayToggle = Toggle(ctx, S.realDelay) { S.realDelay = it }
        cdnB.addView(a.settingRow("Real delay through Xray", "Tests the best results with the config (address replaced by the IP, SNI / Host kept)", delayToggle))
        cdnB.addView(numRow("Real delay: best …" to S.realDelayTop, "Speed: best …" to S.speedTop) { i, n -> if (i == 0) S.realDelayTop = n.coerceIn(1, 1000) else S.speedTop = n.coerceIn(1, 20) })
        cdnB.addView(a.settingRow("Download speed", "Fastest results one at a time (≈10 s each)", Toggle(ctx, S.speed) { S.speed = it }))
        cdnViews = listOf(cdnA, cdnB)
        o.addView(Ui.text(ctx, "Disconnect first – while connected the scan runs through the tunnel. Lower “At once” if the network stalls.", 12f, p.faint)
            .apply { setLineSpacing(0f, 1.2f) }, lp(MP, WC, l = 16, r = 16, t = 4, b = 14))
    }

    private fun probeLabel(k: String) = when (k) { "tls" -> "TLS"; "http" -> "HTTP"; "tcp" -> "TCP only"; else -> "Auto" }

    private fun numRow(first: Pair<String, Int>, second: Pair<String, Int>?, save: (Int, Int) -> Unit): View {
        val r = Ui.hbox(ctx).apply { setPadding(dp(16), dp(4), dp(16), dp(12)) }
        listOfNotNull(first, second).forEachIndexed { i, (label, value) ->
            val et = Ui.input(ctx, value.toString(), value.toString(), InputType.TYPE_CLASS_NUMBER)
            a.watch(et) { it.toIntOrNull()?.let { n -> save(i, n) } }
            val c = Ui.vbox(ctx); c.addView(Ui.caption(ctx, label), lp(MP, WC, b = 6)); c.addView(et)
            r.addView(c, lp(0, WC, 1f, l = if (i == 1) 6 else 0, r = if (i == 0 && second != null) 6 else 0))
        }
        return r
    }

    private fun showOptions(on: Boolean) { Anim.show(optionsBlock, on); optArrow.text = if (on) "▾" else "▸" }

    private fun chip(label: String, onClick: (View) -> Unit) = Ui.text(ctx, label, 13f, p.text, bold = true).apply {
        background = Ui.ripple(Ui.round(p.surface2, 12f, p.stroke, 1f), 12f); setPadding(dp(14), dp(9), dp(14), dp(9))
        isClickable = true; setOnClickListener { onClick(it) }
    }

    private fun buildSortChips() {
        sortRow.removeAllViews()
        for ((label0, col) in SORTS) {
            if (wgMode && col == 2) continue            // WireGuard: no TCP stage
            val label = if (wgMode && col == 5) "Data" else label0
            val sel = S.sortColumn == col
            val t = Ui.text(ctx, label + if (sel) (if (S.sortDesc) "  ↓" else "  ↑") else "", 12.5f, if (sel) Color.WHITE else p.text, bold = true).apply {
                background = if (sel) Ui.gradient(p.accent, p.accent2, 12f, android.graphics.drawable.GradientDrawable.Orientation.LEFT_RIGHT) else Ui.ripple(Ui.round(p.surface2, 12f), 12f)
                setPadding(dp(12), dp(7), dp(12), dp(7))
                setOnClickListener {
                    if (S.sortColumn == col) S.sortDesc = !S.sortDesc else { S.sortColumn = col; S.sortDesc = col == 6 }
                    buildSortChips(); refresh()
                }
            }
            sortRow.addView(t, lp(WC, WC, r = 8))
        }
    }

    // =================================================================== targets

    private fun presetMenu(anchor: View, pr: ScanPreset) {
        val m = PopupMenu(ctx, anchor)
        m.menu.add(0, 0, 0, "Replace the list with ${pr.name}")
        m.menu.add(0, 1, 1, "Add ${pr.name} to the list")
        m.menu.add(0, 2, 2, "Update from the official list")
        if (S.presetCache(pr.name).isNotEmpty()) m.menu.add(0, 3, 3, "Back to the built-in ranges")
        m.setOnMenuItemClickListener {
            when (it.itemId) {
                0 -> setTargets(ScanPresets.text(pr, S), true)
                1 -> setTargets(ScanPresets.text(pr, S), false)
                2 -> updatePreset(pr)
                3 -> { S.setPresetCache(pr.name, null); a.toast("${pr.name}: built-in ranges") }
            }
            true
        }
        m.show()
        a.toast(pr.hint)
    }

    private fun updatePreset(pr: ScanPreset) {
        a.toast("Downloading the ${pr.name} list…")
        Thread {
            val r = runCatching { ScanPresets.fetch(pr.url, prefs) }
            a.runOnUiThread {
                r.onSuccess { S.setPresetCache(pr.name, it); a.toast("${pr.name}: ${it.lines().size} ranges saved – used from now on") }
                    .onFailure { a.toast("${pr.name}: could not download (${it.message}) – the built-in ranges stay in use") }
            }
        }.apply { isDaemon = true }.start()
    }

    private fun listsMenu(anchor: View) {
        val lists = S.lists()
        val m = PopupMenu(ctx, anchor)
        lists.forEachIndexed { i, l -> m.menu.add(0, i, i, "Load “${l.first}”") }
        m.menu.add(1, 1000, 1000, "Save the current ranges as a list…")
        lists.forEachIndexed { i, l -> m.menu.add(2, 2000 + i, 2000 + i, "Delete “${l.first}”") }
        m.setOnMenuItemClickListener {
            when {
                it.itemId < 1000 -> setTargets(lists[it.itemId].second, true)
                it.itemId == 1000 -> saveListDialog()
                else -> { val l = lists[it.itemId - 2000]; a.confirm("Delete the list “${l.first}”?", "Delete") { S.deleteList(l.first) } }
            }
            true
        }
        m.show()
    }

    private fun saveListDialog() {
        val text = etTargets.text.toString().trim()
        if (text.isEmpty()) { a.toast("The list is empty"); return }
        prompt("Save list", "Name", "") { name -> if (name.isNotBlank()) { S.saveList(name.trim(), text); a.toast("List “${name.trim()}” saved") } }
    }

    private fun prompt(title: String, hint: String, value: String, onOk: (String) -> Unit) {
        val et = Ui.input(ctx, hint, value, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        val box = Ui.vbox(ctx).apply { setPadding(dp(20), dp(8), dp(20), 0); addView(et) }
        AlertDialog.Builder(ctx, if (p.dark) android.R.style.Theme_Material_Dialog_Alert else android.R.style.Theme_Material_Light_Dialog_Alert)
            .setTitle(title).setView(box).setPositiveButton("OK") { _, _ -> onOk(et.text.toString()) }.setNegativeButton("Cancel", null).show()
    }

    private fun setTargets(text: String, replace: Boolean) {
        val cur = etTargets.text.toString().trimEnd()
        etTargets.setText(if (replace || cur.isEmpty()) text.trim() else cur + "\n" + text.trim())
    }

    private fun paste() {
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
        addFound(cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(ctx)?.toString().orEmpty(), "the clipboard")
    }

    private fun pickFile() {
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
        try { a.startActivityForResult(i, REQ_FILE) } catch (_: Exception) { a.toast("No file picker available – paste the list instead") }
    }

    private fun urlDialog() = prompt("Load from a URL", "https://… (text or JSON list of IPs / CIDRs)", "https://") { url ->
        val u = url.trim()
        if (u.length < 10) return@prompt
        a.toast("Downloading…")
        Thread {
            val r = runCatching { ScanPresets.fetch(u, prefs) }
            a.runOnUiThread { r.onSuccess { addFound(it, "the URL") }.onFailure { a.toast("Could not load the list: ${it.message}") } }
        }.apply { isDaemon = true }.start()
    }

    /** Plain entries as they are, otherwise every IP / CIDR found in the text. */
    private fun addFound(text: String, from: String) {
        if (text.isBlank()) { a.toast("Nothing found in $from"); return }
        val pr = ScanTargets.parse(text)
        val use = if (pr.bad.isEmpty() && pr.ranges.size + pr.hosts.size > 0) text.trim() else ScanTargets.extract(text).joinToString("\n")
        if (use.isEmpty()) { a.toast("No IPs or ranges found in $from"); return }
        setTargets(use, false)
        a.toast("Added from $from")
    }

    private fun updateTargetsInfo() {
        val pr = ScanTargets.parse(etTargets.text.toString())
        if (pr.ranges.size + pr.hosts.size + pr.bad.size == 0) { targetsInfo.text = "Pick a preset or enter ranges"; return }
        val n = ScanTargets.countAll(pr.ranges)
        val parts = arrayListOf("${pr.ranges.size} entr${if (pr.ranges.size == 1) "y" else "ies"}", if (n == Long.MAX_VALUE) "≫ 10¹⁸ addresses" else "%,d addresses".format(n))
        if (pr.hosts.isNotEmpty()) parts += "${pr.hosts.size} name(s)"
        if (pr.bad.isNotEmpty()) parts += "${pr.bad.size} invalid: ${pr.bad.take(3).joinToString(" ")}"
        targetsInfo.text = parts.joinToString(" · ")
        targetsInfo.setTextColor(if (pr.bad.isNotEmpty()) p.orange else p.dim)
    }

    // =================================================================== template

    /** From a V2Ray server's menu ([prefill] = SNI, Host and port filled in) or the options. */
    fun useTemplate(s: V2Server?, prefill: Boolean) {
        if (s != null && prefill && wgMode) setMode(false)
        template = s
        S.templateId = s?.id ?: ""
        if (s != null && prefill && !built) pendingPrefill = s
        if (s != null && prefill && built) {
            val host = s.host.removePrefix("[").removeSuffix("]")
            val named = host.isNotEmpty() && !DohResolver.isLiteral(host)
            val hh = s.hostHeader.split(',')[0].trim()
            val sni = s.sni.ifEmpty { hh }.ifEmpty { if (named) host else "" }
            etSni.setText(sni)
            etHost.setText(hh.ifEmpty { if (named) host else sni })
            etPorts.setText(s.port.toString())
            S.probe = when { s.security == "tls" || s.security == "reality" -> "tls"; s.network in setOf("ws", "httpupgrade", "xhttp") -> "http"; else -> "auto" }
            (probeChip.getChildAt(0) as TextView).text = probeLabel(S.probe)
            S.realDelay = true; delayToggle.set(true)
            showOptions(true)
            if (etTargets.text.isBlank()) a.toast("Now pick the ranges to scan (for example a CDN preset) and tap Start")
            if (s.security == "reality") a.toast("REALITY config: the scan only helps when the server's address is behind the scanned network")
        }
        if (built) updateTemplate()
    }

    private fun updateTemplate() {
        if (template != null && V2Store.get(template!!.id) == null) template = null
        tplDesc.text = template?.let { "${it.name} · ${it.protocolLabel} · ${it.transportLabel} · ${it.address}" }
            ?: "None – only TCP and handshake. Open the scanner from a V2Ray server's menu, or use the selected server, for the real-delay stage."
    }

    // =================================================================== run

    private fun startStop() {
        if (IpScanner.running) { IpScanner.stop(); setStart("Stopping…"); return }
        a.hideKeyboard()
        val pr = ScanTargets.parse(etTargets.text.toString())
        if (pr.ranges.size + pr.hosts.size == 0) { a.toast("Enter IPs, ranges or CIDRs first – or pick a preset"); return }
        if (wgMode) {
            val cfg = wgEntry()?.let { Store.wgConfig(it.id) }
            if (cfg == null) { a.toast("Add a WireGuard config first – Discover › WG › Generate (free WARP)"); return }
            if (ScanSettings.parsePorts(S.wgPorts).isEmpty()) { a.toast("Enter at least one port"); showOptions(true); return }
            if (a.sessionLive()) a.toast("Connected: the scan runs through the tunnel. Disconnect for results that match your own network")
            selected.clear()
            IpScanner.start(a, prefs, S, etTargets.text.toString(), null, cfg)
            showOptions(false); refresh()
            return
        }
        if (S.portList().isEmpty()) { a.toast("Enter at least one port"); showOptions(true); return }
        val tls = S.probe == "tls" || (S.probe == "auto" && S.portList().any { it !in IpScanner.HTTP_PORTS })
        if (tls && S.sni.isBlank()) a.toast("Tip: without an SNI most CDN edges refuse the TLS handshake – enter your domain as SNI")
        if (a.sessionLive()) a.toast("Connected: the scan runs through the tunnel. Disconnect for results that match your own network")
        template = template?.let { V2Store.get(it.id) }
        selected.clear()
        IpScanner.start(a, prefs, S, etTargets.text.toString(), if (S.realDelay || S.speed) template else null)
        showOptions(false)
        refresh()
    }

    private fun setStart(label: String) {
        (startBtn.getChildAt(startBtn.childCount - 1) as TextView).text = label
    }

    private fun refresh() {
        if (!built) return
        if (IpScanner.running) {
            setStart("Stop")
            startBtn.background = Ui.ripple(Ui.round(p.red, 14f), 14f, Color.WHITE.alpha(0.25f))
            val eta = IpScanner.etaMs()
            status.text = "${IpScanner.stage} · ${IpScanner.doneCount} / ${IpScanner.totalCount} · ${IpScanner.aliveCount} answered" +
                if (eta > 0) " · about ${Fmt.duration(eta)} left" else ""
            bar.visibility = View.VISIBLE
            bar.isIndeterminate = IpScanner.totalCount == 0
            if (IpScanner.totalCount > 0) bar.progress = (IpScanner.doneCount * 1000L / IpScanner.totalCount).toInt()
        } else {
            setStart("Start")
            startBtn.background = Ui.ripple(Ui.gradient(p.accent, p.accent2, 14f, android.graphics.drawable.GradientDrawable.Orientation.LEFT_RIGHT), 14f, Color.WHITE.alpha(0.25f))
            status.text = if (IpScanner.summary.isNotEmpty()) (if (IpScanner.finishedAt > 0) a.ago(IpScanner.finishedAt) + " · " else "") + IpScanner.summary else "Ready"
            bar.visibility = View.GONE
        }
        val all = IpScanner.snapshot()
        val view = if (onlyOk) all.filter { it.handshake && it.delayMs != -2 } else all
        rows = IpScanner.sort(view, S.sortColumn, S.sortDesc).take(3000)
        selected.retainAll(all.map { it.endpoint }.toSet())
        adapter.notifyDataSetChanged()
        emptyView.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
        updateCount(all.size)
    }

    private fun updateCount(total: Int = IpScanner.snapshot().size) {
        countInfo.text = when {
            selected.isNotEmpty() -> "${selected.size} selected of ${rows.size}"
            rows.size == total -> "${rows.size} result(s) · tap to select, hold for more"
            else -> "${rows.size} of $total shown"
        }
    }

    private fun toggle(r: ScanResult) {
        if (!selected.remove(r.endpoint)) selected += r.endpoint
        adapter.notifyDataSetChanged(); updateCount()
    }

    private fun rowMenu(anchor: View, r: ScanResult) {
        val m = PopupMenu(ctx, anchor)
        m.menu.add(0, 0, 0, "Copy IP"); m.menu.add(0, 1, 1, "Copy IP:port")
        val can = if (r.probe == "WireGuard") wgEntry() != null else template != null
        m.menu.add(0, 2, 2, "Create a server with this IP").isEnabled = can
        m.menu.add(0, 3, 3, "Use as the config's address").isEnabled = can
        m.setOnMenuItemClickListener {
            when (it.itemId) { 0 -> a.copy(r.ip); 1 -> a.copy(r.endpoint); 2 -> createServers(listOf(r)); 3 -> replaceAddress(r) }
            true
        }
        m.show()
    }

    // =================================================================== actions

    private fun actionBar(): View {
        val v = Ui.vbox(ctx).apply { setBackgroundColor(p.bg); setPadding(0, dp(6), 0, dp(8)) }
        v.addView(Ui.divider(ctx))
        countInfo = Ui.text(ctx, "", 12f, p.dim)
        v.addView(countInfo, lp(MP, WC, l = 16, r = 16, t = 6))
        val h = Ui.hbox(ctx).apply { setPadding(dp(12), dp(8), dp(12), 0) }
        h.addView(small("Select all") { rows.forEach { selected += it.endpoint }; adapter.notifyDataSetChanged(); updateCount() }, lp(WC, WC, r = 8))
        h.addView(small("Unselect") { selected.clear(); adapter.notifyDataSetChanged(); updateCount() }, lp(WC, WC, r = 8))
        h.addView(small("Copy") { copyMenu(it) }, lp(WC, WC, r = 8))
        h.addView(small("Export") { exportMenu(it) }, lp(WC, WC, r = 8))
        h.addView(small("Create servers") { createServers(chosen()) }, lp(WC, WC, r = 8))
        h.addView(small("Use as address") { val c = chosen(); if (c.size != 1) a.toast("Select exactly one result") else replaceAddress(c[0]) }, lp(WC, WC, r = 8))
        h.addView(small("Clear") { if (!IpScanner.running) a.confirm("Clear the scan results?", "Clear") { selected.clear(); IpScanner.clear(a) } })
        v.addView(HorizontalScrollView(ctx).apply { isHorizontalScrollBarEnabled = false; addView(h) })
        return v
    }

    private fun small(label: String, onClick: (View) -> Unit) = Ui.text(ctx, label, 13f, p.accent, bold = true).apply {
        background = Ui.ripple(Ui.round(p.accent.alpha(0.12f), 12f), 12f); setPadding(dp(14), dp(9), dp(14), dp(9))
        isClickable = true; setOnClickListener { onClick(it) }
    }

    private fun chosen() = rows.filter { it.endpoint in selected }
    private fun chosenOrShown() = chosen().ifEmpty { rows }

    private fun copyMenu(anchor: View) {
        val what = if (selected.isNotEmpty()) "selected" else "shown"
        val m = PopupMenu(ctx, anchor)
        m.menu.add(0, 0, 0, "IPs ($what)"); m.menu.add(0, 1, 1, "IP:port ($what)"); m.menu.add(0, 2, 2, "Table as CSV ($what)")
        m.setOnMenuItemClickListener {
            val l = chosenOrShown()
            if (l.isEmpty()) a.toast("Nothing to copy") else a.copy(when (it.itemId) {
                0 -> l.map { r -> r.ip }.distinct().joinToString("\n")
                1 -> l.joinToString("\n") { r -> r.endpoint }
                else -> IpScanner.toCsv(l)
            })
            true
        }
        m.show()
    }

    private fun exportMenu(anchor: View) {
        val m = PopupMenu(ctx, anchor)
        m.menu.add(0, 0, 0, "Save as CSV"); m.menu.add(0, 1, 1, "Save as TXT (IP:port)"); m.menu.add(0, 2, 2, "Share as CSV")
        m.setOnMenuItemClickListener {
            if (chosenOrShown().isEmpty()) { a.toast("Nothing to export"); return@setOnMenuItemClickListener true }
            when (it.itemId) {
                0, 1 -> {
                    exportCsv = it.itemId == 0
                    val name = "tunnelix-scan-" + SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(Date()) + if (exportCsv) ".csv" else ".txt"
                    val i = Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                        .setType(if (exportCsv) "text/csv" else "text/plain").putExtra(Intent.EXTRA_TITLE, name)
                    try { a.startActivityForResult(i, REQ_EXPORT) } catch (_: Exception) { a.toast("No file picker available") }
                }
                else -> {
                    val i = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, IpScanner.toCsv(chosenOrShown()))
                    try { a.startActivity(Intent.createChooser(i, "Share scan results")) } catch (_: Exception) { a.toast("Nothing to share with") }
                }
            }
            true
        }
        m.show()
    }

    /** MainActivity forwards its activity results; true when the request was the scanner's. */
    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode != REQ_FILE && requestCode != REQ_EXPORT) return false
        val uri = data?.data
        if (resultCode != Activity.RESULT_OK || uri == null) return true
        try {
            if (requestCode == REQ_FILE) {
                val text = a.contentResolver.openInputStream(uri)?.use { ins -> ins.bufferedReader().readText() }.orEmpty().take(4_000_000)
                addFound(text, "the file")
            } else {
                val l = chosenOrShown()
                a.contentResolver.openOutputStream(uri)?.use { it.write((if (exportCsv) IpScanner.toCsv(l) else IpScanner.toTxt(l)).toByteArray()) }
                a.toast("Saved ${l.size} result(s)")
            }
        } catch (e: Exception) { a.toast((if (requestCode == REQ_FILE) "Could not read the file: " else "Save failed: ") + e.message) }
        return true
    }

    private fun createServers(list: List<ScanResult>) {
        if (list.firstOrNull()?.probe == "WireGuard") { createWg(list); return }
        val tpl = template?.let { V2Store.get(it.id) } ?: template
        if (tpl == null) { a.toast("Choose a V2Ray config first (Options → Use the selected server, or open the scanner from a server's menu)"); return }
        if (list.isEmpty()) { a.toast("Select results first (tap the rows)"); return }
        val fresh = list.map { r ->
            IpScanner.retarget(tpl, r.ip, r.port, asNew = true).apply {
                if (r.delayMs > 0) { delayMs = r.delayMs; testedAt = System.currentTimeMillis() }
                if (r.kbps > 0) dlKbps = r.kbps
            }
        }
        val added = V2Store.appendServers(fresh)       // at the end – the order of the list never changes
        val dup = fresh.size - added
        a.toast(if (added == 0) "These servers are already in the list" else "Added $added server(s) at the end of the V2Ray list" + if (dup > 0) " ($dup already there)" else "")
        VpnHub.i("Scanner: created $added server(s) from ${tpl.name}")
    }

    private fun replaceAddress(r: ScanResult) {
        if (r.probe == "WireGuard") { replaceWg(r); return }
        val stored = template?.let { V2Store.get(it.id) }
        if (stored == null) { a.toast("Choose a V2Ray config first"); template = null; updateTemplate(); return }
        val c = IpScanner.retarget(stored, r.ip, r.port, asNew = false)
        val keep = if (c.security == "tls") c.sni else c.hostHeader
        a.confirm("Change the address of “${stored.name}” from ${stored.address} to ${c.address}?" + if (keep.isNotEmpty()) "\n\nSNI / Host stay “$keep”." else "", "Change") {
            c.pingMs = -1; c.dlKbps = if (r.kbps > 0) r.kbps else -1
            c.delayMs = if (r.delayMs > 0) r.delayMs else -1; c.testedAt = if (r.delayMs > 0) System.currentTimeMillis() else 0L
            V2Store.update(c)
            V2Store.lookupCountry(c.id)
            template = c; updateTemplate()
            a.toast("${c.name} now uses ${c.address}" + if (a.isLive(true, c.id)) " – reconnect to use it" else "")
        }
    }

    // =================================================================== v2.3: WireGuard mode

    /** From a WireGuard server's menu or Discover › WG: WARP endpoint search with that config's keys. */
    fun useWg(s: ServerEntry?) {
        if (s != null) S.wgServerId = s.id
        else if (wgEntry() == null) prefs.selectedFor(PROTO_WG)?.let { S.wgServerId = it.id }
        if (!wgMode) setMode(true) else if (built) applyMode()
        if (wgEntry() == null) a.toast("Add a WireGuard config first – Discover › WG › Generate (free WARP)")
        else if (built) showOptions(true)
    }

    private fun wgEntry(): ServerEntry? = Store.get(S.wgServerId)?.takeIf { it.protocol == PROTO_WG }
        ?: prefs.selectedFor(PROTO_WG)?.also { S.wgServerId = it.id }

    private fun setMode(wg: Boolean) {
        if (IpScanner.running) { a.toast("Stop the scan first"); return }
        if (wgMode == wg) return
        wgMode = wg; S.wgMode = wg
        if (!built) return
        etTargets.setText(if (wg) S.wgTargets else S.targets)
        etPorts.setText(if (wg) S.wgPorts else S.ports)
        applyMode()
    }

    private fun applyMode() {
        if (!built && !::wgBox.isInitialized) return
        if (::sortRow.isInitialized) buildSortChips()
        for (i in 0 until modeRow.childCount) {
            val sel = (i == 1) == wgMode
            (modeRow.getChildAt(i) as TextView).apply {
                background = if (sel) Ui.gradient(p.accent, p.accent2, 12f, android.graphics.drawable.GradientDrawable.Orientation.LEFT_RIGHT) else Ui.ripple(Ui.round(p.surface2, 12f, p.stroke, 1f), 12f)
                setTextColor(if (sel) Color.WHITE else p.text)
            }
        }
        subtitle.text = if (wgMode) "WARP / WireGuard endpoints that answer a real handshake and pass data on your network"
            else "Working IPs in CDN or any ranges – TCP, TLS / HTTP, real delay, speed"
        wgBox.visibility = if (wgMode) View.VISIBLE else View.GONE
        cdnViews.forEach { it.visibility = if (wgMode) View.GONE else View.VISIBLE }
        val e = wgEntry()
        wgDesc.text = e?.let { "${it.name} · ${it.shownAddress} – its keys, reserved bytes and noise are used for every endpoint" }
            ?: "None – get a free WARP config on Discover › WG first."
        emptyView.text = if (wgMode) "No results yet – the WARP ranges and ports are filled in; tap Start." else "No results yet – pick ranges, set the SNI and tap Start."
        updateTargetsInfo()
    }

    private fun chooseWg(anchor: View) {
        val list = Store.of(PROTO_WG)
        if (list.isEmpty()) { a.toast("There are no WireGuard servers yet – Discover › WG › Generate"); return }
        val m = PopupMenu(ctx, anchor)
        list.take(200).forEachIndexed { i, s -> m.menu.add(0, i, i, s.name) }
        m.setOnMenuItemClickListener { S.wgServerId = list[it.itemId].id; applyMode(); true }
        m.show()
    }

    private fun createWg(list: List<ScanResult>) {
        val e = wgEntry(); val base = e?.let { Store.wgConfig(it.id) }
        if (e == null || base == null) { a.toast("Choose a WireGuard config first"); return }
        if (base.name.isEmpty()) base.name = e.name
        val errs = ArrayList<String>()
        val r = WgServers.add(list.map { IpScanner.wgFor(base, it) }, errs, "Scanner", prefs)     // at the end – the order never changes
        a.toast(if (r.added == 0) "These servers are already in the list" else "Added ${r.added} WireGuard server(s) at the end of the WG list" + if (r.dup > 0) " (${r.dup} already there)" else "")
        VpnHub.i("Scanner: created ${r.added} WireGuard server(s) from ${e.name}")
    }

    private fun replaceWg(r: ScanResult) {
        val e = wgEntry(); val base = e?.let { Store.wgConfig(it.id) }
        if (e == null || base == null) { a.toast("Choose a WireGuard config first"); return }
        a.confirm("Change the endpoint of “${e.name}” from ${base.endpoint} to ${r.endpoint}?", "Change") {
            val c = base.clone(); c.endpoint = r.endpoint; if (c.name.isEmpty()) c.name = e.name
            WgServers.save(e, c)
            applyMode()
            a.toast("${e.name} now uses ${r.endpoint}" + if (a.isLive(false, e.id)) " – reconnect to use it" else "")
        }
    }

    // =================================================================== rows

    private inner class RowAdapter : BaseAdapter() {
        override fun getCount() = rows.size
        override fun getItem(position: Int) = rows[position]
        override fun getItemId(position: Int) = position.toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val row = (convertView as? LinearLayout) ?: make()
            val r = rows[position]
            val sel = r.endpoint in selected
            row.background = android.graphics.drawable.InsetDrawable(
                Ui.ripple(Ui.round(if (sel) p.accent.alpha(0.16f) else p.surface, 16f, if (sel) p.accent else p.stroke, 1f), 16f), dp(16), dp(4), dp(16), dp(4))
            val left = row.getChildAt(0) as LinearLayout
            (left.getChildAt(0) as TextView).text = r.endpoint
            val parts = ArrayList<String>()
            if (r.probe == "WireGuard") {
                parts += "handshake ${ms(r.tlsMs)}"
                if (r.delayMs > 0) parts += "data ✓" else if (r.delayMs == -2) parts += "no data – handshake only"
            } else parts += "TCP ${ms(r.tcpMs)}"
            if (r.probe != "TCP" && r.probe != "WireGuard") parts += (if (r.probe.startsWith("HTTP")) r.probe else "TLS") + " " + ms(r.tlsMs)
            if (r.loss > 0) parts += "loss ${r.loss}%"
            if (r.kbps > 0) parts += SpeedTest.format(r.kbps)
            if (r.tlsMs == -2 && r.note.isNotEmpty()) parts += r.note
            (left.getChildAt(1) as TextView).text = parts.joinToString(" · ")
            val right = row.getChildAt(1) as TextView
            when {
                r.delayMs > 0 -> { right.text = "${r.delayMs} ms"; right.setTextColor(if (r.delayMs < 800) p.green else p.orange) }
                r.delayMs == -2 -> { right.text = "✗"; right.setTextColor(p.red) }
                r.tlsMs >= 0 -> { right.text = "${r.tlsMs} ms"; right.setTextColor(p.dim) }
                r.tlsMs == -2 -> { right.text = "✗"; right.setTextColor(p.red) }
                else -> { right.text = "${r.tcpMs} ms"; right.setTextColor(p.dim) }
            }
            return row
        }

        private fun ms(v: Int) = if (v >= 0) "$v ms" else if (v == -2) "✗" else "–"

        private fun make(): LinearLayout {
            // list rows can't have margins: the card is an inset background (16 dp sides, 4 dp between cards)
            val row = Ui.hbox(ctx).apply { setPadding(dp(32), dp(16), dp(32), dp(16)) }
            val left = Ui.vbox(ctx)
            left.addView(Ui.text(ctx, "", 14.5f, p.text, bold = true, mono = true).apply { maxLines = 1 })
            left.addView(Ui.text(ctx, "", 12f, p.dim).apply { maxLines = 2 }, lp(MP, WC, t = 4))
            row.addView(left, lp(0, WC, 1f, r = 10))
            row.addView(Ui.text(ctx, "", 15f, p.text, bold = true))
            row.layoutParams = android.widget.AbsListView.LayoutParams(MP, WC)
            return row
        }
    }
}
