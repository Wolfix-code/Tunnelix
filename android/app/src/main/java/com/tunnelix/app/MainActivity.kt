package com.tunnelix.app

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.app.Dialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.text.Editable
import android.text.InputType
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.TextUtils
import android.text.TextWatcher
import android.text.style.ForegroundColorSpan
import android.util.Base64
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.AbsListView
import android.widget.BaseAdapter
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.PopupMenu
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import com.tunnelix.core.AddressParser
import com.tunnelix.core.AuthMethod
import com.tunnelix.core.SslVersion
import com.tunnelix.core.VpnGateFetcher
import com.tunnelix.core.VpnGateServer
import java.net.InetSocketAddress
import java.net.Proxy
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import com.tunnelix.app.Ui.MP
import com.tunnelix.app.Ui.WC
import com.tunnelix.app.Ui.dp
import com.tunnelix.app.Ui.lp

class MainActivity : Activity(), VpnHub.Listener {

    companion object {
        const val REQ_VPN = 10; const val REQ_SAVE_LOG = 11; const val REQ_NOTIF = 12; const val REQ_OVPN = 13; const val REQ_SAVE_REQ = 14; const val REQ_QR_SCAN = 15; const val REQ_QR_IMAGE = 16
        /** v1.5: Home / Discover tabs. */
        val TABS = listOf(PROTO_SSTP, PROTO_L2TP, PROTO_OVPN, "v2", PROTO_WG)
        val TAB_LABELS = listOf("SSTP" to R.drawable.ic_vpn_key, "L2TP" to R.drawable.ic_lock, "OpenVPN" to R.drawable.ic_router, "V2Ray" to R.drawable.ic_flash_on, "WG" to R.drawable.ic_swap)
        private const val MAX_LOG_LINES_SHOWN = 1500
    }

    private lateinit var prefs: Prefs
    private val p get() = Ui.p
    private var pendingConnectId: String? = null
    private var page = 0
    private var darkApplied = false

    private lateinit var content: FrameLayout
    private val pages = arrayOfNulls<View>(5)    // Home, Discover, Settings, Status, v2.3: IP scanner (last)
    private val navViews = ArrayList<Triple<LinearLayout, ImageView, TextView>>()
    private lateinit var headerDot: View
    private lateinit var headerState: TextView

    // home
    private lateinit var power: PowerButton
    private lateinit var heroState: TextView
    private lateinit var heroHint: TextView
    private lateinit var heroFlag: ImageView
    private lateinit var heroServer: TextView
    private lateinit var heroAddress: TextView
    private lateinit var heroTimer: TextView
    private lateinit var dlRate: TextView; private lateinit var dlTotal: TextView
    private lateinit var ulRate: TextView; private lateinit var ulTotal: TextView
    private lateinit var serverCount: TextView
    private lateinit var testBanner: LinearLayout
    private lateinit var testBannerText: TextView
    private lateinit var emptyCard: View
    private val serverAdapter = ServerAdapter()

    // discover
    private lateinit var etUrl: android.widget.EditText
    private lateinit var fetchBtn: LinearLayout
    private lateinit var fetchStatus: TextView
    private lateinit var fetchCount: TextView
    private lateinit var fetchBar: LinearLayout
    private lateinit var addSelectedLabel: TextView
    private lateinit var addSelBtn: View
    private lateinit var addAllBtn: View
    private val chips = ArrayList<TextView>()
    private var fetched: List<VpnGateServer> = emptyList()      // filtered + sorted view
    /** v1.5: raw fetch result per Discover tab (sstp / l2tp / ovpn). */
    private val fetchedBy = HashMap<String, List<VpnGateServer>>()
    private var fetchedAll: List<VpnGateServer>
        get() = fetchedBy[discProto] ?: emptyList()
        set(v) { fetchedBy[discProto] = v }
    private val discProto get() = prefs.discoverTab.takeIf { it == PROTO_L2TP || it == PROTO_OVPN } ?: PROTO_SSTP
    /** v1.5: "Check active" results: key -> text shown as a badge, colour. */
    private val probeResults = java.util.concurrent.ConcurrentHashMap<String, Pair<String, Boolean>>()
    private val probing: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()
    private lateinit var discSubtitle: TextView
    private lateinit var discRows: List<View>      // SSTP-only rows (only 443)
    private lateinit var discIpRow: View
    private lateinit var selectRow: View
    private lateinit var unselectBtn: TextView
    private val fetchSelected = HashSet<String>()
    private val fetchAdapter = FetchAdapter()
    @Volatile private var fetching = false

    // logs
    private lateinit var logText: TextView
    private lateinit var logScroll: ScrollView
    private lateinit var statusGrid: LinearLayout
    private lateinit var statusBig: TextView
    private lateinit var statusDot: View
    private lateinit var statusSub: TextView
    private lateinit var lifeDl: TextView
    private lateinit var lifeUl: TextView
    private lateinit var lifeSince: TextView
    private var autoScroll = true
    private var logLinesShown = 0

    private val storeListener: () -> Unit = { refreshServers(); if (page == 1 && prefs.discoverTab == PROTO_WG) wg.refreshDiscover() }
    private val testListener: () -> Unit = { refreshServers(); updateTestBanner() }
    // v1.4: V2Ray
    private lateinit var v2: V2Pages
    /** v2.3: WireGuard screens and the IP scanner page. */
    private lateinit var wg: WgPages
    private lateinit var scanner: ScannerPage
    private lateinit var wgDiscover: View
    private var pendingKind = "sstp"
    private val v2StoreListener: () -> Unit = { if (pages[0] != null) { v2.refresh(); updateHero() }; v2.refreshSubs() }
    private val v2TestListener: () -> Unit = { if (pages[0] != null) v2.refresh(); updateTestBanner() }
    private lateinit var homeSeg: LinearLayout
    private lateinit var sstpHeader: View
    private lateinit var serversTitle: TextView
    private lateinit var classicFilter: android.widget.EditText
    private lateinit var emptyTitle: TextView
    private lateinit var emptyText: TextView
    private lateinit var homeList: ListView
    private lateinit var discoverSeg: LinearLayout
    private lateinit var sstpDiscover: View
    private lateinit var v2Discover: View
    private lateinit var reqPane: View

    // =================================================================== lifecycle

    override fun onCreate(savedInstanceState: Bundle?) {
        prefs = Prefs(this)
        Store.init(this)
        V2Store.init(this)
        v2 = V2Pages(this, prefs)
        wg = WgPages(this, prefs)
        scanner = ScannerPage(this, prefs)
        darkApplied = isDarkWanted()
        setTheme(if (darkApplied) R.style.AppTheme_Dark else R.style.AppTheme_Light)
        super.onCreate(savedInstanceState)
        Ui.p = if (darkApplied) Palette.DARK else Palette.LIGHT
        Ui.density = resources.displayMetrics.density
        setupWindow()
        page = savedInstanceState?.getInt("page") ?: 0
        logsTab = savedInstanceState?.getInt("logsTab") ?: 0
        pendingConnectId = savedInstanceState?.getString("pending")
        pendingKind = savedInstanceState?.getString("pendingKind") ?: "sstp"
        setContentView(buildRoot())
        autoUpdateLists()
        if (savedInstanceState == null) content.postDelayed({ checkForUpdate(manual = false) }, 2500)
        showPage(page, false)
        Anim.revealAfterThemeChange(this)
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIF)
    }

    private fun isDarkWanted() = when (prefs.theme) {
        "dark" -> true
        "light" -> false
        else -> (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
    }

    @Suppress("DEPRECATION")
    private fun setupWindow() {
        window.statusBarColor = p.bg
        window.navigationBarColor = p.surface
        var flags = 0
        if (!p.dark && Build.VERSION.SDK_INT >= 23) flags = flags or View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
        if (!p.dark && Build.VERSION.SDK_INT >= 26) flags = flags or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
        window.decorView.systemUiVisibility = flags
        window.setBackgroundDrawable(ColorDrawable(p.bg))
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        if (isDarkWanted() != darkApplied) { Anim.captureForThemeChange(this); recreate() }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt("page", page)
        outState.putInt("logsTab", logsTab)
        pendingConnectId?.let { outState.putString("pending", it) }
        outState.putString("pendingKind", pendingKind)
    }

    override fun onResume() {
        super.onResume()
        VpnHub.addListener(this)
        Store.addListener(storeListener)
        Tester.addListener(testListener)
        V2Store.addListener(v2StoreListener)
        V2Tester.addListener(v2TestListener)
        onState(); onStats(); refreshServers(); updateTestBanner()
        reloadLog()
        autoUpdateLists()
    }

    private var lastAutoCheck = 0L

    /** Auto-update (Settings → Auto-update, hours): V2Ray subscriptions and the mirror list, when they are due. */
    private fun autoUpdateLists(force: Boolean = false) {
        val now = System.currentTimeMillis()
        if (!force && now - lastAutoCheck < 60_000) return
        lastAutoCheck = now
        V2Store.autoUpdate(prefs)
        val hours = prefs.v2SubHours
        if (hours > 0 && now - prefs.mirrorsUpdated > hours * 3600_000L) {
            prefs.mirrorsUpdated = now   // also when it fails: try again after the next interval, not on every resume
            val sites = listOf(prefs.fetchUrl.ifBlank { "https://www.vpngate.net/en/" }) + prefs.mirrors().map { it.url }.take(6) + VpnGateFetcher.SEED_MIRRORS
            Thread({ refreshMirrors(sites.distinct()) }, "mirrors").apply { isDaemon = true; start() }
        }
    }

    override fun onPause() {
        VpnHub.removeListener(this)
        Store.removeListener(storeListener)
        Tester.removeListener(testListener)
        V2Store.removeListener(v2StoreListener)
        V2Tester.removeListener(v2TestListener)
        super.onPause()
    }

    // =================================================================== root / navigation

    private fun buildRoot(): View {
        val root = Ui.vbox(this)
        root.setBackgroundColor(p.bg)
        root.fitsSystemWindows = true

        // header
        val header = Ui.hbox(this).apply { setPadding(dp(20), dp(14), dp(14), dp(10)) }
        // v1.5.1: the real launcher icon (same as on the home screen) instead of a drawn tile
        val logo = ImageView(this).apply {
            setImageResource(R.mipmap.ic_launcher); scaleType = ImageView.ScaleType.FIT_CENTER
            outlineProvider = object : android.view.ViewOutlineProvider() {
                override fun getOutline(view: View, outline: android.graphics.Outline) { outline.setRoundRect(0, 0, view.width, view.height, dp(12).toFloat()) }
            }
            clipToOutline = true
        }
        header.addView(logo, LinearLayout.LayoutParams(dp(44), dp(44)))
        val titles = Ui.vbox(this)
        titles.addView(Ui.text(this, getString(R.string.app_name), 20f, p.text, bold = true))
        titles.addView(Ui.text(this, "Developed by Wolfix", 11.5f, p.faint).apply {
            setOnClickListener { openUrl(Updater.AUTHOR_URL) }; background = Ui.ripple(null, 6f)
        }, lp(WC, WC, t = 0))
        val sub = Ui.hbox(this)
        headerDot = View(this).apply { background = Ui.round(p.faint, 4f) }
        sub.addView(headerDot, lp(dp(8), dp(8), r = 6).apply { width = dp(8); height = dp(8) })
        headerState = Ui.text(this, "Disconnected", 12.5f, p.dim)
        sub.addView(headerState)
        titles.addView(sub, lp(WC, WC, t = 4))
        header.addView(titles, lp(0, WC, 1f, l = 12))
        val themeIcon = when (prefs.theme) { "dark" -> R.drawable.ic_dark_mode; "light" -> R.drawable.ic_light_mode; else -> R.drawable.ic_brightness_auto }
        header.addView(Anim.pressable(Ui.iconButton(this, themeIcon, p.text) { cycleTheme() }, 0.88f))
        root.addView(header, lp(MP, WC))

        content = FrameLayout(this)
        root.addView(content, lp(MP, 0, 1f))

        // bottom navigation
        val nav = Ui.hbox(this).apply {
            setBackgroundColor(p.surface)
            setPadding(dp(8), dp(8), dp(8), dp(10))
            elevation = Ui.dpf(8f)
        }
        val items = listOf("Home" to R.drawable.ic_home, "Discover" to R.drawable.ic_public, "Settings" to R.drawable.ic_settings, "Status" to R.drawable.ic_description, "Scanner" to R.drawable.ic_search)
        items.forEachIndexed { i, (label, ic) ->
            val col = Ui.vbox(this).apply { gravity = Gravity.CENTER_HORIZONTAL; isClickable = true; setOnClickListener { if (page != i) showPage(i, true) } }
            val pill = FrameLayout(this)
            val iv = Ui.icon(this, ic, p.dim, 22)
            pill.addView(iv, FrameLayout.LayoutParams(dp(22), dp(22), Gravity.CENTER))
            col.addView(pill, LinearLayout.LayoutParams(dp(60), dp(32)).apply { gravity = Gravity.CENTER_HORIZONTAL })
            val tv = Ui.text(this, label, 12f, p.dim, bold = true).apply { gravity = Gravity.CENTER }
            col.addView(tv, lp(WC, WC, t = 4).apply { gravity = Gravity.CENTER_HORIZONTAL })
            nav.addView(col, lp(0, WC, 1f))
            navViews += Triple(col, iv, tv)
            pill.tag = "pill"
        }
        root.addView(Ui.divider(this))
        root.addView(nav, lp(MP, WC))
        return root
    }

    private fun showPage(i: Int, animate: Boolean) {
        val prev = page
        page = i
        if (pages[i] == null) {
            pages[i] = when (i) { 0 -> buildHome(); 1 -> buildDiscover(); 2 -> buildSettings(); 3 -> buildLogs(); else -> scanner.build() }
            pages[i]!!.visibility = View.GONE
            content.addView(pages[i], FrameLayout.LayoutParams(MP, MP))
            if (i == 3) reloadLog()
            if (i == 0) { onState(); onStats(); refreshServers() }
        }
        val from = pages.getOrNull(prev)?.takeIf { prev != i && it.visibility == View.VISIBLE }
        pages.forEachIndexed { idx, v -> if (v != null && idx != i && v !== from) Anim.hideNow(v) }
        if (animate) Anim.switchPage(from, pages[i]!!, i > prev) else { from?.visibility = View.GONE; pages[i]!!.visibility = View.VISIBLE }
        navViews.forEachIndexed { idx, (col, iv, tv) ->
            val sel = idx == i
            val pill = col.getChildAt(0)
            if (sel) {
                pill.background = Ui.round(p.accent.alpha(if (p.dark) 0.22f else 0.14f), 16f)
                if (animate && !Anim.off) { pill.scaleX = 0.55f; pill.alpha = 0.4f; pill.animate().scaleX(1f).alpha(1f).setDuration(320).setInterpolator(Anim.EMPHASIZED).start()
                    iv.animate().translationY(-Ui.dpf(1.5f)).setDuration(160).withEndAction { iv.animate().translationY(0f).setDuration(220).start() }.start() }
            } else pill.background = null
            iv.setColorFilter(if (sel) p.accent else p.dim)
            if (animate) Anim.textColor(tv, if (sel) p.text else p.dim) else tv.setTextColor(if (sel) p.text else p.dim)
        }
        if (i == 3) { updateStatusCard(); if (logsTab == 1) scrollLogToEnd() }
        if (i == 4) scanner.onShow() else if (prev == 4) scanner.onHide()
    }

    // ---------- v2.3: IP scanner / WireGuard entry points

    /** From a V2Ray server's menu: scanner with SNI, Host and port of [s] filled in. */
    internal fun openScanner(s: com.tunnelix.core.V2Server?) {
        scanner.useTemplate(s, prefill = s != null)
        showPage(4, true)
    }

    /** WireGuard mode of the scanner (WARP endpoint search) – [s] null = the selected / first WireGuard config. */
    internal fun openScannerWg(s: ServerEntry?) {
        showPage(4, true)
        scanner.useWg(s)
    }

    internal fun addWgText(text: String, source: String) {
        if (wg.addText(text, source) > 0 && pages[0] != null && prefs.homeTab == "v2") toast("WireGuard configs are on Home › WG")
    }

    private fun cycleTheme() {
        prefs.theme = when (prefs.theme) { "system" -> "dark"; "dark" -> "light"; else -> "system" }
        toast(when (prefs.theme) { "dark" -> "Dark theme"; "light" -> "Light theme"; else -> "Theme follows the system" })
        Anim.captureForThemeChange(this)
        recreate()
    }

    // =================================================================== HOME

    private fun buildHome(): View {
        val list = ListView(this).apply {
            divider = null; dividerHeight = 0
            selector = ColorDrawable(Color.TRANSPARENT)
            cacheColorHint = Color.TRANSPARENT
            isVerticalScrollBarEnabled = false
            clipToPadding = false
            setPadding(0, 0, 0, dp(16))
        }
        val header = Ui.vbox(this).apply { setPadding(dp(16), dp(6), dp(16), 0) }

        // ---------- hero card
        val hero = Ui.card(this, 14)
        Anim.smoothLayout(hero)
        val top = Ui.hbox(this)
        heroState = Ui.text(this, "Disconnected", 20f, p.text, bold = true)
        top.addView(heroState, lp(0, WC, 1f))
        heroTimer = Ui.text(this, "", 13f, p.green, bold = true, mono = true).apply {
            background = Ui.round(p.green.alpha(0.14f), 10f); setPadding(dp(10), dp(5), dp(10), dp(5)); visibility = View.GONE
        }
        top.addView(heroTimer)
        hero.addView(top)

        val srvRow = Ui.hbox(this)
        heroFlag = Ui.flag(this, "", 27, 18)
        srvRow.addView(heroFlag)
        val srvCol = Ui.vbox(this)
        heroServer = Ui.text(this, "", 14f, p.text, bold = true).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.END }
        heroAddress = Ui.text(this, "", 12f, p.dim).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.MIDDLE }
        srvCol.addView(heroServer); srvCol.addView(heroAddress, lp(MP, WC, t = 3))
        srvRow.addView(srvCol, lp(0, WC, 1f, l = 10))
        hero.addView(srvRow, lp(MP, WC, t = 8))

        // v1.5: compact card – smaller power button and tighter spacing
        power = PowerButton(this).apply { setOnClickListener { toggleConnect() } }
        hero.addView(power, LinearLayout.LayoutParams(dp(148), dp(148)).apply { gravity = Gravity.CENTER_HORIZONTAL; topMargin = dp(2) })
        heroHint = Ui.text(this, "Tap to connect", 12f, p.dim).apply { gravity = Gravity.CENTER }
        hero.addView(heroHint, lp(MP, WC, t = 0, b = 10))

        val stats = Ui.hbox(this)
        fun tile(label: String, ic: Int, color: Int): Pair<TextView, TextView> {
            val t = Ui.vbox(this, 10).apply { background = Ui.round(p.surface2, 14f) }
            val h = Ui.hbox(this)
            val circle = FrameLayout(this).apply { background = Ui.round(color.alpha(0.18f), 14f) }
            circle.addView(Ui.icon(this, ic, color, 16), FrameLayout.LayoutParams(dp(16), dp(16), Gravity.CENTER))
            h.addView(circle, LinearLayout.LayoutParams(dp(24), dp(24)))
            h.addView(Ui.text(this, label, 12f, p.dim, bold = true), lp(WC, WC, l = 7))
            t.addView(h)
            val rate = Ui.text(this, "0 B/s", 16f, p.text, bold = true).apply { maxLines = 1 }
            val tot = Ui.text(this, "Total 0 B", 11.5f, p.dim)
            t.addView(rate, lp(MP, WC, t = 6)); t.addView(tot, lp(MP, WC, t = 2))
            stats.addView(t, lp(0, WC, 1f, l = if (label == "Upload") 6 else 0, r = if (label == "Download") 6 else 0))
            return rate to tot
        }
        tile("Download", R.drawable.ic_arrow_downward, p.green).let { dlRate = it.first; dlTotal = it.second }
        tile("Upload", R.drawable.ic_arrow_upward, p.accent).let { ulRate = it.first; ulTotal = it.second }
        hero.addView(stats)
        header.addView(hero, lp(MP, WC))

        // ---------- test progress banner
        testBanner = Ui.hbox(this).apply {
            background = Ui.round(p.accent.alpha(0.14f), 16f); setPadding(dp(14), dp(10), dp(8), dp(10)); visibility = View.GONE
        }
        testBanner.addView(ProgressBar(this).apply { isIndeterminate = true; indeterminateTintList = ColorStateList.valueOf(p.accent) }, LinearLayout.LayoutParams(dp(20), dp(20)))
        testBannerText = Ui.text(this, "", 13.5f, p.text, bold = true)
        testBanner.addView(testBannerText, lp(0, WC, 1f, l = 10))
        testBanner.addView(Ui.text(this, "Cancel", 13.5f, p.accent, bold = true).apply {
            setPadding(dp(10), dp(6), dp(10), dp(6)); background = Ui.ripple(null, 10f); setOnClickListener { Tester.cancel(); V2Tester.cancel() }
        })
        header.addView(testBanner, lp(MP, WC, t = 12))

        // ---------- v1.4: SSTP | V2Ray (separate server lists)
        homeSeg = segmented(TAB_LABELS, TABS.indexOf(prefs.homeTab).coerceAtLeast(0)) { i -> setHomeTab(TABS[i]) }
        header.addView(homeSeg, lp(MP, WC, t = 14))

        // ---------- servers header
        val sstpBox = Ui.vbox(this)
        val sh = Ui.hbox(this)
        serversTitle = Ui.title(this, "Servers", 19f)
        sh.addView(serversTitle)
        serverCount = Ui.text(this, "0", 12f, p.accent, bold = true).apply {
            background = Ui.round(p.accent.alpha(0.15f), 9f); setPadding(dp(8), dp(3), dp(8), dp(3))
        }
        sh.addView(serverCount, lp(WC, WC, l = 8))
        sh.addView(View(this), lp(0, 1, 1f))
        sh.addView(Anim.pressable(Ui.iconButton(this, R.drawable.ic_bolt, p.orange, sizeDp = 40) { v -> testMenu(v) }, 0.88f))
        sh.addView(Ui.space(this, 0), lp(dp(8), 1).apply { width = dp(8) })
        sh.addView(Anim.pressable(Ui.iconButton(this, R.drawable.ic_sort, p.text, sizeDp = 40) { v -> sortMenu(v) }, 0.88f))
        sh.addView(Ui.space(this, 0), lp(dp(8), 1).apply { width = dp(8) })
        sh.addView(Ui.space(this, 0), lp(dp(8), 1).apply { width = dp(8) })
        sh.addView(Anim.pressable(Ui.iconButton(this, R.drawable.ic_more_vert, p.text, sizeDp = 40) { v -> bulkMenu(v) }, 0.88f))
        sh.addView(Ui.space(this, 0), lp(dp(8), 1).apply { width = dp(8) })
        sh.addView(Anim.pressable(Ui.iconButton(this, R.drawable.ic_add, Color.WHITE, p.accent, 40) { v -> addServer(v) }, 0.88f))
        sstpBox.addView(sh, lp(MP, WC, t = 14, b = 8))
        // v1.5: filter (used by "Delete shown")
        classicFilter = Ui.input(this, "Filter by name, country or address…", "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
        watch(classicFilter) { refreshServers() }
        sstpBox.addView(classicFilter, lp(MP, WC, b = 8))

        // ---------- empty state
        emptyCard = Ui.card(this, 22).apply {
            gravity = Gravity.CENTER_HORIZONTAL
            addView(Ui.icon(context, R.drawable.ic_dns, p.faint, 40))
            emptyTitle = Ui.text(context, "No servers yet", 16f, p.text, bold = true)
            addView(emptyTitle, lp(WC, WC, t = 10))
            emptyText = Ui.text(context, "", 13f, p.dim).apply { gravity = Gravity.CENTER }
            addView(emptyText, lp(MP, WC, t = 6))
            val row = Ui.hbox(context).apply { gravity = Gravity.CENTER }
            row.addView(Ui.button(context, "Add server", R.drawable.ic_add) { addServer(null) })
            row.addView(Ui.button(context, "Discover", R.drawable.ic_public, primary = false) { openDiscover(prefs.classicProto) }, lp(WC, WC, l = 10))
            addView(row, lp(MP, WC, t = 16))
        }
        sstpBox.addView(emptyCard, lp(MP, WC, b = 8))
        header.addView(sstpBox)
        sstpHeader = sstpBox
        header.addView(v2.buildHomeHeader())

        list.addHeaderView(header, null, false)
        homeList = list
        applyHomeTab()
        return list
    }

    // ---------- v1.4: SSTP | V2Ray tab

    private fun setHomeTab(tab: String) {
        if (prefs.homeTab == tab) return
        prefs.homeTab = tab
        styleSegmented(homeSeg, TABS.indexOf(tab).coerceAtLeast(0)); slideSegment(homeSeg, TABS.indexOf(tab).coerceAtLeast(0))
        applyHomeTab()
        updateHero(); updateTestBanner()
    }

    private fun applyHomeTab() {
        val isV2 = prefs.homeTab == "v2"
        sstpHeader.visibility = if (isV2) View.GONE else View.VISIBLE
        v2.homeHeader.visibility = if (isV2) View.VISIBLE else View.GONE
        if (!isV2) {
            val pr = prefs.classicProto
            serversTitle.text = "Servers"
            emptyTitle.text = "No ${protoLabel(pr)} servers yet"
            emptyText.text = when (pr) {
                PROTO_L2TP -> "Add a server or pick one on Discover."
                PROTO_OVPN -> "Import a .ovpn file or pick one on Discover."
                PROTO_WG -> "Import a .conf file, paste wireguard:// links or get a free WARP config on Discover."
                else -> "Add host:port or fetch servers on Discover."
            }
            seenServers.clear()
        }
        homeList.adapter = if (isV2) v2.adapter else serverAdapter
        if (isV2) v2.refresh() else refreshServers()
    }

    internal fun openHome(tab: String) {
        showPage(0, true)
        if (prefs.homeTab != tab) setHomeTab(tab)
    }

    internal fun openDiscover(tab: String) {
        showPage(1, true)
        if (::discoverSeg.isInitialized) setDiscoverTab(tab)
    }

    private fun refreshServers() {
        if (pages[0] == null) return
        val all = Store.of(prefs.classicProto)
        val q = classicFilter.text.toString().trim().lowercase()
        val shown = if (q.isEmpty()) all else all.filter { s ->
            s.name.lowercase().contains(q) || s.host.lowercase().contains(q) || s.country.lowercase().contains(q) ||
                s.countryCode.lowercase() == q || s.shownAddress.lowercase().contains(q)
        }
        serverAdapter.items = shown
        serverAdapter.notifyDataSetChanged()
        serverCount.text = if (shown.size == all.size) all.size.toString() else "${shown.size} / ${all.size}"
        classicFilter.visibility = if (all.size > 5 || q.isNotEmpty()) View.VISIBLE else View.GONE
        Anim.show(emptyCard, all.isEmpty())
        updateHero()
    }

    /** v1.5: ⋮ menu of a classic list – bulk delete like the Windows app. Never deletes the connected server. */
    private fun bulkMenu(anchor: View) {
        val pr = prefs.classicProto
        val all = Store.of(pr)
        val shown = serverAdapter.items
        val activeId = if (VpnHub.state != VpnState.DISCONNECTED && VpnHub.kind != "v2") VpnHub.serverId else ""
        val marked = all.filter { it.status != LastStatus.OK }
        val failed = all.filter { it.status == LastStatus.FAILED }
        val m = PopupMenu(this, anchor)
        m.menu.add(0, 0, 0, "Delete marked – ✗ and untested (${marked.size})")
        m.menu.add(0, 1, 1, "Delete failed ✗ (${failed.size})")
        m.menu.add(0, 2, 2, "Delete shown (${shown.size})").isEnabled = shown.size != all.size || classicFilter.text.isNotEmpty()
        m.menu.add(0, 3, 3, "Delete all ${protoLabel(pr)} servers (${all.size})")
        m.menu.add(0, 4, 4, "Clear test results")
        m.setOnMenuItemClickListener {
            when (it.itemId) {
                0 -> bulkDelete(marked, "marked (✗ and untested)", activeId)
                1 -> bulkDelete(failed, "failed", activeId)
                2 -> bulkDelete(shown, "shown", activeId)
                3 -> bulkDelete(all, "all ${protoLabel(pr)}", activeId)
                4 -> { Store.clearAllStatus(pr); toast("Test results cleared") }
            }
            true
        }
        m.show()
    }

    private fun bulkDelete(list: List<ServerEntry>, what: String, activeId: String) {
        val del = list.filter { it.id != activeId }
        val skipped = list.size - del.size
        if (del.isEmpty()) { toast(if (skipped > 0) "The connected server is never deleted" else "Nothing to delete"); return }
        val run = {
            Store.remove(del.map { it.id })
            VpnHub.i("Deleted ${del.size} $what server(s)" + if (skipped > 0) " (connected server kept)" else "")
            toast("Deleted ${del.size} server(s)" + if (skipped > 0) " · connected server kept" else "")
        }
        if (del.size == 1) run() else confirm("Delete ${del.size} $what servers? Their saved files are removed from the device." +
            (if (skipped > 0) "\n\nThe connected server is kept." else ""), "Delete") { run() }
    }

    /** v1.5: "+" of a classic list. */
    private fun addServer(anchor: View?) {
        when (prefs.classicProto) {
            PROTO_WG -> wg.addMenu(anchor)
            PROTO_L2TP -> l2tpDialog(null)
            PROTO_OVPN -> {
                if (anchor == null) { ovpnPickFile(); return }
                val m = PopupMenu(this, anchor)
                m.menu.add(0, 0, 0, "Import .ovpn file…")
                m.menu.add(0, 1, 1, "Paste profile text…")
                m.menu.add(0, 2, 2, "VPN Gate (Discover)…")
                m.setOnMenuItemClickListener { when (it.itemId) { 0 -> ovpnPickFile(); 1 -> ovpnDialog(null, ""); else -> openDiscover(PROTO_OVPN) }; true }
                m.show()
            }
            else -> serverDialog(null)
        }
    }

    private fun updateTestBanner() {
        if (pages[0] == null) return
        val v2Busy = V2Tester.isBusy
        val busy = Tester.total.get() > 0 && Tester.done.get() < Tester.total.get()
        Anim.show(testBanner, busy || v2Busy)
        if (v2Busy) testBannerText.text = "${when (V2Tester.kind) { "ping" -> "Ping"; "delay" -> "Real delay"; "speed" -> "Download speed test"; else -> "Smart test" }}… ${V2Tester.done.get()}/${V2Tester.total.get()}  ·  ✓ ${V2Tester.ok.get()}"
        else if (busy) testBannerText.text = "${if (Tester.speedRun) "Download speed test" else "Testing servers"}… ${Tester.done.get()}/${Tester.total.get()}  ·  ✓ ${Tester.ok.get()}"
    }

    private fun updateHero() {
        if (pages[0] == null) return
        val st = VpnHub.state
        val active = st != VpnState.DISCONNECTED
        val showV2 = if (active) VpnHub.kind == "v2" else prefs.homeTab == "v2"
        val v2s = if (!showV2) null else if (active) V2Store.get(VpnHub.serverId) ?: VpnHub.v2Server else V2Store.selected()
        val s = if (showV2) null else if (active) Store.get(VpnHub.serverId) ?: prefs.selectedServer() else prefs.selectedServer()
        val shownProto = if (active && !showV2) VpnHub.protocol else prefs.classicProto
        power.mode = when (st) { VpnState.CONNECTED -> PowerButton.Mode.ON; VpnState.DISCONNECTED -> PowerButton.Mode.OFF; else -> PowerButton.Mode.BUSY }
        Anim.swapText(heroState, st.label)
        Anim.textColor(heroState, when (st) { VpnState.CONNECTED -> p.green; VpnState.DISCONNECTED -> p.text; else -> p.orange })
        Anim.swapText(heroHint, when (st) {
            VpnState.CONNECTED -> if (VpnHub.proxyEndpoint.isNotEmpty()) "Proxy ready on ${VpnHub.proxyEndpoint}  ·  SOCKS5 / HTTP\nTap to disconnect" else "Tap to disconnect"
            VpnState.DISCONNECTED -> if (s == null && v2s == null) (if (showV2) "Add a V2Ray server to get started" else "Add a ${protoLabel(shownProto)} server to get started") else if (prefs.proxyMode) "Tap to start the local proxy (127.0.0.1:${prefs.localProxyPort})" else "Tap to connect"
            VpnState.DISCONNECTING -> "Please wait…"
            else -> if (VpnHub.killSwitchActive) "Kill switch: internet blocked until reconnected\nTap to disconnect and unblock" else "Tap to cancel"
        })
        if (v2s != null) {
            heroServer.text = v2s.name.ifEmpty { v2s.address }
            heroAddress.text = "${v2s.protocolLabel} · ${v2s.transportLabel}  ·  ${v2s.address}"
            Ui.setFlag(heroFlag, v2s.countryCode)
        } else if (showV2) {
            heroServer.text = "No V2Ray server selected"; heroAddress.text = "Paste a link or add a subscription"; Ui.setFlag(heroFlag, "")
        } else if (s != null) {
            heroServer.text = s.name.ifEmpty { s.host }
            heroAddress.text = buildString {
                append(s.protocolLabel).append("  ·  ").append(if (s.protocol == PROTO_SSTP) s.address else s.host)
                val cn = s.country.ifEmpty { if (s.countryCode.isNotEmpty()) Flags.nameFor(s.countryCode) else "" }
                if (cn.isNotEmpty()) append("  ·  ").append(cn)
            }
            Ui.setFlag(heroFlag, s.countryCode)
        } else {
            heroServer.text = "No ${protoLabel(shownProto)} server selected"; heroAddress.text = "Pick one below"; Ui.setFlag(heroFlag, "")
        }
        if (st != VpnState.CONNECTED) Anim.show(heroTimer, false)
    }

    private fun toggleConnect() {
        when (VpnHub.state) {
            VpnState.DISCONNECTED -> {
                if (prefs.homeTab == "v2") {
                    val s = V2Store.selected() ?: run { v2.pasteClipboard(); return }
                    connectV2(s.id); return
                }
                val s = prefs.selectedServer() ?: run { addServer(null); return }
                connect(s.id)
            }
            VpnState.DISCONNECTING -> {}
            else -> if (VpnHub.kind == "v2") V2VpnService.disconnect(this) else SstpVpnService.disconnect(this)
        }
    }

    /** v1.5.2: a session is up or starting – tapping another server (in any tab) switches the tunnel to it. */
    internal fun sessionLive() = VpnHub.state != VpnState.DISCONNECTED && VpnHub.state != VpnState.DISCONNECTING
    /** True when [id] is the server of the running session ([v2] = V2Ray family, else SSTP/L2TP/OpenVPN). */
    internal fun isLive(v2: Boolean, id: String) = sessionLive() && (VpnHub.kind == "v2") == v2 && VpnHub.serverId == id

    /** v1.4: connect to a V2Ray server (stops a running SSTP session first – handled by the service). */
    internal fun connectV2(id: String) {
        if (isLive(true, id)) { V2Store.select(id); return }   // already on this server – don't restart it
        if (sessionLive()) toast("Switching to ${V2Store.get(id)?.name ?: "the new server"}…")
        V2Store.select(id)
        if (prefs.proxyMode) { V2VpnService.connect(this, id); return }
        val intent = VpnService.prepare(this)
        if (intent != null) {
            pendingConnectId = id; pendingKind = "v2"
            try { startActivityForResult(intent, REQ_VPN) } catch (e: Exception) { toast("Cannot request VPN permission: ${e.message}") }
        } else V2VpnService.connect(this, id)
    }

    private fun connect(id: String) {
        Store.get(id)?.let { prefs.setSelected(it.protocol, id) }
        refreshServers()
        if (isLive(false, id)) return   // already on this server – don't restart it
        if (sessionLive()) toast("Switching to ${Store.get(id)?.name ?: "the new server"}…")
        if (prefs.proxyMode) { SstpVpnService.connect(this, id); return }   // proxy mode: no VpnService / TUN, no permission
        val intent = VpnService.prepare(this)
        if (intent != null) {
            pendingConnectId = id; pendingKind = "sstp"
            try { startActivityForResult(intent, REQ_VPN) } catch (e: Exception) { toast("Cannot request VPN permission: ${e.message}") }
        } else SstpVpnService.connect(this, id)
    }

    /** v2.2: the ⚡ button – connection test or download speed test. */
    private fun testMenu(anchor: View) {
        if (Tester.total.get() > 0 && Tester.done.get() < Tester.total.get()) { Tester.cancel(); toast("Test cancelled"); return }
        val all = serverAdapter.items
        if (all.isEmpty()) { toast("No servers to test"); return }
        val working = all.filter { it.status == LastStatus.OK }
        val m = PopupMenu(this, anchor)
        m.menu.add(0, 0, 0, "Test connection (all ${all.size})")
        m.menu.add(0, 1, 1, "Test unchecked only")
        m.menu.add(0, 2, 2, "Download speed test (all ${all.size})")
        if (working.isNotEmpty()) m.menu.add(0, 3, 3, "Download speed test – working ✓ only (${working.size})")
        m.setOnMenuItemClickListener {
            when (it.itemId) {
                0 -> Tester.test(prefs, all)
                1 -> all.filter { s -> s.status == LastStatus.UNKNOWN }.let { l -> if (l.isEmpty()) toast("Every server has been tested") else Tester.test(prefs, l) }
                2 -> speedTest(all)
                3 -> speedTest(working)
            }
            true
        }
        m.show()
    }

    private fun speedTest(list: List<ServerEntry>) {
        if (list.isEmpty()) return
        if (VpnHub.state != VpnState.DISCONNECTED) toast("Tip: disconnect first – otherwise the test runs through the active VPN")
        else toast("Downloading up to ${SpeedTest.MAX_MS / 1000} s per server, one server at a time")
        Tester.test(prefs, list, speed = true)
    }

    private fun sortMenu(anchor: View) {
        val m = PopupMenu(this, anchor)
        val opts = listOf("Working first (✓)", "Speed – fastest", "Ping – lowest", "Name", "Country", "Download speed (tested)")
        opts.forEachIndexed { i, s -> m.menu.add(0, i, i, s) }
        m.setOnMenuItemClickListener { item ->
            Store.sort(when (item.itemId) {
                0 -> compareBy<ServerEntry> { when (it.status) { LastStatus.OK -> 0; LastStatus.UNKNOWN -> 1; LastStatus.FAILED -> 2 } }.thenByDescending { it.speedMbps }
                1 -> compareByDescending { it.speedMbps }
                2 -> compareBy { if (it.pingMs < 0) Int.MAX_VALUE else it.pingMs }
                3 -> compareBy { it.name.lowercase() }
                5 -> compareByDescending<ServerEntry> { it.dlKbps }.thenByDescending { it.speedMbps }
                else -> compareBy<ServerEntry> { it.country.ifEmpty { Flags.nameFor(it.countryCode) } }.thenByDescending { it.speedMbps }
            })
            true
        }
        m.show()
    }

    private fun itemMenu(anchor: View, s: ServerEntry) {
        val m = PopupMenu(this, anchor)
        val connected = VpnHub.state != VpnState.DISCONNECTED && VpnHub.serverId == s.id
        m.menu.add(0, 0, 0, if (connected) "Disconnect" else "Connect")
        m.menu.add(0, 1, 1, "Test connection")
        m.menu.add(0, 8, 1, "Download speed test")
        m.menu.add(0, 2, 2, "Edit")
        m.menu.add(0, 3, 3, if (s.protocol == PROTO_OVPN) "Copy profile (.ovpn)" else "Copy address")
        m.menu.add(0, 4, 4, "Move to top")
        m.menu.add(0, 5, 5, if (s.status == LastStatus.OK) "Mark as not working (✗)" else "Mark as working (✓)")
        m.menu.add(0, 6, 6, "Reset status")
        m.menu.add(0, 7, 7, "Delete")
        if (s.protocol == PROTO_WG) {
            m.menu.add(0, 20, 3, "Show QR code")
            m.menu.add(0, 21, 3, "Copy wireguard:// link")
            m.menu.add(0, 22, 3, "Copy .conf text")
            m.menu.add(0, 23, 3, "Export .conf file…")
            m.menu.add(0, 24, 3, "Scan for a working endpoint…")
        }
        m.setOnMenuItemClickListener {
            when (it.itemId) {
                0 -> if (connected) SstpVpnService.disconnect(this) else connect(s.id)   // SSTP list
                1 -> Tester.test(prefs, listOf(s))
                8 -> speedTest(listOf(s))
                2 -> editServer(s)
                3 -> copy(if (s.protocol == PROTO_OVPN) (Store.readProfile(s.id) ?: s.address) else s.shownAddress)
                4 -> Store.move(s.id, true)
                5 -> Store.toggleStatusManually(s.id)
                6 -> Store.clearStatus(s.id)
                20 -> wg.showQr(s)
                21 -> wg.copyLink(s)
                22 -> wg.copyConf(s)
                23 -> wg.export(s)
                24 -> openScannerWg(s)
                7 -> if (connected) toast("Disconnect before deleting this server")
                     else confirm("Delete ${s.name}?" + when (s.protocol) { PROTO_OVPN -> " Its .ovpn file is removed from the device."; PROTO_WG -> " Its WireGuard config (with the private key) is removed from the device."; else -> "" }, "Delete") { Store.remove(listOf(s.id)) }
            }
            true
        }
        m.show()
    }

    private val seenServers = HashSet<String>()
    private var listAnimArmed = true

    private inner class ServerAdapter : BaseAdapter() {
        var items: List<ServerEntry> = emptyList()
        override fun getCount() = items.size
        override fun getItem(position: Int) = items[position]
        override fun getItemId(position: Int) = items[position].id.hashCode().toLong()
        override fun hasStableIds() = true

        inner class Holder(val root: LinearLayout) {
            val card: LinearLayout = Ui.hbox(this@MainActivity).apply { setPadding(dp(14), dp(13), dp(8), dp(13)) }
            val flag = Ui.flag(this@MainActivity, "", 34, 23)
            val name = Ui.text(this@MainActivity, "", 15.5f, p.text, bold = true).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.END }
            val addr = Ui.text(this@MainActivity, "", 12.5f, p.dim).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.MIDDLE }
            val badges = FlowLayout(this@MainActivity)
            val mark = FrameLayout(this@MainActivity)
            val markIcon = ImageView(this@MainActivity)
            val markSpin = ProgressBar(this@MainActivity).apply { isIndeterminate = true; indeterminateTintList = ColorStateList.valueOf(p.accent) }
            val more = Ui.icon(this@MainActivity, R.drawable.ic_more_vert, p.dim, 22)

            init {
                card.addView(flag)
                val col = Ui.vbox(this@MainActivity)
                col.addView(name); col.addView(addr, lp(MP, WC, t = 3)); col.addView(badges, lp(MP, WC, t = 7))
                card.addView(col, lp(0, WC, 1f, l = 12, r = 4))
                mark.addView(markIcon, FrameLayout.LayoutParams(dp(26), dp(26), Gravity.CENTER))
                mark.addView(markSpin, FrameLayout.LayoutParams(dp(22), dp(22), Gravity.CENTER))
                mark.background = Ui.ripple(null, 22f)
                card.addView(mark, LinearLayout.LayoutParams(dp(44), dp(44)))
                val moreBox = FrameLayout(this@MainActivity).apply { background = Ui.ripple(null, 20f) }
                moreBox.addView(more, FrameLayout.LayoutParams(dp(22), dp(22), Gravity.CENTER))
                card.addView(moreBox, LinearLayout.LayoutParams(dp(36), dp(44)))
                root.addView(card, lp(MP, WC, l = 16, r = 16, t = 5, b = 5))
                Anim.pressable(card, 0.975f)
                moreBox.setOnClickListener { v -> (root.tag as? ServerEntry)?.let { itemMenu(v, it) } }
                mark.setOnClickListener {
                    (root.tag as? ServerEntry)?.let {
                        Store.toggleStatusManually(it.id)
                        toast(if (it.status == LastStatus.OK) "Marked as not working ✗" else "Marked as working ✓")
                    }
                }
                mark.setOnLongClickListener { (root.tag as? ServerEntry)?.let { Store.clearStatus(it.id); toast("Status cleared") }; true }
                card.setOnClickListener {
                    (root.tag as? ServerEntry)?.let { s ->
                        when {
                            // v1.5.2: connected (any protocol) and tapped another server -> switch the tunnel to it
                            sessionLive() && !isLive(false, s.id) -> connect(s.id)
                            prefs.selectedIdFor(s.protocol) == s.id && VpnHub.state == VpnState.DISCONNECTED -> connect(s.id)
                            else -> { prefs.setSelected(s.protocol, s.id); refreshServers() }
                        }
                    }
                }
                card.setOnLongClickListener { v -> (root.tag as? ServerEntry)?.let { itemMenu(v, it) }; true }
            }
        }

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val root = (convertView as? LinearLayout) ?: LinearLayout(this@MainActivity).also { it.setTag(R.id.holder, Holder(it)); it.layoutParams = AbsListView.LayoutParams(MP, WC) }
            val h = root.getTag(R.id.holder) as Holder
            val s = items[position]
            root.tag = s
            val selected = s.id == (prefs.selectedServer()?.id ?: "")
            val active = VpnHub.state != VpnState.DISCONNECTED && VpnHub.serverId == s.id
            val activeCol = if (VpnHub.state == VpnState.CONNECTED) p.green else p.orange
            h.card.background = Ui.ripple(Ui.round(if (selected) p.accent.alpha(if (p.dark) 0.10f else 0.06f) else p.surface, 18f,
                when { active -> activeCol; selected -> p.accent; else -> p.stroke }, if (selected || active) 1.6f else 1f), 18f)
            h.name.text = s.name.ifEmpty { s.host }
            val cn = s.country.ifEmpty { if (s.countryCode.isNotEmpty()) Flags.nameFor(s.countryCode) else "" }
            h.addr.text = if (cn.isNotEmpty()) "$cn  ·  ${s.shownAddress}" else s.shownAddress
            Ui.setFlag(h.flag, s.countryCode)
            h.badges.removeAllViews()
            if (active) h.badges.addView(Ui.badge(this@MainActivity, VpnHub.state.label.trimEnd('…'), activeCol))
            if (s.dlKbps > 0 && !active) h.badges.addView(Ui.badge(this@MainActivity, "↓ " + SpeedTest.format(s.dlKbps), p.green, R.drawable.ic_arrow_downward))
            else if (s.dlKbps == -2 && !active) h.badges.addView(Ui.badge(this@MainActivity, "speed test failed", p.red, R.drawable.ic_arrow_downward))
            if (s.speedMbps > 0 && !active) h.badges.addView(Ui.badge(this@MainActivity, String.format(Locale.US, "%.0f Mbps", s.speedMbps), p.accent, R.drawable.ic_speed))
            if (s.pingMs >= 0) h.badges.addView(Ui.badge(this@MainActivity, "${s.pingMs} ms", p.orange, R.drawable.ic_schedule))
            if (s.statusAt > 0 && !active) h.badges.addView(Ui.text(this@MainActivity, ago(s.statusAt) + if (s.statusManual) " · manual" else "", 11.5f, p.faint).apply {
                setSingleLine(true); setPadding(0, dp(4), 0, dp(4)) })
            h.badges.visibility = if (h.badges.childCount == 0) View.GONE else View.VISIBLE
            val testing = s.id in Tester.running
            h.markSpin.visibility = if (testing) View.VISIBLE else View.GONE
            h.markIcon.visibility = if (testing) View.GONE else View.VISIBLE
            when (s.status) {
                LastStatus.OK -> { h.markIcon.setImageResource(R.drawable.ic_check_circle); h.markIcon.setColorFilter(p.green); h.markIcon.alpha = 1f }
                LastStatus.FAILED -> { h.markIcon.setImageResource(R.drawable.ic_cancel); h.markIcon.setColorFilter(p.red); h.markIcon.alpha = 1f }
                LastStatus.UNKNOWN -> { h.markIcon.setImageResource(R.drawable.ic_check_circle); h.markIcon.setColorFilter(p.faint); h.markIcon.alpha = 0.45f }
            }
            h.mark.contentDescription = "Last attempt: ${s.status.name.lowercase()}"
            // pop the mark when this row's status just changed; fade rows in the first time they appear
            val key = s.id + ":" + s.status.name
            val prevKey = h.markIcon.getTag(R.id.anim_seen) as? String
            if (prevKey != null && prevKey != key && prevKey.substringBefore(':') == s.id) Anim.pop(h.markIcon)
            h.markIcon.setTag(R.id.anim_seen, key)
            if (seenServers.add(s.id) && listAnimArmed) Anim.enter(h.card, (position.coerceAtMost(8) * 35).toLong())
            return root
        }
    }

    internal fun ago(t: Long): String {
        val s = (System.currentTimeMillis() - t) / 1000
        return when { s < 60 -> "just now"; s < 3600 -> "${s / 60} min ago"; s < 86400 -> "${s / 3600} h ago"; else -> "${s / 86400} d ago" }
    }

    // ---------- add / edit dialog

    private fun serverDialog(existing: ServerEntry?) {
        val d = Dialog(this)
        val v = Ui.vbox(this, 22).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        v.addView(Ui.title(this, if (existing == null) "Add server" else "Edit server", 20f))
        v.addView(Ui.text(this, "MS-SSTP server address as host:port", 13f, p.dim), lp(MP, WC, t = 4, b = 14))
        fun field(label: String, input: View) { v.addView(Ui.caption(this, label), lp(MP, WC, t = 8, b = 6)); v.addView(input) }
        val etAddr = Ui.input(this, "vpn154774581.opengw.net:1968", existing?.address ?: "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        val etName = Ui.input(this, "Optional", existing?.name ?: "")
        val etUser = Ui.input(this, "vpn", existing?.username ?: "vpn")
        val etPass = Ui.input(this, "vpn", existing?.password ?: "vpn", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        field("Address", etAddr); field("Name", etName)
        val row = Ui.hbox(this)
        val c1 = Ui.vbox(this); c1.addView(Ui.caption(this, "Username"), lp(MP, WC, t = 8, b = 6)); c1.addView(etUser)
        val c2 = Ui.vbox(this); c2.addView(Ui.caption(this, "Password"), lp(MP, WC, t = 8, b = 6)); c2.addView(etPass)
        row.addView(c1, lp(0, WC, 1f, r = 6)); row.addView(c2, lp(0, WC, 1f, l = 6))
        v.addView(row)
        val btns = Ui.hbox(this).apply { gravity = Gravity.END }
        btns.addView(Ui.button(this, "Cancel", primary = false) { d.dismiss() })
        btns.addView(Ui.button(this, "Save", R.drawable.ic_check) {
            val parsed = AddressParser.parse(etAddr.text.toString())
            if (parsed == null) { etAddr.error = "Use host:port"; return@button }
            val name = etName.text.toString().trim().ifEmpty { parsed.first }
            val user = etUser.text.toString().trim().ifEmpty { "vpn" }
            if (existing == null) {
                val s = ServerEntry(name = name, host = parsed.first, port = parsed.second, username = user, password = etPass.text.toString())
                Store.add(s)
                if (Store.count() == 1 || prefs.selectedServerId.isEmpty()) prefs.selectedServerId = s.id
                VpnHub.i("Server added: ${s.name} (${s.address})")
            } else {
                Store.update(existing.copy(name = name, host = parsed.first, port = parsed.second, username = user, password = etPass.text.toString()))
            }
            d.dismiss()
        }, lp(WC, WC, l = 10))
        v.addView(btns, lp(MP, WC, t = 22))
        d.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        d.setContentView(v)
        d.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        d.window?.setWindowAnimations(R.style.DialogAnim)
        d.window?.setLayout((resources.displayMetrics.widthPixels * 0.92f).toInt().coerceAtMost(dp(520)), WC)
        d.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_VISIBLE)
        d.show()
        etAddr.requestFocus()
    }

    // ---------- v1.5: L2TP/IPsec and OpenVPN dialogs

    private fun editServer(s: ServerEntry) = when (s.protocol) {
        PROTO_WG -> wg.editDialog(s)
        PROTO_L2TP -> l2tpDialog(s)
        PROTO_OVPN -> ovpnDialog(s, Store.readProfile(s.id) ?: "")
        else -> serverDialog(s)
    }

    private fun showFormDialog(d: Dialog, v: View, focus: View?) {
        val sv = ScrollView(this).apply { isVerticalScrollBarEnabled = false; addView(v) }
        d.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        d.setContentView(sv)
        d.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        d.window?.setWindowAnimations(R.style.DialogAnim)
        d.window?.setLayout((resources.displayMetrics.widthPixels * 0.92f).toInt().coerceAtMost(dp(520)), WC)
        d.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        d.show()
        focus?.requestFocus()
    }

    private fun l2tpDialog(existing: ServerEntry?) {
        val d = Dialog(this)
        val v = Ui.vbox(this, 22).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        v.addView(Ui.title(this, if (existing == null) "Add L2TP/IPsec server" else "Edit L2TP/IPsec server", 20f))
        v.addView(Ui.text(this, "IKEv1 with a pre-shared key (NAT-T, ESP), then L2TP + PPP. VPN Gate servers use vpn / vpn / vpn.", 13f, p.dim), lp(MP, WC, t = 4, b = 14))
        fun field(label: String, input: View) { v.addView(Ui.caption(this, label), lp(MP, WC, t = 8, b = 6)); v.addView(input) }
        val etHost = Ui.input(this, "public-vpn-123.opengw.net or 1.2.3.4", existing?.host ?: "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        val etName = Ui.input(this, "Optional", existing?.name ?: "")
        val etPsk = Ui.input(this, "vpn", existing?.psk ?: "vpn", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        val etUser = Ui.input(this, "vpn", existing?.username ?: "vpn")
        val etPass = Ui.input(this, "vpn", existing?.password ?: "vpn", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        field("Server", etHost); field("Name", etName); field("Pre-shared key (IPsec secret)", etPsk)
        val row = Ui.hbox(this)
        val c1 = Ui.vbox(this); c1.addView(Ui.caption(this, "Username"), lp(MP, WC, t = 8, b = 6)); c1.addView(etUser)
        val c2 = Ui.vbox(this); c2.addView(Ui.caption(this, "Password"), lp(MP, WC, t = 8, b = 6)); c2.addView(etPass)
        row.addView(c1, lp(0, WC, 1f, r = 6)); row.addView(c2, lp(0, WC, 1f, l = 6))
        v.addView(row)
        val btns = Ui.hbox(this).apply { gravity = Gravity.END }
        btns.addView(Ui.button(this, "Cancel", primary = false) { d.dismiss() })
        btns.addView(Ui.button(this, "Save", R.drawable.ic_check) {
            val host = etHost.text.toString().trim().removePrefix("[").removeSuffix("]").substringBefore('/')
            if (host.isEmpty() || host.contains(' ')) { etHost.error = "Enter the server name or IP"; return@button }
            val name = etName.text.toString().trim().ifEmpty { host }
            val user = etUser.text.toString().trim().ifEmpty { "vpn" }
            val psk = etPsk.text.toString().ifEmpty { "vpn" }
            if (existing == null) {
                val e = ServerEntry(name = name, host = host, port = 500, username = user, password = etPass.text.toString(),
                    protocol = PROTO_L2TP, psk = psk, source = "Manual")
                Store.add(e)
                if (prefs.selectedIdFor(PROTO_L2TP).isEmpty()) prefs.setSelected(PROTO_L2TP, e.id)
                VpnHub.i("L2TP/IPsec server added: ${e.name} (${e.host})")
            } else Store.update(existing.copy(name = name, host = host, username = user, password = etPass.text.toString(), psk = psk))
            d.dismiss()
        }, lp(WC, WC, l = 10))
        v.addView(btns, lp(MP, WC, t = 22))
        showFormDialog(d, v, etHost)
    }

    private fun ovpnPickFile() {
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
            .putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("application/x-openvpn-profile", "application/octet-stream", "text/plain", "*/*"))
        try { startActivityForResult(i, REQ_OVPN) } catch (e: Exception) { toast("No file picker available – paste the profile instead"); ovpnDialog(null, "") }
    }

    /** Add (paste / imported file) or edit an OpenVPN profile. The profile is validated before it is saved. */
    private fun ovpnDialog(existing: ServerEntry?, text: String, fileName: String = "") {
        val d = Dialog(this)
        val v = Ui.vbox(this, 22).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        v.addView(Ui.title(this, if (existing == null) "Add OpenVPN profile" else "Edit OpenVPN profile", 20f))
        v.addView(Ui.text(this, "Built-in client: UDP/TCP, AES-GCM/CBC, ChaCha20, tls-auth/tls-crypt, inline certificates, user/password. " +
            "Not supported: tls-crypt-v2, LZO compression, encrypted private keys.", 12.5f, p.dim), lp(MP, WC, t = 4, b = 10))
        fun field(label: String, input: View) { v.addView(Ui.caption(this, label), lp(MP, WC, t = 8, b = 6)); v.addView(input) }
        val etName = Ui.input(this, "Optional", existing?.name ?: fileName.substringBeforeLast('.').take(60))
        val etUser = Ui.input(this, "only if the profile asks (auth-user-pass)", existing?.username ?: "vpn")
        val etPass = Ui.input(this, "", existing?.password ?: "vpn", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        val etText = Ui.input(this, "client\ndev tun\nproto udp\nremote vpn.example.com 1194\n<ca>…</ca>", text,
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS, mono = true).apply {
            minLines = 5; maxLines = 10; isSingleLine = false; gravity = Gravity.TOP or Gravity.START; textSize = 11f
        }
        field("Name", etName)
        val row = Ui.hbox(this)
        val c1 = Ui.vbox(this); c1.addView(Ui.caption(this, "Username"), lp(MP, WC, t = 8, b = 6)); c1.addView(etUser)
        val c2 = Ui.vbox(this); c2.addView(Ui.caption(this, "Password"), lp(MP, WC, t = 8, b = 6)); c2.addView(etPass)
        row.addView(c1, lp(0, WC, 1f, r = 6)); row.addView(c2, lp(0, WC, 1f, l = 6))
        v.addView(row)
        field("Profile (.ovpn)", etText)
        val btns = Ui.hbox(this).apply { gravity = Gravity.END }
        btns.addView(Ui.button(this, "Cancel", primary = false) { d.dismiss() })
        btns.addView(Ui.button(this, "Save", R.drawable.ic_check) {
            val t = etText.text.toString()
            val prof = try { com.tunnelix.core.OvpnProfile.parse(t) } catch (e: Exception) { etText.error = e.message ?: "Invalid profile"; return@button }
            val r = prof.firstRemote
            val name = etName.text.toString().trim().ifEmpty { r.host }
            val user = etUser.text.toString().trim().ifEmpty { prof.inlineUser ?: "vpn" }
            val pass = etPass.text.toString().ifEmpty { prof.inlinePass ?: "" }
            val e = (existing ?: ServerEntry(name = name, host = r.host, port = r.port, protocol = PROTO_OVPN, source = "Imported"))
                .copy(name = name, host = r.host, port = r.port, ovpnProto = if (r.tcp) "tcp" else "udp", username = user, password = pass)
            try { Store.writeProfile(e.id, t) } catch (ex: Exception) { toast("Cannot save the profile: ${ex.message}"); return@button }
            if (existing == null) {
                Store.add(e)
                if (prefs.selectedIdFor(PROTO_OVPN).isEmpty()) prefs.setSelected(PROTO_OVPN, e.id)
                VpnHub.i("OpenVPN profile added: ${e.name} (${prof.describe()})")
            } else Store.update(e)
            prof.warnings.forEach { w -> VpnHub.w("OpenVPN profile: $w") }
            if (prof.warnings.isNotEmpty()) toast(prof.warnings.first())
            d.dismiss()
        }, lp(WC, WC, l = 10))
        v.addView(btns, lp(MP, WC, t = 18))
        showFormDialog(d, v, if (text.isEmpty()) etText else etName)
    }

    // =================================================================== DISCOVER

    private val sortNames = listOf("Speed", "Ping", "Score", "Users", "Sessions", "Country")

    private lateinit var mirrorLabel: TextView

    /** v1.5: Discover = SSTP | L2TP | OpenVPN (VPN Gate) | V2Ray (subscriptions). */
    private fun buildDiscover(): View {
        val root = Ui.vbox(this)
        discoverSeg = segmented(TAB_LABELS, TABS.indexOf(prefs.discoverTab).coerceAtLeast(0)) { i -> setDiscoverTab(TABS[i]) }
        root.addView(discoverSeg, lp(MP, WC, l = 16, r = 16, t = 6, b = 6))
        val box = FrameLayout(this)
        sstpDiscover = buildSstpDiscover()
        v2Discover = v2.buildDiscover()
        wgDiscover = wg.buildDiscover()
        box.addView(sstpDiscover, FrameLayout.LayoutParams(MP, MP))
        box.addView(v2Discover, FrameLayout.LayoutParams(MP, MP))
        box.addView(wgDiscover, FrameLayout.LayoutParams(MP, MP))
        root.addView(box, lp(MP, 0, 1f))
        val cur = discoverPane(prefs.discoverTab)
        for (v in listOf(sstpDiscover, v2Discover, wgDiscover)) v.visibility = if (v === cur) View.VISIBLE else View.GONE
        applyDiscoverProto()
        return root
    }

    private fun setDiscoverTab(tab: String) {
        val was = prefs.discoverTab
        prefs.discoverTab = tab
        styleSegmented(discoverSeg, TABS.indexOf(tab).coerceAtLeast(0)); slideSegment(discoverSeg, TABS.indexOf(tab).coerceAtLeast(0))
        val show = discoverPane(tab)
        val hide = listOf(sstpDiscover, v2Discover, wgDiscover).firstOrNull { it !== show && it.visibility == View.VISIBLE }
        if (show.visibility != View.VISIBLE) Anim.switchPage(hide, show, TABS.indexOf(tab) > TABS.indexOf(was))
        if (show === sstpDiscover && was != tab) applyDiscoverProto()
        hideKeyboard()
    }

    private fun discoverPane(tab: String): View = when (tab) { "v2" -> v2Discover; PROTO_WG -> wgDiscover; else -> sstpDiscover }

    /** v1.5: the VPN Gate page serves SSTP, L2TP and OpenVPN; only texts, options and row actions differ. */
    private fun applyDiscoverProto() {
        if (!::discSubtitle.isInitialized) return
        val pr = discProto
        discSubtitle.text = when (pr) {
            PROTO_L2TP -> "Only L2TP/IPsec servers · long-press one to check it"
            PROTO_OVPN -> "Tap a server to check it, then download"
            else -> "Only MS-SSTP servers are imported"
        }
        discRows.forEach { it.visibility = if (pr == PROTO_SSTP) View.VISIBLE else View.GONE }
        discIpRow.visibility = if (pr == PROTO_OVPN) View.GONE else View.VISIBLE
        val multi = pr != PROTO_OVPN
        selectRow.visibility = if (multi) View.VISIBLE else View.GONE
        unselectBtn.visibility = if (multi) View.VISIBLE else View.GONE
        addSelBtn.visibility = if (multi) View.VISIBLE else View.GONE
        addAllBtn.visibility = if (multi) View.VISIBLE else View.GONE
        fetchSelected.clear()
        fetchAnimFrom = 0
        if (!fetching) setFetchBusy(false, "")
        applyFetchSort(); updateFetchBar()
    }

    private fun buildSstpDiscover(): View {
        val frame = Ui.vbox(this)
        val list = ListView(this).apply {
            divider = null; dividerHeight = 0; selector = ColorDrawable(Color.TRANSPARENT); cacheColorHint = Color.TRANSPARENT
            isVerticalScrollBarEnabled = false; clipToPadding = false; setPadding(0, 0, 0, dp(12))
        }
        val header = Ui.vbox(this).apply { setPadding(dp(16), dp(6), dp(16), 0) }
        val card = Ui.card(this, 18)
        Anim.smoothLayout(card)
        val ch = Ui.hbox(this)
        val ic = FrameLayout(this).apply { background = Ui.round(p.accent.alpha(0.16f), 12f) }
        ic.addView(Ui.icon(this, R.drawable.ic_public, p.accent, 20), FrameLayout.LayoutParams(dp(20), dp(20), Gravity.CENTER))
        ch.addView(ic, LinearLayout.LayoutParams(dp(38), dp(38)))
        val tcol = Ui.vbox(this)
        tcol.addView(Ui.title(this, "Fetch from VPN Gate", 17f))
        discSubtitle = Ui.text(this, "Only MS-SSTP servers are imported", 12.5f, p.dim)
        tcol.addView(discSubtitle, lp(MP, WC, t = 3))
        ch.addView(tcol, lp(0, WC, 1f, l = 12))
        card.addView(ch)

        // mirror picker
        val mh = Ui.hbox(this)
        mh.addView(Ui.caption(this, "Site or mirror"), lp(0, WC, 1f))
        mirrorLabel = Ui.text(this, "", 11.5f, p.faint)
        mh.addView(mirrorLabel)
        card.addView(mh, lp(MP, WC, t = 16, b = 6))
        val urlRow = Ui.hbox(this)
        etUrl = Ui.input(this, "https://www.vpngate.net/en/", prefs.fetchUrl, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI).apply {
            imeOptions = EditorInfo.IME_ACTION_GO
            setOnEditorActionListener { _, _, _ -> doFetch(); true }
        }
        urlRow.addView(etUrl, lp(0, WC, 1f))
        urlRow.addView(Anim.pressable(Ui.iconButton(this, R.drawable.ic_dns, p.accent, p.accent.alpha(0.14f), 46) { mirrorPicker() }, 0.88f), lp(dp(46), dp(46), l = 8).apply { width = dp(46); height = dp(46) })
        card.addView(urlRow)
        updateMirrorLabel()
        val ipBox = Ui.vbox(this)
        ipBox.addView(Ui.divider(this))
        ipBox.addView(settingRow("Import IP address", "Helps when *.opengw.net is blocked", Toggle(this, prefs.fetchUseIp) { prefs.fetchUseIp = it }, compact = true))
        card.addView(ipBox); discIpRow = ipBox
        val p443 = Ui.vbox(this)
        p443.addView(Ui.divider(this))
        p443.addView(settingRow("Only port 443", "Other ports are often blocked", Toggle(this, prefs.only443) {
            prefs.only443 = it; if (fetchedAll.isNotEmpty()) { applyFetchSort(); updateFetchBar() }
        }, compact = true))
        card.addView(p443)
        fetchBtn = Ui.button(this, "Fetch servers", R.drawable.ic_download) { doFetch() }
        Anim.pressable(fetchBtn)
        card.addView(fetchBtn, lp(MP, WC, t = 6))
        fetchStatus = Ui.text(this, "", 12.5f, p.dim).apply { gravity = Gravity.CENTER; visibility = View.GONE }
        card.addView(fetchStatus, lp(MP, WC, t = 10))
        header.addView(card)

        // sort chips
        val hs = HorizontalScrollView(this).apply { isHorizontalScrollBarEnabled = false; clipToPadding = false }
        val chipRow = Ui.hbox(this).apply { setPadding(0, dp(14), 0, dp(4)) }
        sortNames.forEachIndexed { i, n ->
            val c = Ui.text(this, n, 13.5f, p.text, bold = true).apply {
                setPadding(dp(16), dp(9), dp(16), dp(9)); isClickable = true
                setOnClickListener { prefs.fetchSort = i; updateChips(); applyFetchSort() }
            }
            Anim.pressable(c, 0.92f)
            chips += c
            chipRow.addView(c, lp(WC, WC, r = 8))
        }
        hs.addView(chipRow)
        header.addView(hs)
        updateChips()

        val rh = Ui.hbox(this)
        fetchCount = Ui.text(this, "No results yet", 13f, p.dim, bold = true)
        rh.addView(fetchCount, lp(0, WC, 1f))
        rh.addView(Ui.text(this, "Select all", 13.5f, p.accent, bold = true).apply {
            setPadding(dp(10), dp(8), dp(10), dp(8)); background = Ui.ripple(null, 10f)
            setOnClickListener {
                fetched.forEach { fetchSelected += selKey(it) }
                fetchAdapter.notifyDataSetChanged(); updateFetchBar()
            }
        })
        unselectBtn = Ui.text(this, "Unselect all", 13.5f, p.accent, bold = true).apply {
            setPadding(dp(10), dp(8), dp(10), dp(8)); background = Ui.ripple(null, 10f)
            setOnClickListener { fetchSelected.clear(); fetchAdapter.notifyDataSetChanged(); updateFetchBar() }
        }
        rh.addView(unselectBtn)
        header.addView(rh, lp(MP, WC, t = 8, b = 2))
        selectRow = rh.getChildAt(1)
        discRows = listOf(p443)
        list.addHeaderView(header, null, false)
        list.adapter = fetchAdapter
        frame.addView(list, lp(MP, 0, 1f))

        fetchBar = Ui.hbox(this).apply {
            setPadding(dp(16), dp(10), dp(16), dp(10)); setBackgroundColor(p.surface); visibility = View.GONE
        }
        val addSel = Ui.button(this, "Add selected", R.drawable.ic_add) { importFetched(fetched.filter { selKey(it) in fetchSelected }) }
        addSelectedLabel = addSel.getChildAt(addSel.childCount - 1) as TextView
        addSelBtn = addSel
        fetchBar.addView(Anim.pressable(addSel), lp(0, WC, 1f, r = 6))
        addAllBtn = Ui.button(this, "Add all", primary = false) { importFetched(fetched) }
        fetchBar.addView(Anim.pressable(addAllBtn), lp(WC, WC, l = 6))
        // v2.2: "Clear" on every VPN Gate tab (SSTP, L2TP/IPsec, OpenVPN) – empty the list, change the mirror, fetch again
        fetchBar.addView(Anim.pressable(Ui.button(this, "Clear", primary = false) { clearFetchList() }), lp(WC, WC, l = 6))
        frame.addView(Ui.divider(this))
        frame.addView(fetchBar, lp(MP, WC))
        return frame
    }

    private fun updateMirrorLabel() {
        if (!::mirrorLabel.isInitialized) return
        val n = prefs.mirrors().size
        mirrorLabel.text = if (n == 0) "no mirrors saved" else "$n mirrors · " + ago(prefs.mirrorsUpdated)
    }

    /** v2.2: mirror test results until the app is closed – url key → ms (0 = testing, -1 = unavailable). */
    private val mirrorResults = java.util.concurrent.ConcurrentHashMap<String, Int>()
    private val mirrorErrors = java.util.concurrent.ConcurrentHashMap<String, String>()

    private fun mirrorLocationCode(loc: String) = Flags.codeForName(loc.substringBefore('(').trim()) ?: ""

    /** Bottom sheet: saved mirror sites (from sites.aspx), the official site, refresh and custom entry. */
    private fun mirrorPicker() {
        hideKeyboard()
        val d = Dialog(this)
        val v = Ui.vbox(this, 20).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        val top = Ui.hbox(this)
        val tc = Ui.vbox(this)
        tc.addView(Ui.title(this, "Mirror sites", 19f))
        val sub = Ui.text(this, "", 12.5f, p.dim)
        tc.addView(sub, lp(MP, WC, t = 3))
        top.addView(tc, lp(0, WC, 1f))
        val spin = ProgressBar(this).apply { isIndeterminate = true; indeterminateTintList = ColorStateList.valueOf(p.accent); visibility = View.GONE }
        top.addView(spin, LinearLayout.LayoutParams(dp(24), dp(24)).apply { rightMargin = dp(10) })
        top.addView(Anim.pressable(Ui.iconButton(this, R.drawable.ic_refresh, p.accent, p.accent.alpha(0.14f), 40) {
            // fetch a fresh list from whatever site is in the box (falls back to the official site)
            spin.visibility = View.VISIBLE; it.isEnabled = false
            val src = etUrl.text.toString().trim().ifEmpty { "https://www.vpngate.net/en/" }
            Thread {
                val r = refreshMirrors(src)
                runOnUiThread { spin.visibility = View.GONE; it.isEnabled = true; if (d.isShowing) { d.dismiss(); mirrorPicker() }
                    toast(r ?: "Mirror list updated") }
            }.start()
        }, 0.88f))
        v.addView(top)
        // v2.2: mirror test – available / unavailable, delete unavailable ones one by one or all at once
        val testRow = Ui.hbox(this)
        val testInfo = Ui.text(this, "", 12.5f, p.dim)
        testRow.addView(testInfo, lp(0, WC, 1f, r = 8))
        val testBtn = Ui.button(this, "Test", R.drawable.ic_bolt, primary = false) {}
        val deadBtn = Ui.button(this, "Delete unavailable", R.drawable.ic_delete, primary = false, danger = true) {}
        testRow.addView(deadBtn, lp(WC, WC, r = 8))
        testRow.addView(testBtn)
        v.addView(testRow, lp(MP, WC, t = 12))
        val listBox = Ui.vbox(this)
        val sv = ScrollView(this).apply { isVerticalScrollBarEnabled = false; addView(listBox) }
        fun key(u: String) = u.trim().trimEnd('/').lowercase()
        var animate = true
        lateinit var render: () -> Unit
        fun deleteMirrors(urls: Collection<String>) {
            val ks = urls.map { key(it) }.toSet()
            val left = prefs.mirrors().filter { key(it.url) !in ks }
            prefs.mirrorList = left.joinToString("\n") { "${it.url}\t${it.location}" }
            ks.forEach { mirrorResults.remove(it); mirrorErrors.remove(it) }
            VpnHub.i("Mirrors: ${ks.size} deleted"); updateMirrorLabel(); render()
        }
        render = {
            listBox.removeAllViews()
            val all = ArrayList<com.tunnelix.core.VpnGateMirror>()
            all += com.tunnelix.core.VpnGateMirror("https://www.vpngate.net/en/", "Official site (Japan)")
            prefs.mirrors().forEach { m -> if (all.none { key(it.url) == key(m.url) }) all += m }
            sub.text = if (prefs.mirrors().isEmpty()) "Tap ↻ to get the mirror list" else "${all.size - 1} saved · updated ${ago(prefs.mirrorsUpdated)}"
            val cur = key(etUrl.text.toString())
            all.forEachIndexed { i, m ->
                val sel = key(m.url) == cur
                val row = Ui.hbox(this).apply {
                    setPadding(dp(12), dp(11), dp(6), dp(11))
                    background = Ui.ripple(Ui.round(if (sel) p.accent.alpha(if (p.dark) 0.14f else 0.08f) else Color.TRANSPARENT, 14f, if (sel) p.accent else Color.TRANSPARENT, 1.4f), 14f)
                }
                row.addView(Ui.flag(this, if (i == 0) "JP" else mirrorLocationCode(m.location), 28, 19))
                val col = Ui.vbox(this)
                col.addView(Ui.text(this, m.url.removeSuffix("/en/").removeSuffix("/"), 14f, p.text, bold = true).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.MIDDLE })
                col.addView(Ui.text(this, m.location.ifEmpty { "Mirror" }, 12f, p.dim).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.END }, lp(MP, WC, t = 2))
                val r = mirrorResults[key(m.url)]
                if (r != null) col.addView(when {
                    r == 0 -> Ui.text(this, "testing…", 12f, p.orange)
                    r > 0 -> Ui.text(this, "✓ available · $r ms", 12f, p.green, bold = true)
                    else -> Ui.text(this, "✗ unavailable · ${mirrorErrors[key(m.url)] ?: "no answer"}", 12f, p.red, bold = true)
                }.apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.END }, lp(MP, WC, t = 2))
                row.addView(col, lp(0, WC, 1f, l = 12))
                if (sel) row.addView(Ui.icon(this, R.drawable.ic_check_circle, p.accent, 20), lp(WC, WC, r = 4))
                if (i > 0) row.addView(Ui.iconButton(this, R.drawable.ic_delete, p.red, Color.TRANSPARENT, 38) {
                    confirm("Delete mirror ${m.url.removeSuffix("/en/").removeSuffix("/")}?", "Delete") { deleteMirrors(listOf(m.url)) }
                })
                row.setOnClickListener { etUrl.setText(m.url); prefs.fetchUrl = m.url; d.dismiss() }
                listBox.addView(row, lp(MP, WC, t = 2))
                if (animate) Anim.enter(row, (i.coerceAtMost(10) * 25).toLong(), 8f)
            }
            animate = false
            val keys = all.map { key(it.url) }
            val ok = keys.count { (mirrorResults[it] ?: 0) > 0 }
            val bad = keys.count { (mirrorResults[it] ?: 0) < 0 }
            val running = keys.any { mirrorResults[it] == 0 }
            val dead = prefs.mirrors().filter { (mirrorResults[key(it.url)] ?: 0) < 0 }
            testInfo.text = when {
                running -> "Testing… up to 12 s per site"
                ok + bad == 0 -> "Test which mirrors answer"
                else -> "$ok available · $bad unavailable"
            }
            (testBtn.getChildAt(testBtn.childCount - 1) as TextView).text = if (running) "Testing…" else "Test"
            testBtn.isEnabled = !running; testBtn.alpha = if (running) 0.6f else 1f
            deadBtn.visibility = if (dead.isNotEmpty() && !running) View.VISIBLE else View.GONE
            (deadBtn.getChildAt(deadBtn.childCount - 1) as TextView).text = "Delete ${dead.size}"
            deadBtn.setOnClickListener {
                confirm("Delete ${dead.size} unavailable mirror(s)? They come back if the mirror list still has them the next time it is refreshed.", "Delete") { deleteMirrors(dead.map { it.url }) }
            }
        }
        testBtn.setOnClickListener {
            val urls = (listOf("https://www.vpngate.net/en/") + prefs.mirrors().map { it.url }).distinctBy { key(it) }
            urls.forEach { mirrorResults[key(it)] = 0; mirrorErrors.remove(key(it)) }
            render()
            val (proxy, auth) = fetchProxy()
            val pool = java.util.concurrent.Executors.newFixedThreadPool(6)
            val left = java.util.concurrent.atomic.AtomicInteger(urls.size)
            for (u in urls) pool.execute {
                val ms = try { com.tunnelix.core.VpnGateFetcher.probe(u, proxy, auth) } catch (e: Exception) { mirrorErrors[key(u)] = e.message ?: "no answer"; -1 }
                runOnUiThread {
                    mirrorResults[key(u)] = ms
                    if (left.decrementAndGet() == 0) {
                        VpnHub.i("Mirror test: ${urls.count { (mirrorResults[key(it)] ?: 0) > 0 }} available, ${urls.count { (mirrorResults[key(it)] ?: 0) < 0 }} unavailable")
                    }
                    if (d.isShowing) render()
                }
            }
            pool.shutdown()
        }
        render()
        v.addView(sv, lp(MP, 0, 1f, t = 8))
        // custom address
        v.addView(Ui.caption(this, "Custom address"), lp(MP, WC, t = 14, b = 6))
        val cr = Ui.hbox(this)
        val etC = Ui.input(this, "http://1.2.3.4:5678/en/", "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        cr.addView(etC, lp(0, WC, 1f))
        cr.addView(Ui.button(this, "Use") {
            val u = etC.text.toString().trim()
            if (u.isEmpty()) { etC.error = "Enter an address"; return@button }
            val full = if (u.startsWith("http")) u else "http://$u"
            etUrl.setText(full); prefs.fetchUrl = full; d.dismiss()
        }, lp(WC, WC, l = 8))
        v.addView(cr)
        d.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        d.setContentView(v)
        d.window?.apply {
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setWindowAnimations(R.style.SheetAnim)
            setLayout((resources.displayMetrics.widthPixels * 0.94f).toInt().coerceAtMost(dp(560)), (resources.displayMetrics.heightPixels * 0.78f).toInt())
            setGravity(Gravity.BOTTOM); attributes = attributes.apply { y = dp(12) }
        }
        d.show()
    }

    /** Downloads sites.aspx of [site] and stores the mirrors. Returns an error message or null. Call off the UI thread. */
    private fun refreshMirrors(site: String): String? = refreshMirrors(listOf(site))

    /** Reads sites.aspx from whichever of [sites] answers first. Returns an error message or null. */
    private fun refreshMirrors(sites: List<String>): String? = try {
        val (proxy, auth) = fetchProxy()
        val (src, found) = VpnGateFetcher.fetchMirrorsFirst(sites, proxy, auth, VpnHub)
        prefs.saveMirrors(found); VpnHub.i("Mirror list: ${found.size} mirror(s) saved (from ${src.removePrefix("http://").removePrefix("https://").substringBefore('/')})")
        runOnUiThread { updateMirrorLabel() }; null
    } catch (e: Exception) { VpnHub.w("Mirror list failed: ${e.message}"); "Mirror list failed: ${e.message}" }

    internal fun fetchProxy(): Pair<Proxy?, String?> {
        val useProxy = prefs.fetchUseProxy && prefs.proxyEnabled && prefs.proxyHost.isNotBlank()
        if (!useProxy) return AppNet.proxy()   // v1.5.3: connected → through the tunnel
        val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress(prefs.proxyHost.trim(), prefs.proxyPort))
        val auth = if (prefs.proxyUser.isNotEmpty()) Base64.encodeToString("${prefs.proxyUser}:${prefs.proxyPass}".toByteArray(), Base64.NO_WRAP) else null
        return proxy to auth
    }

    private fun updateChips() {
        chips.forEachIndexed { i, c ->
            val sel = i == prefs.fetchSort
            c.background = if (sel) Ui.gradient(p.accent, p.accent2, 18f, android.graphics.drawable.GradientDrawable.Orientation.LEFT_RIGHT) else Ui.round(p.surface, 18f, p.stroke, 1f)
            c.setTextColor(if (sel) Color.WHITE else p.text)
        }
    }

    private fun applyFetchSort() {
        val base = if (prefs.only443 && discProto == PROTO_SSTP) fetchedAll.filter { it.sstpPort == 443 } else fetchedAll
        fetchSelected.retainAll(base.map { selKey(it) }.toSet())
        fetched = when (prefs.fetchSort) {
            1 -> base.sortedBy { if (it.pingMs < 0) Int.MAX_VALUE else it.pingMs }
            2 -> base.sortedByDescending { it.score }
            3 -> base.sortedByDescending { it.totalUsers }
            4 -> base.sortedByDescending { it.sessions }
            5 -> base.sortedWith(compareBy<VpnGateServer> { it.country }.thenByDescending { it.speedMbps })
            else -> base.sortedByDescending { it.speedMbps }
        }
        fetchAdapter.notifyDataSetChanged()
    }

    /** v1.4: empties the fetched list so the next fetch starts fresh. */
    private fun clearFetchList() {
        if (fetching) return
        fetchedAll = emptyList(); fetchSelected.clear()
        fetchAnimFrom = 0
        applyFetchSort(); updateFetchBar(); setFetchBusy(false, "")
        VpnHub.i("Discover: ${protoLabel(discProto)} list cleared")
        Toast.makeText(this, "List cleared – tap Fetch to load a fresh list", Toast.LENGTH_SHORT).show()
    }

    private fun updateFetchBar() {
        if (::unselectBtn.isInitialized) { unselectBtn.isEnabled = fetchSelected.isNotEmpty(); unselectBtn.alpha = if (fetchSelected.isNotEmpty()) 1f else 0.4f }
        fetchBar.visibility = if (fetched.isEmpty()) View.GONE else View.VISIBLE
        addSelectedLabel.text = "Add selected (${fetchSelected.size})"
        fetchCount.text = when {
            fetched.isEmpty() -> "No results yet"
            discProto == PROTO_SSTP -> "${fetched.size} MS-SSTP servers  ·  ${fetchSelected.size} selected"
            discProto == PROTO_L2TP -> "${fetched.size} L2TP/IPsec servers  ·  ${fetchSelected.size} selected"
            else -> "${fetched.size} ${protoLabel(discProto)} servers  ·  ${probeResults.keys.count { k -> fetched.any { gateKey(it) == k } }} checked"
        }
    }

    private fun setFetchBusy(busy: Boolean, msg: String) {
        fetching = busy
        fetchBtn.alpha = if (busy) 0.6f else 1f
        fetchBtn.isEnabled = !busy
        (fetchBtn.getChildAt(fetchBtn.childCount - 1) as TextView).text = if (busy) "Fetching…" else "Fetch servers"
        fetchStatus.visibility = if (msg.isEmpty()) View.GONE else View.VISIBLE
        fetchStatus.text = msg
    }

    private fun doFetch() {
        if (fetching) return
        val url = etUrl.text.toString().trim()
        if (url.isEmpty()) { etUrl.error = "Enter the URL"; return }
        prefs.fetchUrl = url
        hideKeyboard()
        // the saved mirrors are asked at the same time – the list itself is refreshed by Auto-update (Settings → Auto-update)
        val noMirrors = prefs.mirrors().isEmpty()
        val candidates = ArrayList<String>().apply {
            add(url)
            prefs.mirrors().map { it.url }.take(8).forEach { add(it) }
            VpnGateFetcher.SEED_MIRRORS.forEach { add(it) }
        }.distinctBy { it.trimEnd('/').lowercase() }
        val pr = discProto
        val gp = when (pr) { PROTO_L2TP -> com.tunnelix.core.VpnGateProtocol.L2TP; PROTO_OVPN -> com.tunnelix.core.VpnGateProtocol.OPENVPN; else -> com.tunnelix.core.VpnGateProtocol.SSTP }
        setFetchBusy(true, (if (candidates.size > 1) "Asking ${candidates.size} sites at once (official site + mirrors)" else "Requesting the list") +
            " · only ${gp.label} ticked, then Refresh Servers List…")
        Thread {
            val (proxy, auth) = fetchProxy()
            // no saved mirrors yet: get the list in parallel – it does not delay the fetch
            if (noMirrors) Thread({ refreshMirrors(listOf(url) + VpnGateFetcher.SEED_MIRRORS) }, "mirrors").apply { isDaemon = true; start() }
            try {
                val (u, list) = VpnGateFetcher.fetchFirst(candidates, proxy, auth, VpnHub, protocol = gp)
                runOnUiThread {
                    if (discProto != pr) { fetchedBy[pr] = list; setFetchBusy(false, ""); return@runOnUiThread }
                    if (u != url) { etUrl.setText(u); prefs.fetchUrl = u }
                    fetchAnimFrom = 0
                    fetchedAll = list; fetchSelected.clear(); applyFetchSort(); updateFetchBar()
                    val hidden = list.size - fetched.size
                    setFetchBusy(false, "Found ${list.size} servers" + (if (u != url) " via ${u.removePrefix("http://").removeSuffix("/en/")}" else "") +
                        (if (hidden > 0) " · $hidden hidden (not port 443)" else "") +
                        when (pr) { PROTO_SSTP -> " – tap to select, then add them"; PROTO_L2TP -> " – tap to select, then add them (long-press = check)"; else -> " – tap a server to check it and add it" })
                }
            } catch (e: Exception) {
                VpnHub.e("Fetch failed: ${e.message}")
                runOnUiThread { setFetchBusy(false, "Failed (${candidates.size} sites tried): ${e.message}") }
            }
        }.start()
    }

    /** v2.2: selection key – SSTP rows by host:port, L2TP rows by IP (one entry per server). */
    private fun selKey(g: VpnGateServer) = if (discProto == PROTO_SSTP) g.address else gateKey(g)

    private fun importFetched(list: List<VpnGateServer>) = if (discProto == PROTO_L2TP) importL2tp(list) else importServers(list)

    private fun gateL2tpEntry(g: VpnGateServer): ServerEntry {
        val host = if (prefs.fetchUseIp || g.ddnsHost.isEmpty()) g.ip else g.ddnsHost
        val e = ServerEntry(name = "${g.country} · ${g.ddnsHost.substringBefore('.').ifEmpty { g.ip }}", host = host, port = 500,
            country = g.country, countryCode = g.countryCode.ifEmpty { Flags.codeForName(g.country) ?: "" },
            speedMbps = g.speedMbps, pingMs = g.pingMs, fallbackIp = if (host != g.ip) g.ip else "",
            protocol = PROTO_L2TP, psk = "vpn", source = "VPN Gate")
        probeResults[gateKey(g)]?.let { (t, ok) -> if (ok) e.statusNote = "Check: $t" }
        return e
    }

    /** v2.2: multi-select import for L2TP/IPsec (like SSTP): PSK / user / password "vpn", duplicates skipped. */
    private fun importL2tp(list: List<VpnGateServer>) {
        if (list.isEmpty()) { toast("Select some servers first"); return }
        val have = Store.of(PROTO_L2TP)
        val keys = have.flatMap { listOf(it.host.lowercase(), it.fallbackIp.lowercase()) }.filter { it.isNotEmpty() }.toMutableSet()
        val add = ArrayList<ServerEntry>()
        for (g in list) {
            val e = gateL2tpEntry(g)
            val ks = listOf(e.host.lowercase(), g.ip.lowercase(), g.ddnsHost.lowercase()).filter { it.isNotEmpty() }
            if (ks.any { it in keys }) continue
            keys += ks
            add += e
        }
        Store.addAll(add)
        if (prefs.selectedIdFor(PROTO_L2TP).isEmpty() && add.isNotEmpty()) prefs.setSelected(PROTO_L2TP, add[0].id)
        VpnHub.i("Imported ${add.size} L2TP/IPsec server(s), ${list.size - add.size} duplicate(s) skipped")
        toast("Added ${add.size} L2TP server(s)" + if (list.size > add.size) " · ${list.size - add.size} already in list" else "")
        fetchSelected.clear(); fetchAdapter.notifyDataSetChanged(); updateFetchBar()
        if (add.isNotEmpty()) openHome(PROTO_L2TP)
    }

    private fun importServers(list: List<VpnGateServer>) {
        if (list.isEmpty()) { toast("Select some servers first"); return }
        val keys = Store.keys().toMutableSet()
        val add = ArrayList<ServerEntry>()
        for (g in list) {
            val host = if (prefs.fetchUseIp && g.ip.isNotEmpty()) g.ip else g.sstpHost
            if (!keys.add("${host.lowercase()}:${g.sstpPort}")) continue
            add += ServerEntry(name = "${g.country} · ${g.sstpHost.substringBefore('.')}", host = host, port = g.sstpPort,
                country = g.country, countryCode = g.countryCode.ifEmpty { Flags.codeForName(g.country) ?: "" },
                speedMbps = g.speedMbps, pingMs = g.pingMs, sniHint = g.sstpHost,
                fallbackIp = if (host != g.ip && com.tunnelix.core.isIpLiteral(g.ip)) g.ip else "")
        }
        Store.addAll(add)
        if (prefs.selectedServerId.isEmpty() && add.isNotEmpty()) prefs.selectedServerId = add[0].id
        VpnHub.i("Imported ${add.size} server(s), ${list.size - add.size} duplicate(s) skipped")
        toast("Added ${add.size} server(s)" + if (list.size > add.size) " · ${list.size - add.size} already in list" else "")
        fetchSelected.clear(); fetchAdapter.notifyDataSetChanged(); updateFetchBar()
        if (add.isNotEmpty()) showPage(0, true)
    }

    private var fetchAnimFrom = 0

    private fun gateKey(g: VpnGateServer) = g.ip.ifEmpty { g.ddnsHost }

    /** v1.5: server details → "Check active" (real handshake probe) → "Download & add" (only this server's profile). */
    private fun gateServerDialog(g: VpnGateServer) {
        val pr = discProto
        val d = Dialog(this)
        val v = Ui.vbox(this, 22).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        val top = Ui.hbox(this)
        top.addView(Ui.flag(this, g.countryCode.ifEmpty { Flags.codeForName(g.country) ?: "" }, 34, 23))
        val tc = Ui.vbox(this)
        tc.addView(Ui.title(this, g.ddnsHost.ifEmpty { g.ip }, 17f).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.MIDDLE })
        tc.addView(Ui.text(this, listOf(g.country, g.ip).filter { it.isNotEmpty() }.joinToString("  ·  "), 12.5f, p.dim), lp(MP, WC, t = 2))
        top.addView(tc, lp(0, WC, 1f, l = 12))
        v.addView(top)
        val info = buildString {
            append(String.format(Locale.US, "Speed %.1f Mbps", g.speedMbps))
            if (g.pingMs >= 0) append("  ·  ping ${g.pingMs} ms (VPN Gate)")
            append("\n${g.sessions} sessions")
            if (g.uptime.isNotEmpty()) append("  ·  up ${g.uptime}")
            if (pr == PROTO_OVPN) append("\nOpenVPN: " + listOfNotNull(g.ovpnUdpPort.takeIf { it > 0 }?.let { "UDP $it" }, g.ovpnTcpPort.takeIf { it > 0 }?.let { "TCP $it" }).joinToString(" · "))
            if (pr == PROTO_L2TP) append("\nL2TP/IPsec · pre-shared key vpn · user vpn / vpn")
            if (g.loggingPolicy.isNotEmpty()) append("\n${g.loggingPolicy}")
        }
        v.addView(Ui.text(this, info, 13f, p.text), lp(MP, WC, t = 14))
        val result = Ui.text(this, probeResults[gateKey(g)]?.first?.let { "Last check: $it" } ?: "Not checked yet", 13.5f, p.dim, bold = true)
        probeResults[gateKey(g)]?.let { result.setTextColor(if (it.second) p.green else p.red) }
        v.addView(result, lp(MP, WC, t = 12))
        val btns = FlowLayout(this)
        val check = Ui.button(this, "Check active", R.drawable.ic_bolt, primary = false) {}
        check.setOnClickListener {
            if (gateKey(g) in probing) return@setOnClickListener
            result.text = "Checking…"; result.setTextColor(p.accent); check.alpha = 0.5f
            probeGate(g, pr) { text, ok ->
                result.text = text; result.setTextColor(if (ok) p.green else p.red); check.alpha = 1f
            }
        }
        btns.addView(check)
        fun addBtn(label: String, onClick: (View) -> Unit) = btns.addView(Ui.button(this, label, R.drawable.ic_download, onClick = onClick), lp(WC, WC, l = 8))
        if (pr == PROTO_L2TP) addBtn("Add") { addGateL2tp(g); d.dismiss() }
        else {
            if (g.ovpnUdpPort > 0) addBtn("Download & add (UDP)") { downloadGateOvpn(g, false, d, result) }
            if (g.ovpnTcpPort > 0) addBtn("Download & add (TCP)") { downloadGateOvpn(g, true, d, result) }
        }
        v.addView(btns, lp(MP, WC, t = 16))
        val close = Ui.hbox(this).apply { gravity = Gravity.END }
        close.addView(Ui.button(this, "Close", primary = false) { d.dismiss() })
        v.addView(close, lp(MP, WC, t = 10))
        showFormDialog(d, v, null)
    }

    /** Real handshake probe: OpenVPN hard-reset (UDP and/or TCP) or IKEv1 main mode 1 on UDP 500. */
    private fun probeGate(g: VpnGateServer, pr: String, done: ((String, Boolean) -> Unit)? = null) {
        val k = gateKey(g)
        probing += k; fetchAdapter.notifyDataSetChanged()
        Thread({
            val host = g.ip.ifEmpty { g.ddnsHost }
            val parts = ArrayList<String>(); var ok = false
            fun one(label: String, f: () -> Int) {
                try { val ms = f(); parts += "$label $ms ms"; ok = true } catch (e: Exception) { parts += "$label ✗" }
            }
            if (pr == PROTO_L2TP) one("IKE") { com.tunnelix.core.IpsecTransport.probe(host, 4000) }
            else {
                if (g.ovpnUdpPort > 0) one("UDP") { com.tunnelix.core.OpenVpnClient.probe(host, g.ovpnUdpPort, false, 4000) }
                if (g.ovpnTcpPort > 0) one("TCP") { com.tunnelix.core.OpenVpnClient.probe(host, g.ovpnTcpPort, true, 5000) }
            }
            val text = (if (ok) "Active · " else "No answer · ") + parts.joinToString(" · ")
            VpnHub.i("Check ${protoLabel(pr)} $host: $text")
            runOnUiThread {
                probing -= k; probeResults[k] = text to ok
                fetchAdapter.notifyDataSetChanged(); updateFetchBar()
                done?.invoke(text, ok)
            }
        }, "probe").apply { isDaemon = true; start() }
    }

    private fun addGateL2tp(g: VpnGateServer) {
        val e = gateL2tpEntry(g)
        if (Store.keys(PROTO_L2TP).contains("${e.host.lowercase()}:500")) { toast("Already in the L2TP list"); return }
        Store.add(e, geoLookup = false)
        if (prefs.selectedIdFor(PROTO_L2TP).isEmpty()) prefs.setSelected(PROTO_L2TP, e.id)
        VpnHub.i("L2TP/IPsec server added: ${e.name} (${e.host})")
        toast("Added to L2TP servers")
        fetchAdapter.notifyDataSetChanged()
    }

    private fun downloadGateOvpn(g: VpnGateServer, tcp: Boolean, d: Dialog, result: TextView) {
        val port = if (tcp) g.ovpnTcpPort else g.ovpnUdpPort
        if (Store.of(PROTO_OVPN).any { (it.host == g.ip || it.fallbackIp == g.ip) && it.port == port }) { toast("This profile is already in the OpenVPN list"); return }
        result.text = "Downloading the profile…"; result.setTextColor(p.accent)
        Thread({
            try {
                val (proxy, auth) = fetchProxy()
                val text = VpnGateFetcher.downloadOpenVpn(g, tcp, proxy, auth, VpnHub)
                val prof = com.tunnelix.core.OvpnProfile.parse(text)
                val r = prof.firstRemote
                val e = ServerEntry(name = "${g.country} · ${g.ddnsHost.substringBefore('.').ifEmpty { g.ip }} · ${if (tcp) "TCP" else "UDP"}",
                    host = r.host, port = r.port, country = g.country, countryCode = g.countryCode.ifEmpty { Flags.codeForName(g.country) ?: "" },
                    speedMbps = g.speedMbps, pingMs = g.pingMs, fallbackIp = g.ip, protocol = PROTO_OVPN, ovpnProto = if (r.tcp) "tcp" else "udp",
                    source = "VPN Gate")
                Store.writeProfile(e.id, text)
                runOnUiThread {
                    Store.add(e, geoLookup = false)
                    if (prefs.selectedIdFor(PROTO_OVPN).isEmpty()) prefs.setSelected(PROTO_OVPN, e.id)
                    VpnHub.i("OpenVPN profile downloaded and added: ${e.name} (${prof.describe()}, ${text.length} chars)")
                    toast("Added to OpenVPN servers")
                    fetchAdapter.notifyDataSetChanged()
                    d.dismiss()
                }
            } catch (ex: Exception) {
                VpnHub.e("OpenVPN profile download failed: ${ex.message}")
                runOnUiThread { result.text = "Download failed: ${ex.message}"; result.setTextColor(p.red) }
            }
        }, "ovpn-dl").apply { isDaemon = true; start() }
    }

    private inner class FetchAdapter : BaseAdapter() {
        override fun getCount() = fetched.size
        override fun getItem(position: Int) = fetched[position]
        override fun getItemId(position: Int) = position.toLong()

        /**
         * Layout (never clips on narrow screens):
         *   [✓] [flag]  host:port ……………………  [ 858.9 Mbps ]
         *               Country · IP · uptime
         *               (ping) (sessions) (users) (logging policy)   <- wraps onto more lines if needed
         */
        inner class Holder(val root: LinearLayout) {
            val card = Ui.vbox(this@MainActivity).apply { setPadding(dp(12), dp(12), dp(12), dp(12)) }
            val check = FrameLayout(this@MainActivity)
            val checkIcon = Ui.icon(this@MainActivity, R.drawable.ic_check, Color.WHITE, 16)
            val flag = Ui.flag(this@MainActivity, "", 32, 22)
            val host = Ui.text(this@MainActivity, "", 14.5f, p.text, bold = true).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.MIDDLE }
            val sub = Ui.text(this@MainActivity, "", 12f, p.dim).apply { maxLines = 2; ellipsize = TextUtils.TruncateAt.END }
            val badges = FlowLayout(this@MainActivity)
            val speedBox = Ui.hbox(this@MainActivity).apply { setPadding(dp(9), dp(5), dp(9), dp(5)); gravity = Gravity.CENTER_VERTICAL or Gravity.END }
            val speed = Ui.text(this@MainActivity, "", 15f, p.text, bold = true).apply { setSingleLine(true) }
            val unit = Ui.text(this@MainActivity, " Mbps", 11f, p.dim).apply { setSingleLine(true) }
            init {
                val top = Ui.hbox(this@MainActivity)
                check.addView(checkIcon, FrameLayout.LayoutParams(dp(16), dp(16), Gravity.CENTER))
                top.addView(check, LinearLayout.LayoutParams(dp(24), dp(24)))
                top.addView(flag, lp(dp(32), dp(22), l = 12).apply { width = dp(32); height = dp(22) })
                top.addView(host, lp(0, WC, 1f, l = 10, r = 8))
                speedBox.addView(speed); speedBox.addView(unit)
                top.addView(speedBox, LinearLayout.LayoutParams(WC, WC))
                card.addView(top)
                val body = Ui.vbox(this@MainActivity)
                body.addView(sub); body.addView(badges, lp(MP, WC, t = 7))
                card.addView(body, lp(MP, WC, l = 24 + 12 + 32 + 10, t = 4))
                root.addView(card, lp(MP, WC, l = 16, r = 16, t = 4, b = 4))
                Anim.pressable(card, 0.975f)
                card.setOnClickListener {
                    val g = root.tag as? VpnGateServer ?: return@setOnClickListener
                    if (discProto == PROTO_OVPN) { gateServerDialog(g); return@setOnClickListener }
                    val k = selKey(g)
                    val now = !fetchSelected.remove(k)
                    if (now) fetchSelected += k
                    notifyDataSetChanged(); updateFetchBar()
                    if (now) Anim.pop(check)
                }
                // L2TP: long-press = details, "Check active" and single add (tap selects, like SSTP)
                card.setOnLongClickListener {
                    val g = root.tag as? VpnGateServer ?: return@setOnLongClickListener false
                    if (discProto == PROTO_SSTP) return@setOnLongClickListener false
                    gateServerDialog(g); true
                }
            }
        }

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val root = (convertView as? LinearLayout) ?: LinearLayout(this@MainActivity).also { it.setTag(R.id.holder, Holder(it)); it.layoutParams = AbsListView.LayoutParams(MP, WC) }
            val h = root.getTag(R.id.holder) as Holder
            val g = fetched[position]
            root.tag = g
            val pr = discProto
            val multi = pr != PROTO_OVPN
            val sel = multi && selKey(g) in fetchSelected
            h.check.visibility = if (multi) View.VISIBLE else View.GONE
            h.card.background = Ui.ripple(Ui.round(if (sel) p.accent.alpha(if (p.dark) 0.12f else 0.07f) else p.surface, 16f, if (sel) p.accent else p.stroke, if (sel) 1.5f else 1f), 16f)
            h.check.background = if (sel) Ui.gradient(p.accent, p.accent2, 8f) else Ui.round(Color.TRANSPARENT, 8f, p.faint, 1.6f)
            h.checkIcon.visibility = if (sel) View.VISIBLE else View.INVISIBLE
            Ui.setFlag(h.flag, g.countryCode.ifEmpty { Flags.codeForName(g.country) ?: "" })
            h.host.text = if (pr == PROTO_SSTP) g.address else g.ddnsHost.ifEmpty { g.ip }
            h.sub.text = listOf(g.country, g.ip, g.uptime).filter { it.isNotEmpty() }.joinToString("  ·  ")
            val sp = g.speedMbps
            h.speed.text = when { sp >= 1000 -> String.format(Locale.US, "%.2f", sp / 1000); sp >= 100 -> String.format(Locale.US, "%.0f", sp); else -> String.format(Locale.US, "%.1f", sp) }
            h.unit.text = if (sp >= 1000) " Gbps" else " Mbps"
            val sc = when { sp >= 300 -> p.green; sp >= 50 -> p.accent; else -> p.orange }
            h.speedBox.background = Ui.round(sc.alpha(if (p.dark) 0.16f else 0.11f), 10f)
            h.speed.setTextColor(sc)
            h.badges.removeAllViews()
            if (pr != PROTO_SSTP) {
                val k = gateKey(g)
                when {
                    k in probing -> h.badges.addView(Ui.badge(this@MainActivity, "checking…", p.accent))
                    probeResults[k] != null -> probeResults[k]!!.let { (t, ok) -> h.badges.addView(Ui.badge(this@MainActivity, t, if (ok) p.green else p.red, if (ok) R.drawable.ic_check_circle else R.drawable.ic_cancel)) }
                }
                if (pr == PROTO_OVPN) {
                    if (g.ovpnUdpPort > 0) h.badges.addView(Ui.badge(this@MainActivity, "UDP ${g.ovpnUdpPort}", p.accent2))
                    if (g.ovpnTcpPort > 0) h.badges.addView(Ui.badge(this@MainActivity, "TCP ${g.ovpnTcpPort}", p.accent2))
                }
                if (Store.of(pr).any { it.fallbackIp == g.ip || it.host == g.ip || it.host.equals(g.ddnsHost, true) }) h.badges.addView(Ui.badge(this@MainActivity, "added", p.green))
            }
            if (g.pingMs >= 0) h.badges.addView(Ui.badge(this@MainActivity, "${g.pingMs} ms", p.orange, R.drawable.ic_schedule))
            h.badges.addView(Ui.badge(this@MainActivity, "${g.sessions} sessions", p.accent))
            if (g.totalUsers > 0) h.badges.addView(Ui.badge(this@MainActivity, compactNum(g.totalUsers) + " users", p.accent2))
            if (g.transfers.isNotEmpty()) h.badges.addView(Ui.badge(this@MainActivity, g.transfers, p.green, R.drawable.ic_arrow_downward))
            if (g.loggingPolicy.isNotEmpty()) h.badges.addView(Ui.badge(this@MainActivity, g.loggingPolicy, p.dim, R.drawable.ic_history))
            if (position >= fetchAnimFrom && listAnimArmed) { fetchAnimFrom = position + 1; Anim.enter(h.card, (position.coerceAtMost(8) * 30).toLong()) }
            return root
        }
    }

    private fun compactNum(n: Long) = when {
        n >= 1_000_000 -> String.format(Locale.US, "%.1fM", n / 1e6)
        n >= 1_000 -> String.format(Locale.US, "%.1fk", n / 1e3)
        else -> n.toString()
    }

    // =================================================================== SETTINGS

    internal fun settingRow(title: String, subtitle: String?, trailing: View?, compact: Boolean = false, onClick: (() -> Unit)? = null): LinearLayout {
        val row = Ui.hbox(this).apply { setPadding(if (compact) 0 else dp(16), dp(13), if (compact) 0 else dp(14), dp(13)) }
        val col = Ui.vbox(this)
        col.addView(Ui.text(this, title, 15f, p.text, bold = true))
        if (!subtitle.isNullOrEmpty()) col.addView(Ui.text(this, subtitle, 12.5f, p.dim), lp(MP, WC, t = 3))
        row.addView(col, lp(0, WC, 1f, r = 12))
        if (trailing != null) row.addView(trailing)
        if (onClick != null) { row.background = Ui.ripple(null, 14f); row.setOnClickListener { onClick() } }
        else if (trailing is Toggle) row.setOnClickListener { trailing.performClick() }
        return row
    }

    internal fun section(parent: LinearLayout, title: String, icon: Int, color: Int): LinearLayout {
        val h = Ui.hbox(this)
        h.addView(Ui.icon(this, icon, color, 18))
        h.addView(Ui.caption(this, title), lp(WC, WC, l = 8))
        parent.addView(h, lp(MP, WC, l = 6, t = 22, b = 10))
        val c = Ui.vbox(this).apply { background = Ui.round(p.surface, 20f, p.stroke, 1f) }
        Anim.smoothLayout(c)
        parent.addView(c, lp(MP, WC))
        return c
    }

    internal fun inputBlock(parent: LinearLayout, label: String, et: android.widget.EditText) {
        val b = Ui.vbox(this).apply { setPadding(dp(16), dp(4), dp(16), dp(14)) }
        b.addView(Ui.caption(this, label), lp(MP, WC, b = 6)); b.addView(et)
        parent.addView(b)
    }

    internal fun watch(et: android.widget.EditText, save: (String) -> Unit) = et.addTextChangedListener(object : TextWatcher {
        override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        override fun afterTextChanged(s: Editable?) { save(s?.toString() ?: "") }
    })

    internal fun valueChip(text: String) = Ui.hbox(this).apply {
        addView(Ui.text(context, text, 13.5f, p.accent, bold = true))
        addView(Ui.icon(context, R.drawable.ic_more_vert, p.faint, 18), lp(dp(18), dp(18), l = 2).apply { width = dp(18); height = dp(18) })
    }

    private fun buildSettings(): View {
        val sv = ScrollView(this).apply { isVerticalScrollBarEnabled = false; isFillViewport = true }
        val v = Ui.vbox(this).apply { setPadding(dp(16), 0, dp(16), dp(28)) }
        Anim.smoothLayout(v)
        sv.addView(v)

        // Appearance (v1.5.1: first, then Connection mode, then the rest)
        val ap = section(v, "Appearance", R.drawable.ic_brightness_4, p.accent2)
        val seg = Ui.hbox(this).apply { background = Ui.round(p.surface2, 14f); setPadding(dp(4), dp(4), dp(4), dp(4)) }
        listOf("system" to "System", "dark" to "Dark", "light" to "Light").forEach { (k, label) ->
            val sel = prefs.theme == k
            val ic = when (k) { "dark" -> R.drawable.ic_dark_mode; "light" -> R.drawable.ic_light_mode; else -> R.drawable.ic_brightness_auto }
            val b = Ui.hbox(this).apply {
                gravity = Gravity.CENTER; setPadding(0, dp(10), 0, dp(10))
                background = if (sel) Ui.gradient(p.accent, p.accent2, 11f, android.graphics.drawable.GradientDrawable.Orientation.LEFT_RIGHT) else Ui.ripple(null, 11f)
                addView(Ui.icon(context, ic, if (sel) Color.WHITE else p.dim, 16))
                addView(Ui.text(context, label, 13.5f, if (sel) Color.WHITE else p.text, bold = true), lp(WC, WC, l = 6))
                setOnClickListener { if (prefs.theme != k) { prefs.theme = k; Anim.captureForThemeChange(this@MainActivity); recreate() } }
            }
            seg.addView(b, lp(0, WC, 1f))
        }
        ap.addView(seg, lp(MP, WC, l = 12, r = 12, t = 12, b = 12))


        buildModeSettings(v)
        buildBypassSettings(v)
        buildAppFilterSettings(v)
        v2.buildSettings(v)

        // TLS / SNI
        val tls = section(v, "TLS & SNI", R.drawable.ic_lock, p.accent)
        val etSni = Ui.input(this, "cdn.example.com, www.example.org", prefs.sniList, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        val sniBlock = Ui.vbox(this)
        tls.addView(settingRow("Custom SNI", "Several values separated by commas are tried in order" + on("SSTP · OpenVPN-TCP · V2Ray (plain TLS only, not REALITY)"), Toggle(this, prefs.sniEnabled) {
            prefs.sniEnabled = it; Anim.show(sniBlock, it)
        }))
        inputBlock(sniBlock, "SNI values", etSni); watch(etSni) { prefs.sniList = it }
        sniBlock.visibility = if (prefs.sniEnabled) View.VISIBLE else View.GONE
        tls.addView(sniBlock)
        tls.addView(Ui.divider(this))
        val coverBlock = Ui.vbox(this)
        tls.addView(settingRow("Hide VPN Gate name (SNI)", "Don't send *.opengw.net in the clear – filters block it. Uses a neutral name instead (custom SNI wins)" + on("SSTP"),
            Toggle(this, prefs.hideGateSni) { prefs.hideGateSni = it; Anim.show(coverBlock, it) }))
        val etCover = Ui.input(this, "www.microsoft.com", prefs.coverSni, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        inputBlock(coverBlock, "Neutral SNI", etCover); watch(etCover) { prefs.coverSni = it.trim() }
        coverBlock.visibility = if (prefs.hideGateSni) View.VISIBLE else View.GONE
        tls.addView(coverBlock)
        tls.addView(Ui.divider(this))
        val tlsChip = valueChip(SslVersion.entries.firstOrNull { it.name == prefs.sslVersion }?.label?.substringBefore(" (") ?: "Auto")
        tls.addView(settingRow("SSL / TLS version", on("SSTP · OpenVPN · V2Ray (1.2 / 1.3)").trim(), tlsChip) {
            val m = PopupMenu(this, tlsChip)
            SslVersion.entries.forEachIndexed { i, s -> m.menu.add(0, i, i, s.label) }
            m.setOnMenuItemClickListener { item -> val s = SslVersion.entries[item.itemId]; prefs.sslVersion = s.name; (tlsChip.getChildAt(0) as TextView).text = s.label.substringBefore(" ("); true }
            m.show()
        })
        tls.addView(Ui.divider(this))
        tls.addView(settingRow("Verify certificate", "Keep off for VPN Gate servers" + on("SSTP · OpenVPN (V2Ray always verifies)"), Toggle(this, prefs.verifyCert) { prefs.verifyCert = it }))
        tls.addView(Ui.divider(this))
        val authChip = valueChip(AuthMethod.entries.firstOrNull { it.name == prefs.authMethod }?.label?.substringBefore(" (") ?: "Auto")
        tls.addView(settingRow("Authentication", "VPN Gate: user vpn / password vpn" + on("SSTP · L2TP (OpenVPN sends user/password itself)"), authChip) {
            val m = PopupMenu(this, authChip)
            AuthMethod.entries.forEachIndexed { i, a -> m.menu.add(0, i, i, a.label) }
            m.setOnMenuItemClickListener { item -> val a = AuthMethod.entries[item.itemId]; prefs.authMethod = a.name; (authChip.getChildAt(0) as TextView).text = a.label.substringBefore(" ("); true }
            m.show()
        })

        // Proxy
        val px = section(v, "HTTP proxy", R.drawable.ic_router, p.orange)
        val proxyBlock = Ui.vbox(this)
        px.addView(settingRow("Use HTTP proxy", "Tunnel through an HTTP CONNECT proxy" + on("SSTP · OpenVPN-TCP · V2Ray (TCP transports) – not L2TP / OpenVPN-UDP"), Toggle(this, prefs.proxyEnabled) {
            prefs.proxyEnabled = it; Anim.show(proxyBlock, it)
        }))
        val etPH = Ui.input(this, "proxy.example.com", prefs.proxyHost, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        val etPP = Ui.input(this, "8080", prefs.proxyPort.toString(), InputType.TYPE_CLASS_NUMBER)
        val etPU = Ui.input(this, "Optional", prefs.proxyUser)
        val etPW = Ui.input(this, "Optional", prefs.proxyPass, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        inputBlock(proxyBlock, "Host", etPH); inputBlock(proxyBlock, "Port", etPP)
        inputBlock(proxyBlock, "Username", etPU); inputBlock(proxyBlock, "Password", etPW)
        watch(etPH) { prefs.proxyHost = it.trim() }; watch(etPP) { it.toIntOrNull()?.let { n -> if (n in 1..65535) prefs.proxyPort = n } }
        watch(etPU) { prefs.proxyUser = it.trim() }; watch(etPW) { prefs.proxyPass = it }
        proxyBlock.addView(settingRow("Use for Discover", "Fetch VPN Gate through the proxy too", Toggle(this, prefs.fetchUseProxy) { prefs.fetchUseProxy = it }))
        proxyBlock.visibility = if (prefs.proxyEnabled) View.VISIBLE else View.GONE
        px.addView(proxyBlock)

        // Network
        val net = section(v, "Network", R.drawable.ic_language, p.green)
        val mm = Ui.hbox(this).apply { setPadding(dp(16), dp(14), dp(16), dp(10)) }
        val etMru = Ui.input(this, "1500", prefs.mru.toString(), InputType.TYPE_CLASS_NUMBER)
        val etMtu = Ui.input(this, "1400", prefs.mtu.toString(), InputType.TYPE_CLASS_NUMBER)
        val c1 = Ui.vbox(this); c1.addView(Ui.caption(this, "MRU · SSTP, L2TP"), lp(MP, WC, b = 6)); c1.addView(etMru)
        val c2 = Ui.vbox(this); c2.addView(Ui.caption(this, "MTU · all"), lp(MP, WC, b = 6)); c2.addView(etMtu)
        mm.addView(c1, lp(0, WC, 1f, r = 6)); mm.addView(c2, lp(0, WC, 1f, l = 6))
        net.addView(mm)
        watch(etMru) { it.toIntOrNull()?.let { n -> if (n in 576..4000) prefs.mru = n } }
        watch(etMtu) { it.toIntOrNull()?.let { n -> if (n in 576..4000) prefs.mtu = n } }
        lateinit var t4: Toggle; lateinit var t6: Toggle
        t4 = Toggle(this, prefs.ipv4) { if (!it && !prefs.ipv6) { t4.set(true); toast("Enable at least IPv4 or IPv6") } else prefs.ipv4 = it }
        t6 = Toggle(this, prefs.ipv6) { if (!it && !prefs.ipv4) { t6.set(true); toast("Enable at least IPv4 or IPv6") } else prefs.ipv6 = it }
        net.addView(settingRow("IPv4", on("SSTP · L2TP · OpenVPN").trim(), t4)); net.addView(Ui.divider(this))
        net.addView(settingRow("IPv6", "Only if the server offers it" + on("SSTP · L2TP · OpenVPN (V2Ray: own IPv6 switch below)"), t6)); net.addView(Ui.divider(this))
        val dnsBlock = Ui.vbox(this)
        net.addView(settingRow("Custom DNS", "Override the DNS servers pushed by the server" + on("SSTP · L2TP · OpenVPN (V2Ray: own DNS below)"), Toggle(this, prefs.customDnsEnabled) {
            prefs.customDnsEnabled = it; Anim.show(dnsBlock, it)
        }))
        val etDns = Ui.input(this, "1.1.1.1, 8.8.8.8", prefs.dnsList)
        inputBlock(dnsBlock, "DNS servers", etDns); watch(etDns) { prefs.dnsList = it }
        dnsBlock.visibility = if (prefs.customDnsEnabled) View.VISIBLE else View.GONE
        net.addView(dnsBlock)

        // v2.3: encrypted DNS for server names (DoH / DoT) when the system DNS is filtered or poisoned
        val doh = section(v, "Encrypted DNS for servers", R.drawable.ic_lock, p.accent2)
        val dohModes = listOf("OFF" to "Off", "AUTO" to "Auto", "ALWAYS" to "Always")
        val dohChip = valueChip(dohModes.firstOrNull { it.first == prefs.dohMode.uppercase() }?.second ?: "Auto")
        val dohBody = Ui.vbox(this)
        doh.addView(settingRow("Mode", "Auto: only when the system DNS fails or gives a filtered address. Always: every server name. The resolved IP is used, the name stays as SNI / Host.", dohChip) {
            val m = PopupMenu(this, dohChip)
            dohModes.forEachIndexed { i, (_, label) -> m.menu.add(0, i, i, label) }
            m.setOnMenuItemClickListener { mi ->
                prefs.dohMode = dohModes[mi.itemId].first; prefs.applyDoh()
                (dohChip.getChildAt(0) as TextView).text = dohModes[mi.itemId].second
                Anim.show(dohBody, prefs.dohMode != "OFF")
                true
            }
            m.show()
        })
        doh.addView(Ui.divider(this))
        fun dohToggle(title: String, get: () -> Boolean, set: (Boolean) -> Unit) {
            dohBody.addView(settingRow(title, null, Toggle(this, get()) { set(it); prefs.applyDoh() }, compact = false)); dohBody.addView(Ui.divider(this))
        }
        dohToggle("SSTP", { prefs.dohSstp }) { prefs.dohSstp = it }
        dohToggle("L2TP/IPsec", { prefs.dohL2tp }) { prefs.dohL2tp = it }
        dohToggle("OpenVPN", { prefs.dohOvpn }) { prefs.dohOvpn = it }
        dohToggle("V2Ray", { prefs.dohV2 }) { prefs.dohV2 = it }
        dohToggle("WireGuard", { prefs.dohWg }) { prefs.dohWg = it }
        val etDoh = Ui.input(this, "https://1.1.1.1/dns-query", prefs.dohServers,
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS, mono = true).apply {
            minLines = 3; maxLines = 9; gravity = Gravity.TOP or Gravity.START; isSingleLine = false; setHorizontallyScrolling(false); textSize = 12.5f
        }
        inputBlock(dohBody, "Servers – one per line (https://…/dns-query or tls://IP)", etDoh)
        watch(etDoh) { prefs.dohServers = it.trim(); prefs.applyDoh() }
        val dohResult = Ui.text(this, "", 12f, p.dim, mono = true).apply { setTextIsSelectable(true) }
        val dohBtns = Ui.hbox(this).apply { setPadding(dp(16), 0, dp(16), dp(6)) }
        lateinit var testBtn: LinearLayout
        testBtn = Ui.button(this, "Test", R.drawable.ic_bolt, primary = false) {
            val list = prefs.dohServers.split('\n', ',', ' ', '\t').map { it.trim() }.filter { it.isNotEmpty() }
            if (list.isEmpty()) { toast("The list is empty"); return@button }
            testBtn.isEnabled = false; testBtn.alpha = 0.6f
            dohResult.text = "Testing ${list.size} server(s)…"
            Thread {
                val lines = java.util.Collections.synchronizedList(ArrayList<Pair<Int, String>>())
                val pool = java.util.concurrent.Executors.newFixedThreadPool(minOf(6, list.size))
                list.forEachIndexed { i, srv -> pool.execute {
                    val (ok, ms, msg) = runCatching { DohResolver.testServer(srv) }.getOrElse { Triple(false, 0, it.message ?: "error") }
                    lines += i to (if (ok) "✓ $ms ms  " else "✗ ") + DohResolver.providerName(srv).let { if (it.isEmpty()) "" else "$it · " } + srv + if (ok) "" else " – $msg"
                } }
                pool.shutdown(); pool.awaitTermination(30, java.util.concurrent.TimeUnit.SECONDS)
                val text = lines.sortedBy { it.first }.joinToString("\n") { it.second }
                VpnHub.i("DoH test:\n$text")
                runOnUiThread { dohResult.text = text; testBtn.isEnabled = true; testBtn.alpha = 1f }
            }.apply { isDaemon = true }.start()
        }
        dohBtns.addView(testBtn)
        dohBtns.addView(Ui.button(this, "Defaults", R.drawable.ic_refresh, primary = false) {
            etDoh.setText(DohResolver.DEFAULTS.joinToString("\n")); DohResolver.clearCache(); toast("Default DoH servers restored")
        }, lp(WC, WC, l = 8))
        dohBody.addView(dohBtns)
        dohBody.addView(dohResult, lp(MP, WC, l = 16, r = 16, t = 4, b = 14))
        dohBody.visibility = if (prefs.dohMode.uppercase() != "OFF") View.VISIBLE else View.GONE
        doh.addView(dohBody)

        // App
        val app = section(v, "Behaviour", R.drawable.ic_bolt, p.orange)
        app.addView(settingRow("Traffic stats", "Speed & data used in the notification", Toggle(this, prefs.trafficNotification) { prefs.trafficNotification = it }))
        app.addView(Ui.divider(this))
        app.addView(settingRow("Auto reconnect", "Reconnect automatically if the connection drops" + on("all protocols"), Toggle(this, prefs.autoReconnect) { prefs.autoReconnect = it }))
        app.addView(Ui.divider(this))
        app.addView(settingRow("Kill switch", "If the connection drops unexpectedly, block the internet until it reconnects or you tap Disconnect. Local network stays reachable; the bypass list is blocked too. (Proxy mode: the proxy port stays closed.)", Toggle(this, prefs.killSwitch) { prefs.killSwitch = it }))
        app.addView(Ui.divider(this))
        app.addView(settingRow("Keep CPU awake", "Wake lock while connected (more reliable, uses more battery)", Toggle(this, prefs.wakeLock) { prefs.wakeLock = it }))
        app.addView(Ui.divider(this))
        app.addView(settingRow("Run in background", "Disable battery optimisation for this app", Ui.icon(this, R.drawable.ic_more_vert, p.faint, 20)) { requestBatteryExemption() })

        // Auto-update: V2Ray subscriptions + mirror list (one interval)
        val au = section(v, "Auto-update", R.drawable.ic_refresh, p.accent)
        au.addView(settingRow("Subscriptions & mirrors", "Refreshes the V2Ray subscriptions and the mirror list in the background, every:", null))
        val hours = listOf(0, 3, 6, 12, 24)
        val cur = hours.indices.minByOrNull { kotlin.math.abs(hours[it] - prefs.v2SubHours) + (if (prefs.v2SubHours > 0 && hours[it] == 0) 1000 else 0) } ?: 3
        lateinit var hSeg: LinearLayout
        hSeg = segmented(hours.map { (if (it == 0) "Off" else "$it h") to R.drawable.ic_refresh }, cur) { i ->
            prefs.v2SubHours = hours[i]; slideSegment(hSeg, i); styleSegmented(hSeg, i)
            if (hours[i] > 0) autoUpdateLists(force = true)
        }
        au.addView(hSeg, lp(MP, WC, l = 12, r = 12, b = 14))

        // Updates
        val upd = section(v, "Updates", R.drawable.ic_download, p.green)
        upd.addView(settingRow("Installed version", null, Ui.text(this, Updater.installed(this), 14f, p.text, bold = true)))
        upd.addView(Ui.divider(this))
        updateStatus = Ui.text(this, "Checked automatically every time the app opens.", 12.5f, p.dim).apply { setLineSpacing(0f, 1.2f) }
        upd.addView(updateStatus, lp(MP, WC, l = 16, r = 16, t = 12))
        upd.addView(Ui.button(this, "Check for updates", R.drawable.ic_refresh) { checkForUpdate(manual = true) }, lp(MP, WC, l = 16, r = 16, t = 12, b = 16))

        buildFooter(v)
        return sv
    }

    /** End of Settings: app line + "View on GitHub" pill (GitHub mark) + author. */
    private fun buildFooter(v: LinearLayout) {
        val f = Ui.vbox(this).apply { gravity = Gravity.CENTER_HORIZONTAL }
        v.addView(Ui.divider(this), lp(MP, WC, l = 40, r = 40, t = 26))
        f.addView(Ui.text(this, "${getString(R.string.app_name)} ${Updater.installed(this)}", 14f, p.text, bold = true).apply { gravity = Gravity.CENTER })
        f.addView(Ui.text(this, "SSTP · L2TP/IPsec · OpenVPN · V2Ray", 12f, p.faint).apply { gravity = Gravity.CENTER }, lp(WC, WC, t = 2))
        val pill = Ui.hbox(this).apply {
            gravity = Gravity.CENTER_VERTICAL; setPadding(dp(18), dp(11), dp(20), dp(11))
            background = android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf((p.accent and 0x00FFFFFF) or 0x33000000),
                Ui.round(p.surface, 24f, p.stroke, 1f), null)
            isClickable = true; isFocusable = true
            setOnClickListener { openUrl(Updater.REPO_URL) }
        }
        pill.addView(Ui.icon(this, R.drawable.ic_github, p.text, 20))
        val tv = Ui.vbox(this)
        tv.addView(Ui.text(this, "View on GitHub", 14f, p.text, bold = true))
        tv.addView(Ui.text(this, "Source code · releases · issues", 11.5f, p.dim))
        pill.addView(tv, lp(WC, WC, l = 12))
        f.addView(pill, lp(WC, WC, t = 14))
        val by = Ui.text(this, "Developed by Wolfix", 12f, p.faint).apply {
            gravity = Gravity.CENTER; setPadding(dp(10), dp(6), dp(10), dp(6)); background = Ui.ripple(null, 10f)
            setOnClickListener { openUrl(Updater.AUTHOR_URL) }
        }
        f.addView(by, lp(WC, WC, t = 10))
        v.addView(f, lp(MP, WC, t = 18))
    }

    /** v1.5: "applies to" line under a setting. */
    private fun on(protos: String) = "\n▸ $protos"

    // ---------- v1.2: connection mode (VPN / local proxy)

    private fun buildModeSettings(v: LinearLayout) {
        val sec = section(v, "Connection mode", R.drawable.ic_swap, p.accent)
        val hint = Ui.text(this, "", 12.5f, p.dim).apply { setLineSpacing(0f, 1.3f) }
        val proxyBlock = Ui.vbox(this)
        fun updateHint() {
            hint.text = if (!prefs.proxyMode) "All traffic (or the apps you choose below) goes through the tunnel. Needs Android VPN permission."
            else {
                val host = if (prefs.localProxyLan) (lanAddress() ?: "<this device's IP>") else "127.0.0.1"
                "No VPN is created. Apps that support a proxy (browsers, Telegram, …) can use:\n" +
                    "SOCKS5  $host:${prefs.localProxyPort}\nHTTP    $host:${prefs.localProxyPort}  (CONNECT + plain)"
            }
        }
        lateinit var seg: LinearLayout
        seg = segmented(listOf("VPN" to R.drawable.ic_vpn_key, "Proxy" to R.drawable.ic_router), if (prefs.proxyMode) 1 else 0) { i ->
            val want = if (i == 1) "proxy" else "vpn"
            if (prefs.connMode == want) return@segmented
            prefs.connMode = want
            styleSegmented(seg, i); slideSegment(seg, i); Anim.show(proxyBlock, i == 1); updateHint(); updateHero()
            if (VpnHub.state != VpnState.DISCONNECTED) toast("Reconnect to apply the new mode")
        }
        sec.addView(seg, lp(MP, WC, l = 12, r = 12, t = 12))
        sec.addView(hint, lp(MP, WC, l = 16, r = 16, t = 10, b = 12))
        val etPort = Ui.input(this, "10808", prefs.localProxyPort.toString(), InputType.TYPE_CLASS_NUMBER)
        proxyBlock.addView(Ui.divider(this))
        inputBlock(proxyBlock, "Local proxy port (SOCKS5 + HTTP)", etPort)
        watch(etPort) { it.toIntOrNull()?.let { n -> if (n in 1024..65535) { prefs.localProxyPort = n; updateHint() } } }
        proxyBlock.addView(Ui.divider(this))
        val lanBlock = Ui.vbox(this)
        proxyBlock.addView(settingRow("Share on local network", "Listen on 0.0.0.0 so other devices on your Wi-Fi can use it", Toggle(this, prefs.localProxyLan) {
            prefs.localProxyLan = it; updateHint(); Anim.show(lanBlock, it)
            if (it && prefs.localProxyAuth) { prefs.ensureProxyPass(); lanPass.setText(prefs.localProxyPass) }
        }))
        // v1.5.4: the login for other devices is optional
        val credBlock = Ui.vbox(this)
        val lanNote = Ui.text(this, "", 12.5f, p.orange).apply { setLineSpacing(0f, 1.25f) }
        fun lanNoteText() {
            lanNote.text = if (prefs.localProxyAuth)
                "Other devices must log in with this user and password (SOCKS5 / HTTP proxy login). Only devices on private networks (Wi-Fi/hotspot) are accepted; this phone itself needs no login."
            else "No login: any device on your Wi-Fi / hotspot can use the proxy. Devices outside private networks are still refused."
        }
        lanBlock.addView(Ui.divider(this))
        lanBlock.addView(settingRow("Require a login", "Optional – ask other devices for a user name and password", Toggle(this, prefs.localProxyAuth) {
            prefs.localProxyAuth = it; Anim.show(credBlock, it); lanNoteText()
            if (it) { prefs.ensureProxyPass(); lanPass.setText(prefs.localProxyPass) }
        }))
        lanBlock.addView(lanNote, lp(MP, WC, l = 16, r = 16, t = 4, b = 4))
        lanNoteText()
        val etUser = Ui.input(this, "tunnelix", prefs.localProxyUser)
        inputBlock(credBlock, "Proxy user", etUser); watch(etUser) { prefs.localProxyUser = it.trim() }
        lanPass = Ui.input(this, "password", prefs.localProxyPass)
        inputBlock(credBlock, "Proxy password", lanPass); watch(lanPass) { prefs.localProxyPass = it }
        credBlock.visibility = if (prefs.localProxyAuth) View.VISIBLE else View.GONE
        lanBlock.addView(credBlock)
        lanBlock.visibility = if (prefs.localProxyLan) View.VISIBLE else View.GONE
        proxyBlock.addView(lanBlock)
        proxyBlock.addView(Ui.divider(this))
        proxyBlock.addView(settingRow("Copy proxy address", null, Ui.icon(this, R.drawable.ic_content_copy, p.dim, 20)) {
            copy("${if (prefs.localProxyLan) (lanAddress() ?: "127.0.0.1") else "127.0.0.1"}:${prefs.localProxyPort}")
        })
        proxyBlock.visibility = if (prefs.proxyMode) View.VISIBLE else View.GONE
        sec.addView(proxyBlock)
        updateHint()
    }

    private fun lanAddress(): String? = try {
        java.net.NetworkInterface.getNetworkInterfaces().toList().filter { it.isUp && !it.isLoopback && !it.name.startsWith("tun") }
            .flatMap { it.inetAddresses.toList() }.firstOrNull { it is java.net.Inet4Address && it.isSiteLocalAddress }?.hostAddress
    } catch (_: Exception) { null }

    private lateinit var lanPass: android.widget.EditText

    // ---------- v1.3: direct (bypass) list

    private fun buildBypassSettings(v: LinearLayout) {
        val sec = section(v, "Direct (bypass) list", R.drawable.ic_public, p.orange)
        val block = Ui.vbox(this)
        sec.addView(settingRow("Bypass the tunnel", "Matching addresses go out directly instead of through the VPN – VPN and proxy mode",
            Toggle(this, prefs.bypassEnabled) { prefs.bypassEnabled = it; Anim.show(block, it) }))
        block.addView(Ui.divider(this))
        block.addView(settingRow("Iran preset", "All *.ir sites and Iranian IP ranges (${com.tunnelix.core.BypassRules.iranCidrs.size} ranges) go direct",
            Toggle(this, prefs.bypassIran) { prefs.bypassIran = it }))
        block.addView(Ui.divider(this))
        val status = Ui.text(this, "", 12f, p.dim)
        fun check(t: String) {
            val r = com.tunnelix.core.BypassRules.parse(t, false)
            status.setTextColor(if (r.invalid.isEmpty()) p.dim else p.red)
            status.text = if (r.invalid.isEmpty()) "One rule per line (or comma separated): 192.168.*  10.10.*  1.2.3.0/24  5.6.7.8  *.ir  example.com"
                else "Not understood: " + r.invalid.take(5).joinToString("  ")
        }
        val et = Ui.input(this, "192.168.*\n10.10.*\n*.ir\nexample.com", prefs.bypassList,
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS, mono = true).apply {
            minLines = 3; maxLines = 10; gravity = Gravity.TOP or Gravity.START
        }
        inputBlock(block, "Rules", et); watch(et) { prefs.bypassList = it; check(it) }
        block.addView(status, lp(MP, WC, l = 16, r = 16, t = 2, b = 6))
        block.addView(Ui.text(this, "Notes: IP rules work in every mode. Domain rules work fully in proxy mode; in VPN mode (Android 10+) they apply to apps that use the system proxy (browsers and most apps). Reconnect to apply changes.", 12f, p.faint).apply { setLineSpacing(0f, 1.25f) },
            lp(MP, WC, l = 16, r = 16, b = 12))
        check(prefs.bypassList)
        block.visibility = if (prefs.bypassEnabled) View.VISIBLE else View.GONE
        sec.addView(block)
    }

    // ---------- v1.2: per-app routing

    private lateinit var appFilterSummary: TextView

    private fun buildAppFilterSettings(v: LinearLayout) {
        val sec = section(v, "Apps using the tunnel", R.drawable.ic_apps, p.green)
        val pickRow = Ui.vbox(this)
        lateinit var seg: LinearLayout
        val modes = listOf("all", "allow", "block")
        seg = segmented(listOf("All apps" to R.drawable.ic_public, "Only" to R.drawable.ic_check_circle, "Except" to R.drawable.ic_cancel), modes.indexOf(prefs.appFilterMode).coerceAtLeast(0)) { i ->
            prefs.appFilterMode = modes[i]; styleSegmented(seg, i); slideSegment(seg, i); Anim.show(pickRow, i != 0); updateAppFilterSummary()
            if (VpnHub.state != VpnState.DISCONNECTED && !prefs.proxyMode) toast("Reconnect to apply")
        }
        sec.addView(seg, lp(MP, WC, l = 12, r = 12, t = 12))
        appFilterSummary = Ui.text(this, "", 12.5f, p.dim)
        sec.addView(appFilterSummary, lp(MP, WC, l = 16, r = 16, t = 10, b = 12))
        pickRow.addView(Ui.divider(this))
        pickRow.addView(settingRow("Choose apps", null, valueChip("Select")) { appPicker() })
        pickRow.visibility = if (prefs.appFilterMode == "all") View.GONE else View.VISIBLE
        sec.addView(pickRow)
        updateAppFilterSummary()
    }

    private fun updateAppFilterSummary() {
        if (!::appFilterSummary.isInitialized) return
        val n = prefs.appFilterSet().size
        appFilterSummary.text = when (prefs.appFilterMode) {
            "allow" -> if (n == 0) "Only the selected apps use the VPN – none selected yet, so every app is used." else "Only $n selected app(s) go through the VPN; everything else uses your normal connection."
            "block" -> if (n == 0) "Selected apps bypass the VPN – none selected yet." else "$n selected app(s) bypass the VPN; all other apps use it."
            else -> "Every app goes through the VPN."
        } + if (prefs.proxyMode) "\n(Applies in VPN mode only – in proxy mode each app decides itself.)" else ""
    }

    private class AppItem(val pkg: String, val label: String, val system: Boolean, val icon: android.graphics.drawable.Drawable?)

    /** Searchable, checkable list of installed apps. Loads in the background. */
    private fun appPicker() {
        val d = Dialog(this)
        val v = Ui.vbox(this, 18).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        val top = Ui.hbox(this)
        val tc = Ui.vbox(this)
        tc.addView(Ui.title(this, if (prefs.appFilterMode == "allow") "Apps that use the VPN" else "Apps that bypass the VPN", 18f))
        val count = Ui.text(this, "", 12.5f, p.dim)
        tc.addView(count, lp(MP, WC, t = 3))
        top.addView(tc, lp(0, WC, 1f))
        v.addView(top)
        val search = Ui.input(this, "Search apps", "")
        v.addView(search, lp(MP, WC, t = 12))
        val sysRow = settingRow("Show system apps", null, null, compact = true)
        v.addView(sysRow)
        val selected = prefs.appFilterSet().toMutableSet()
        var all: List<AppItem> = emptyList()
        var shown: List<AppItem> = emptyList()
        val spin = ProgressBar(this).apply { isIndeterminate = true; indeterminateTintList = ColorStateList.valueOf(p.accent) }
        val lv = ListView(this).apply { divider = null; selector = ColorDrawable(Color.TRANSPARENT); cacheColorHint = Color.TRANSPARENT; visibility = View.GONE }
        val adapter = object : BaseAdapter() {
            override fun getCount() = shown.size
            override fun getItem(i: Int) = shown[i]
            override fun getItemId(i: Int) = i.toLong()
            override fun getView(i: Int, cv: View?, parent: ViewGroup?): View {
                val row = (cv as? LinearLayout) ?: Ui.hbox(this@MainActivity).apply {
                    setPadding(dp(8), dp(9), dp(8), dp(9)); layoutParams = AbsListView.LayoutParams(MP, WC)
                    addView(ImageView(context), LinearLayout.LayoutParams(dp(36), dp(36)))
                    val c = Ui.vbox(context)
                    c.addView(Ui.text(context, "", 14.5f, p.text, bold = true).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.END })
                    c.addView(Ui.text(context, "", 11.5f, p.dim).apply { maxLines = 1; ellipsize = TextUtils.TruncateAt.MIDDLE }, lp(MP, WC, t = 2))
                    addView(c, lp(0, WC, 1f, l = 12, r = 8))
                    addView(FrameLayout(context).apply { addView(Ui.icon(context, R.drawable.ic_check, Color.WHITE, 15), FrameLayout.LayoutParams(dp(15), dp(15), Gravity.CENTER)) }, LinearLayout.LayoutParams(dp(24), dp(24)))
                }
                val a = shown[i]
                (row.getChildAt(0) as ImageView).setImageDrawable(a.icon)
                val c = row.getChildAt(1) as LinearLayout
                (c.getChildAt(0) as TextView).text = a.label
                (c.getChildAt(1) as TextView).text = a.pkg + if (a.system) "  ·  system" else ""
                val box = row.getChildAt(2) as FrameLayout
                val on = a.pkg in selected
                box.background = if (on) Ui.gradient(p.accent, p.accent2, 7f) else Ui.round(Color.TRANSPARENT, 7f, p.faint, 1.6f)
                box.getChildAt(0).visibility = if (on) View.VISIBLE else View.INVISIBLE
                row.background = Ui.ripple(null, 12f)
                return row
            }
        }
        lv.adapter = adapter
        fun filter() {
            val q = search.text.toString().trim().lowercase()
            shown = all.filter { (prefs.appShowSystem || !it.system || it.pkg in selected) && (q.isEmpty() || it.label.lowercase().contains(q) || it.pkg.contains(q)) }
                .sortedWith(compareBy<AppItem> { it.pkg !in selected }.thenBy { it.label.lowercase() })
            count.text = "${selected.size} selected  ·  ${shown.size} shown"
            adapter.notifyDataSetChanged()
        }
        sysRow.addView(Toggle(this, prefs.appShowSystem) { prefs.appShowSystem = it; filter() })
        lv.setOnItemClickListener { _, view, i, _ ->
            val a = shown[i]
            if (!selected.remove(a.pkg)) selected += a.pkg
            adapter.notifyDataSetChanged(); count.text = "${selected.size} selected  ·  ${shown.size} shown"
            ((view as? LinearLayout)?.getChildAt(2))?.let { Anim.pop(it) }
        }
        watch(search) { filter() }
        val box = FrameLayout(this)
        box.addView(spin, FrameLayout.LayoutParams(dp(32), dp(32), Gravity.CENTER))
        box.addView(lv, FrameLayout.LayoutParams(MP, MP))
        v.addView(box, lp(MP, 0, 1f, t = 6))
        val btns = Ui.hbox(this).apply { gravity = Gravity.END }
        btns.addView(Ui.button(this, "Clear", primary = false) { selected.clear(); filter() })
        btns.addView(View(this), lp(0, 1, 1f))
        btns.addView(Ui.button(this, "Cancel", primary = false) { d.dismiss() })
        btns.addView(Ui.button(this, "Save", R.drawable.ic_check) {
            selected.remove(packageName)
            prefs.setAppFilterSet(selected); updateAppFilterSummary(); d.dismiss()
            if (VpnHub.state != VpnState.DISCONNECTED && !prefs.proxyMode) toast("Saved – reconnect to apply")
        }, lp(WC, WC, l = 8))
        v.addView(btns, lp(MP, WC, t = 12))
        d.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        d.setContentView(v)
        d.window?.apply {
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT)); setWindowAnimations(R.style.SheetAnim)
            setLayout((resources.displayMetrics.widthPixels * 0.94f).toInt().coerceAtMost(dp(560)), (resources.displayMetrics.heightPixels * 0.86f).toInt())
        }
        d.show()
        Thread {
            val pm = packageManager
            val launch = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            @Suppress("DEPRECATION")
            val launchable = try { pm.queryIntentActivities(launch, 0).map { it.activityInfo.packageName }.toSet() } catch (_: Exception) { emptySet() }
            @Suppress("DEPRECATION")
            val apps = try { pm.getInstalledApplications(0) } catch (_: Exception) { emptyList() }
            val items = apps.filter { it.packageName != packageName }.map { ai ->
                val sys = (ai.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0 && ai.packageName !in launchable
                AppItem(ai.packageName, try { pm.getApplicationLabel(ai).toString() } catch (_: Exception) { ai.packageName }, sys,
                    try { pm.getApplicationIcon(ai) } catch (_: Exception) { null })
            }
            runOnUiThread {
                all = items; spin.visibility = View.GONE; lv.visibility = View.VISIBLE; filter()
                Anim.enter(lv, 0, 10f)
            }
        }.start()
    }

    @Suppress("BatteryLife")
    private fun requestBatteryExemption() {
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        if (pm.isIgnoringBatteryOptimizations(packageName)) { toast("Already allowed to run in background"); return }
        try { startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName"))) }
        catch (_: Exception) { try { startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) } catch (e: Exception) { toast("Cannot open battery settings") } }
    }

    // =================================================================== LOGS

    private var logsTab = 0
    private lateinit var statusPane: View
    private lateinit var logPane: View
    private lateinit var logsSeg: LinearLayout

    private fun segmented(options: List<Pair<String, Int>>, selected: Int, onSelect: (Int) -> Unit): LinearLayout {
        val seg = Ui.hbox(this).apply { background = Ui.round(p.surface2, 14f, p.stroke, 1f); setPadding(dp(4), dp(4), dp(4), dp(4)) }
        options.forEachIndexed { i, (label, ic) ->
            val compact = options.size >= 4
            val b = Ui.hbox(this).apply { gravity = Gravity.CENTER; setPadding(0, dp(10), 0, dp(10)); setOnClickListener { onSelect(i) } }
            b.addView(Ui.icon(this, ic, p.dim, 16).apply { if (compact) visibility = View.GONE })
            b.addView(Ui.text(this, label, if (compact) 13f else 13.5f, p.text, bold = true).apply { maxLines = 1 }, lp(WC, WC, l = if (compact) 0 else 6))
            seg.addView(b, lp(0, WC, 1f))
        }
        styleSegmented(seg, selected)
        return seg
    }

    /** Slides the selected highlight of a segmented control from the old to the new item. */
    private fun slideSegment(seg: LinearLayout, to: Int) {
        if (Anim.off) return
        val old = seg.tag as? Int
        seg.tag = to
        if (old == null || old == to) return
        val a = seg.getChildAt(old) ?: return; val b = seg.getChildAt(to) ?: return
        if (a.width == 0) return
        b.translationX = (a.left - b.left).toFloat()
        b.animate().translationX(0f).setDuration(260).setInterpolator(Anim.EMPHASIZED).start()
        for (k in 0 until (b as LinearLayout).childCount) { val c = b.getChildAt(k); c.translationX = (b.left - a.left).toFloat(); c.animate().translationX(0f).setDuration(260).setInterpolator(Anim.EMPHASIZED).start() }
    }

    private fun styleSegmented(seg: LinearLayout, selected: Int) {
        if (seg.tag == null) seg.tag = selected
        for (i in 0 until seg.childCount) {
            val b = seg.getChildAt(i) as LinearLayout
            val sel = i == selected
            b.background = if (sel) Ui.gradient(p.accent, p.accent2, 11f, android.graphics.drawable.GradientDrawable.Orientation.LEFT_RIGHT) else Ui.ripple(null, 11f)
            (b.getChildAt(0) as ImageView).setColorFilter(if (sel) Color.WHITE else p.dim)
            (b.getChildAt(1) as TextView).setTextColor(if (sel) Color.WHITE else p.text)
        }
    }

    private fun showLogsTab(i: Int) {
        val prev = logsTab
        logsTab = i
        styleSegmented(logsSeg, i)
        val panes = listOf(statusPane, logPane, reqPane)
        val show = panes[i]
        // the panes are stacked in a FrameLayout, so the old and the new pane overlap while they animate
        val from = panes.getOrNull(prev)?.takeIf { it !== show && it.visibility == View.VISIBLE }
        panes.forEach { if (it !== show && it !== from) Anim.hideNow(it) }
        Anim.switchPage(from, show, i > prev)
        slideSegment(logsSeg, i)
        when (i) { 0 -> updateStatusCard(); 1 -> scrollLogToEnd(); else -> v2.refreshRequests() }
    }

    private fun buildLogs(): View {
        val frame = Ui.vbox(this)
        logsSeg = segmented(listOf("Status" to R.drawable.ic_info, "Log" to R.drawable.ic_description, "Requests" to R.drawable.ic_swap), logsTab) { showLogsTab(it) }
        frame.addView(logsSeg, lp(MP, WC, l = 16, r = 16, t = 6, b = 12))

        // ---------- STATUS pane: one big card
        val sv = ScrollView(this).apply { isVerticalScrollBarEnabled = false; isFillViewport = true }
        val sc = Ui.vbox(this).apply { setPadding(dp(16), 0, dp(16), dp(20)) }
        sv.addView(sc)
        val card = Ui.card(this, 24)
        val top = Ui.hbox(this)
        statusDot = View(this).apply { background = Ui.round(p.faint, 11f) }
        top.addView(statusDot, LinearLayout.LayoutParams(dp(22), dp(22)))
        val tc = Ui.vbox(this)
        tc.addView(Ui.caption(this, "Current status"))
        statusBig = Ui.text(this, "Disconnected", 34f, p.text, bold = true)
        tc.addView(statusBig, lp(MP, WC, t = 6))
        top.addView(tc, lp(0, WC, 1f, l = 16))
        card.addView(top)
        statusSub = Ui.text(this, "", 15f, p.dim)
        card.addView(statusSub, lp(MP, WC, t = 12))
        statusGrid = Ui.vbox(this)
        card.addView(statusGrid, lp(MP, WC, t = 16))
        sc.addView(card)
        // v1.5: lifetime usage of the app (all protocols)
        val life = Ui.card(this, 16)
        val lh0 = Ui.hbox(this)
        lh0.addView(Ui.caption(this, "Total used by the app"), lp(0, WC, 1f))
        lh0.addView(Ui.text(this, "Reset", 13f, p.accent, bold = true).apply {
            setPadding(dp(8), dp(4), dp(8), dp(4)); background = Ui.ripple(null, 10f)
            setOnClickListener { confirm("Reset the lifetime upload/download totals?", "Reset") { Lifetime.reset(); updateStatusCard() } }
        })
        life.addView(lh0)
        val lrow = Ui.hbox(this)
        lifeDl = Ui.text(this, "", 18f, p.green, bold = true); lifeUl = Ui.text(this, "", 18f, p.accent, bold = true)
        val lc1 = Ui.vbox(this); lc1.addView(Ui.text(this, "Download", 12f, p.dim)); lc1.addView(lifeDl, lp(MP, WC, t = 2))
        val lc2 = Ui.vbox(this); lc2.addView(Ui.text(this, "Upload", 12f, p.dim)); lc2.addView(lifeUl, lp(MP, WC, t = 2))
        lrow.addView(lc1, lp(0, WC, 1f)); lrow.addView(lc2, lp(0, WC, 1f))
        life.addView(lrow, lp(MP, WC, t = 8))
        lifeSince = Ui.text(this, "", 11.5f, p.faint)
        life.addView(lifeSince, lp(MP, WC, t = 6))
        sc.addView(life, lp(MP, WC, t = 12))
        val sa = Ui.hbox(this)
        sa.addView(Ui.button(this, "Copy status", R.drawable.ic_content_copy, primary = false) { copy(VpnHub.statusReport()) }, lp(0, WC, 1f, r = 5))
        sa.addView(Ui.button(this, "Save log", R.drawable.ic_save) { saveLog() }, lp(0, WC, 1f, l = 5))
        sc.addView(sa, lp(MP, WC, t = 14))
        statusPane = sv
        val stack = FrameLayout(this)
        frame.addView(stack, lp(MP, 0, 1f))
        stack.addView(sv, FrameLayout.LayoutParams(MP, MP))

        // ---------- LOG pane
        val lpane = Ui.vbox(this).apply { setPadding(dp(16), 0, dp(16), dp(14)) }
        val actions = Ui.hbox(this)
        actions.addView(Ui.button(this, "Save", R.drawable.ic_save) { saveLog() }, lp(0, WC, 1f, r = 5))
        actions.addView(Ui.button(this, "Copy", R.drawable.ic_content_copy, primary = false) { copy(VpnHub.statusReport() + "\n\n" + VpnHub.allLogs()) }, lp(0, WC, 1f, l = 5, r = 5))
        actions.addView(Ui.button(this, "Clear", R.drawable.ic_delete, primary = false) { VpnHub.clearLogs() }, lp(0, WC, 1f, l = 5))
        lpane.addView(actions)
        val lh = Ui.hbox(this)
        lh.addView(Ui.title(this, "Connection log", 17f), lp(0, WC, 1f))
        lh.addView(Ui.text(this, "Auto-scroll", 13f, p.dim), lp(WC, WC, r = 8))
        lh.addView(Toggle(this, autoScroll) { autoScroll = it; if (it) scrollLogToEnd() })
        lpane.addView(lh, lp(MP, WC, t = 16, b = 10))
        logScroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = true; isFillViewport = true
            background = Ui.round(if (p.dark) 0xFF070A11.toInt() else 0xFF0F172A.toInt(), 18f)
        }
        logText = Ui.text(this, "", 11.5f, 0xFFCBD5E1.toInt(), mono = true).apply {
            setTextIsSelectable(true); setLineSpacing(0f, 1.25f); setPadding(dp(14), dp(14), dp(14), dp(14))
        }
        logScroll.addView(logText)
        lpane.addView(logScroll, lp(MP, 0, 1f))
        logPane = lpane
        stack.addView(lpane, FrameLayout.LayoutParams(MP, MP))
        reqPane = v2.buildRequests()
        stack.addView(reqPane, FrameLayout.LayoutParams(MP, MP))
        statusPane.visibility = View.GONE; logPane.visibility = View.GONE; reqPane.visibility = View.GONE
        logsTab = logsTab.coerceIn(0, 2)
        listOf(statusPane, logPane, reqPane)[logsTab].visibility = View.VISIBLE
        styleSegmented(logsSeg, logsTab)
        return frame
    }

    private fun updateStatusCard() {
        if (pages[3] == null) return
        val st = VpnHub.state
        val col = when (st) { VpnState.CONNECTED -> p.green; VpnState.DISCONNECTED -> p.faint; else -> p.orange }
        statusDot.background = Ui.round(col, 11f).apply { setStroke(dp(5), col.alpha(0.25f)) }
        statusBig.text = st.label
        statusBig.setTextColor(if (st == VpnState.DISCONNECTED) p.text else col)
        val i = VpnHub.info
        statusSub.text = when {
            st == VpnState.CONNECTED -> "${VpnHub.serverName}  ·  ${Fmt.duration(System.currentTimeMillis() - VpnHub.connectedSince)}"
            st != VpnState.DISCONNECTED && VpnHub.killSwitchActive -> "${VpnHub.serverName}  ·  kill switch: internet blocked"
            st != VpnState.DISCONNECTED -> VpnHub.serverName
            VpnHub.lastError != null -> "Last error: ${VpnHub.lastError}"
            else -> "Not connected"
        }
        lifeDl.text = Fmt.bytes(Lifetime.rx); lifeUl.text = Fmt.bytes(Lifetime.tx)
        lifeSince.text = "Σ ${Fmt.bytes(Lifetime.rx + Lifetime.tx)}  ·  since " + SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date(Lifetime.since)) +
            "  ·  configs on device: ${Fmt.bytes(Store.storageBytes())}"
        statusGrid.removeAllViews()
        fun row(k: String, value: String, valueColor: Int = p.text) {
            val r = Ui.hbox(this).apply { setPadding(0, dp(12), 0, dp(12)) }
            r.addView(Ui.text(this, k, 15f, p.dim), lp(dp(112), WC).apply { width = dp(112) })
            r.addView(Ui.text(this, value, 16f, valueColor, bold = true).apply { setTextIsSelectable(true) }, lp(0, WC, 1f))
            statusGrid.addView(Ui.divider(this))
            statusGrid.addView(r)
        }
        if (VpnHub.kind == "v2" && st == VpnState.CONNECTED) {
            row("Type", "V2Ray (Xray-core)", p.accent)
            row("Mode", if (VpnHub.proxyEndpoint.isNotEmpty()) "Local proxy" else "VPN")
            if (VpnHub.proxyEndpoint.isNotEmpty()) row("Proxy", "SOCKS5 / HTTP  ${VpnHub.proxyEndpoint}", p.accent)
            VpnHub.v2Info.lines().filter { it.contains(':') }.forEach { l -> row(l.substringBefore(':').trim(), l.substringAfter(':').trim()) }
            row("Requests", VpnHub.requestCount.toString())
            row("Download", "${Fmt.rate(VpnHub.rxRate)}   ·   ${Fmt.bytes(VpnHub.rxTotal)}", p.green)
            row("Upload", "${Fmt.rate(VpnHub.txRate)}   ·   ${Fmt.bytes(VpnHub.txTotal)}", p.accent)
            return
        }
        if (prefs.homeTab == "v2" && st == VpnState.DISCONNECTED) {
            row("Mode", if (prefs.proxyMode) "Local proxy (when connected)" else "VPN")
            val s = V2Store.selected()
            row("Selected", s?.let { "${it.name} (${it.protocolLabel})" } ?: "none")
            if (s != null) row("Real delay", when { s.delayMs > 0 -> "${s.delayMs} ms"; s.delayMs == -2 -> "✗ failed"; else -> "not tested" },
                when { s.delayMs > 0 -> p.green; s.delayMs == -2 -> p.red; else -> p.text })
            row("Total data", "↓ ${Fmt.bytes(VpnHub.rxTotal)}   ↑ ${Fmt.bytes(VpnHub.txTotal)}")
            return
        }
        row("Mode", if (VpnHub.proxyEndpoint.isNotEmpty()) "Local proxy" else if (prefs.proxyMode) "Local proxy (when connected)" else "VPN" +
            when (prefs.appFilterMode) { "allow" -> "  ·  ${prefs.appFilterSet().size} app(s) only"; "block" -> "  ·  ${prefs.appFilterSet().size} app(s) excluded"; else -> "" })
        if (VpnHub.proxyEndpoint.isNotEmpty()) row("Proxy", "SOCKS5 / HTTP  ${VpnHub.proxyEndpoint}", p.accent)
        row("Protocol", protoLabel(if (i != null) VpnHub.protocol else prefs.classicProto), p.accent)
        if (i != null) {
            row("Server IP", (i.serverAddress?.hostAddress ?: "-") + if (prefs.proxyEnabled) " (proxy)" else "")
            row("Local IPv4", i.localIPv4?.hostAddress ?: "-")
            i.localIPv6?.let { row("Local IPv6", it.hostAddress ?: "") }
            row("DNS", i.dnsServers.joinToString(", ") { it.hostAddress ?: "" })
            row("MTU", i.mtu.toString())
            row(if (VpnHub.protocol == PROTO_L2TP) "Security" else "TLS", "${i.tlsProtocol}  ·  ${i.cipherSuite}")
            if (VpnHub.protocol != PROTO_L2TP) row("SNI", i.sni ?: "(none)")
            row("Auth", i.auth)
            row("Download", "${Fmt.rate(VpnHub.rxRate)}   ·   ${Fmt.bytes(VpnHub.rxTotal)}", p.green)
            row("Upload", "${Fmt.rate(VpnHub.txRate)}   ·   ${Fmt.bytes(VpnHub.txTotal)}", p.accent)
        } else {
            val s = prefs.selectedServer()
            row("Selected", s?.let { "${it.name} (${it.shownAddress})" } ?: "none")
            if (s != null) row("Last attempt", when (s.status) { LastStatus.OK -> "✓ worked"; LastStatus.FAILED -> "✗ failed"; else -> "not tried" } +
                (if (s.statusNote.isNotEmpty()) " – ${s.statusNote}" else ""), when (s.status) { LastStatus.OK -> p.green; LastStatus.FAILED -> p.red; else -> p.text })
            row("Total data", "↓ ${Fmt.bytes(VpnHub.rxTotal)}   ↑ ${Fmt.bytes(VpnHub.txTotal)}")
        }
    }

    private fun styledLine(line: String): CharSequence {
        val sb = SpannableStringBuilder(line)
        val lv = line.indexOf(" [")
        if (lv > 0 && line.length > lv + 4) {
            sb.setSpan(ForegroundColorSpan(0xFF64748B.toInt()), 0, lv, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            val c = when (line[lv + 2]) { 'E' -> 0xFFF87171.toInt(); 'W' -> 0xFFFBBF24.toInt(); 'D' -> 0xFF7C8AA5.toInt(); else -> 0xFF60A5FA.toInt() }
            sb.setSpan(ForegroundColorSpan(c), lv + 1, lv + 4, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            if (line[lv + 2] == 'E') sb.setSpan(ForegroundColorSpan(0xFFFCA5A5.toInt()), lv + 4, line.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        return sb
    }

    private fun reloadLog() {
        if (pages[3] == null) return
        val lines = VpnHub.allLogs().split('\n').filter { it.isNotEmpty() }.takeLast(MAX_LOG_LINES_SHOWN)
        val sb = SpannableStringBuilder()
        lines.forEach { sb.append(styledLine(it)).append('\n') }
        logText.text = sb
        logLinesShown = lines.size
        if (lines.isEmpty()) logText.text = "No log entries yet."
        scrollLogToEnd()
    }

    private fun scrollLogToEnd() { if (pages[3] != null && autoScroll) logScroll.post { logScroll.scrollTo(0, logText.height) } }

    internal fun saveRequests() {
        val name = "tunnelix-requests-" + SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date()) + ".txt"
        val i = Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("text/plain").putExtra(Intent.EXTRA_TITLE, name)
        try { startActivityForResult(i, REQ_SAVE_REQ) } catch (e: Exception) { toast("No file picker available") }
    }

    private fun saveLog() {
        val name = "tunnelix-log-" + SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date()) + ".txt"
        val i = Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("text/plain").putExtra(Intent.EXTRA_TITLE, name)
        try { startActivityForResult(i, REQ_SAVE_LOG) } catch (e: Exception) { toast("No file picker available") }
    }

    // =================================================================== VpnHub.Listener

    override fun onState() {
        val st = VpnHub.state
        val col = when (st) { VpnState.CONNECTED -> p.green; VpnState.DISCONNECTED -> p.faint; else -> p.orange }
        if (::headerDot.isInitialized) {
            headerDot.background = Ui.round(col, 4f)
            Anim.swapText(headerState, if (st == VpnState.CONNECTED) (if (VpnHub.proxyEndpoint.isNotEmpty()) "Proxy · " else "Connected · ") + VpnHub.serverName else st.label)
        }
        updateHero()
        if (pages[0] != null) { serverAdapter.notifyDataSetChanged(); if (prefs.homeTab == "v2") v2.refresh() }
        updateStatusCard()
    }

    override fun onStats() {
        if (pages[0] != null) {
            dlRate.text = Fmt.rate(VpnHub.rxRate); ulRate.text = Fmt.rate(VpnHub.txRate)   // instant (no tween → no lag)
            dlTotal.text = "Total ${Fmt.bytes(VpnHub.rxTotal)}"; ulTotal.text = "Total ${Fmt.bytes(VpnHub.txTotal)}"
            if (VpnHub.state == VpnState.CONNECTED) {
                Anim.show(heroTimer, true)
                heroTimer.text = Fmt.duration(System.currentTimeMillis() - VpnHub.connectedSince)
            }
        }
        if (page == 3) updateStatusCard()
    }

    override fun onLog(line: String) {
        if (pages[3] == null) return
        if (logLinesShown == 0) logText.text = ""
        if (logLinesShown >= MAX_LOG_LINES_SHOWN * 2) { reloadLog(); return }
        logText.append(styledLine(line)); logText.append("\n")
        logLinesShown++
        if (page == 3 && logsTab == 1) scrollLogToEnd()
    }

    override fun onRequests() { if (pages[3] != null && page == 3 && logsTab == 2) v2.refreshRequests() }

    override fun onLogCleared() { if (pages[3] != null) { logText.text = "No log entries yet."; logLinesShown = 0 } }

    // =================================================================== results / helpers

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (wg.onActivityResult(requestCode, resultCode, data)) return
        if (scanner.onActivityResult(requestCode, resultCode, data)) return
        when (requestCode) {
            REQ_VPN -> {
                val id = pendingConnectId; pendingConnectId = null
                if (resultCode == RESULT_OK && id != null) { if (pendingKind == "v2") V2VpnService.connect(this, id) else SstpVpnService.connect(this, id) }
                else if (resultCode != RESULT_OK) toast("VPN permission was not granted")
            }
            REQ_OVPN -> {
                val uri = data?.data ?: return
                if (resultCode != RESULT_OK) return
                try {
                    val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: throw java.io.IOException("cannot read the file")
                    if (bytes.size > 512 * 1024) throw java.io.IOException("file is too large for an OpenVPN profile")
                    var name = ""
                    contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c -> if (c.moveToFirst()) name = c.getString(0) ?: "" }
                    openHome(PROTO_OVPN)
                    ovpnDialog(null, String(bytes, Charsets.UTF_8), name)
                } catch (e: Exception) { toast("Import failed: ${e.message}") }
            }
            REQ_QR_SCAN -> {
                val text = data?.getStringExtra(QrScanActivity.EXTRA_TEXT)
                if (resultCode == RESULT_OK && !text.isNullOrBlank()) {
                    if (WgServers.looksLike(text)) { openHome(PROTO_WG); wg.addText(text, "QR code") }
                    else { openHome("v2"); v2.addQrCodes(listOf(text), "") }
                }
            }
            REQ_QR_IMAGE -> {
                val uri = data?.data ?: return
                if (resultCode != RESULT_OK) return
                Thread {
                    val r = runCatching { Qr.decodeUri(this, uri) }
                    runOnUiThread {
                        r.onSuccess { codes ->
                            val wgCodes = codes.filter { c -> WgServers.looksLike(c) }
                            if (wgCodes.isNotEmpty()) { openHome(PROTO_WG); wg.addText(wgCodes.joinToString("\n"), "QR code") }
                            if (wgCodes.size < codes.size || codes.isEmpty()) { if (wgCodes.isEmpty()) openHome("v2"); v2.addQrCodes(codes - wgCodes.toSet(), "in the picture") }
                        }
                            .onFailure { toast("Cannot read the picture: ${it.message}") }
                    }
                }.start()
            }
            REQ_SAVE_REQ -> {
                val uri = data?.data ?: return
                if (resultCode != RESULT_OK) return
                try {
                    contentResolver.openOutputStream(uri)?.use { it.write((v2.requestsText() + "\n").toByteArray()) }
                    toast("Requests saved")
                } catch (e: Exception) { toast("Save failed: ${e.message}") }
            }
            REQ_SAVE_LOG -> {
                val uri = data?.data ?: return
                if (resultCode != RESULT_OK) return
                try {
                    contentResolver.openOutputStream(uri)?.use {
                        it.write(("==== Tunnelix log ====\n" + VpnHub.statusReport() + "\n\n" + VpnHub.allLogs() + "\n").toByteArray())
                    }
                    toast("Log saved"); VpnHub.i("Log saved to $uri")
                } catch (e: Exception) { toast("Save failed: ${e.message}") }
            }
        }
    }

    internal fun confirm(msg: String, action: String, onYes: () -> Unit) {
        AlertDialog.Builder(this, if (p.dark) android.R.style.Theme_Material_Dialog_Alert else android.R.style.Theme_Material_Light_Dialog_Alert)
            .setMessage(msg).setPositiveButton(action) { _, _ -> onYes() }.setNegativeButton("Cancel", null).show()
    }

    internal fun copy(s: String) {
        (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("Tunnelix", s))
        toast("Copied")
    }

    internal fun hideKeyboard() {
        currentFocus?.let { (getSystemService(Context.INPUT_METHOD_SERVICE) as android.view.inputmethod.InputMethodManager).hideSoftInputFromWindow(it.windowToken, 0) }
    }

    internal fun toast(s: String) = Toast.makeText(this, s, Toast.LENGTH_SHORT).show()

    internal fun openUrl(url: String) {
        try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } catch (_: Exception) { copy(url); toast("No browser found – link copied") }
    }

    // =================================================================== updates (GitHub releases)

    private var updateStatus: TextView? = null
    private var updateChecking = false

    /** [manual]: from the Settings button – always answers. Automatic (app start): only when an update exists and "Later" has expired. */
    private fun checkForUpdate(manual: Boolean) {
        if (updateChecking) return
        if (!manual && System.currentTimeMillis() < prefs.updateSnoozeUntil) return
        updateChecking = true
        if (manual) updateStatus?.text = "Checking GitHub for a new release…"
        Thread {
            val res = runCatching { Updater.latest(prefs) }
            runOnUiThread {
                updateChecking = false
                if (isFinishing) return@runOnUiThread
                val r = res.getOrNull()
                val cur = Updater.installed(this)
                when {
                    r == null -> { if (manual) updateStatus?.text = "Could not check: ${res.exceptionOrNull()?.message}" }
                    !Updater.newer(r.version, cur) -> { if (manual) updateStatus?.text = "You have the latest version ($cur)." }
                    else -> { updateStatus?.text = "Tunnelix ${r.version} is available."; updateDialog(r, cur) }
                }
            }
        }.start()
    }

    private fun updateDialog(r: Updater.Release, cur: String) {
        val d = Dialog(this)
        val v = Ui.vbox(this, 22).apply { background = Ui.round(p.surface, 26f, p.stroke, 1f) }
        v.addView(Ui.title(this, "Update available", 20f))
        v.addView(Ui.text(this, "Tunnelix ${r.version} is out – you have $cur.", 14f, p.dim), lp(MP, WC, t = 6))
        val notes = r.notes.lines().map { it.trim().removePrefix("#").removePrefix("#").removePrefix("#").trim().replace("**", "").replace("`", "") }
            .filter { it.isNotEmpty() && !it.startsWith(">") }.joinToString("\n").take(900)
        if (notes.isNotEmpty()) {
            val sv = ScrollView(this)
            sv.addView(Ui.text(this, notes, 12.5f, p.text).apply { setLineSpacing(0f, 1.25f) })
            v.addView(sv, lp(MP, if (notes.length > 300) dp(220) else WC, t = 12))
        }
        val status = Ui.text(this, if (r.apkUrl == null) "No installable APK in this release – it opens in the browser." else "${r.apkName} · ${"%.1f".format(r.apkSize / 1048576.0)} MB", 12f, p.faint)
        v.addView(status, lp(MP, WC, t = 12))
        val bar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply { max = 100; visibility = View.GONE; progressTintList = ColorStateList.valueOf(p.accent) }
        v.addView(bar, lp(MP, WC, t = 8))
        val btns = Ui.hbox(this).apply { gravity = Gravity.END }
        btns.addView(Ui.button(this, "Later", primary = false) {
            prefs.updateSnoozeUntil = System.currentTimeMillis() + Updater.SNOOZE_MS
            d.dismiss()
        })
        lateinit var go: View
        go = Ui.button(this, if (r.apkUrl == null) "Open release" else "Download & install", R.drawable.ic_download) {
            if (r.apkUrl == null) { openUrl(r.pageUrl); d.dismiss(); return@button }
            go.isEnabled = false; bar.visibility = View.VISIBLE; bar.isIndeterminate = true
            status.text = "Downloading…"
            Thread {
                try {
                    val f = Updater.download(this, prefs, r) { pct -> runOnUiThread { if (pct >= 0) { bar.isIndeterminate = false; bar.progress = pct; status.text = "Downloading… $pct %" } } }
                    runOnUiThread {
                        status.text = "Downloaded – opening the installer"
                        d.dismiss()
                        try { Updater.install(this, f) } catch (e: Exception) { toast("Could not open the installer: ${e.message}") }
                    }
                } catch (e: Exception) {
                    runOnUiThread { go.isEnabled = true; bar.visibility = View.GONE; status.text = "Download failed: ${e.message}" }
                }
            }.start()
        }
        btns.addView(go, lp(WC, WC, l = 10))
        v.addView(btns, lp(MP, WC, t = 18))
        d.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        d.setContentView(v)
        d.setCancelable(false)
        d.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        d.window?.setWindowAnimations(R.style.DialogAnim)
        d.window?.setLayout((resources.displayMetrics.widthPixels * 0.92f).toInt().coerceAtMost(dp(560)), WindowManager.LayoutParams.WRAP_CONTENT)
        d.show()
    }
}
