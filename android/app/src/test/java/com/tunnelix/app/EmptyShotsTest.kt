package com.tunnelix.app

import android.graphics.Bitmap
import android.graphics.Canvas
import android.os.Looper
import android.view.View
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

/** README screenshots: a fresh install – no servers, subscriptions, logs or connection (build/shots-empty). */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w400dp-h880dp-xxhdpi")
class EmptyShotsTest {
    @Test fun emptyShots() {
        Ui.noAnim = true
        val app = RuntimeEnvironment.getApplication()
        val out = File("build/shots-empty").apply { mkdirs() }
        VpnHub.setState(VpnState.DISCONNECTED); VpnHub.setStateV2(VpnState.DISCONNECTED)
        for (theme in listOf("dark", "light")) {
            app.getSharedPreferences("sstp_settings", 0).edit().clear().putString("theme", theme).putInt("v2SubHours", 0).commit()
            File(app.filesDir, "v2ray.json").delete()
            VpnHub.clearLogs(); VpnHub.clearRequests()
            val ctl = Robolectric.buildActivity(MainActivity::class.java).setup()
            val a = ctl.get()
            val cls = MainActivity::class.java
            val show = cls.getDeclaredMethod("showPage", Int::class.java, Boolean::class.java).apply { isAccessible = true }
            val logsTab = cls.getDeclaredMethod("showLogsTab", Int::class.java).apply { isAccessible = true }
            val setTab = cls.getDeclaredMethod("setHomeTab", String::class.java).apply { isAccessible = true }
            fun snap(name: String) {
                shadowOf(Looper.getMainLooper()).idle()
                val v: View = a.window.decorView
                v.measure(View.MeasureSpec.makeMeasureSpec(1200, View.MeasureSpec.EXACTLY), View.MeasureSpec.makeMeasureSpec(2640, View.MeasureSpec.EXACTLY))
                v.layout(0, 0, 1200, 2640)
                val bmp = Bitmap.createBitmap(1200, 2640, Bitmap.Config.ARGB_8888)
                v.draw(Canvas(bmp))
                File(out, "$theme-$name.png").outputStream().use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
            }
            show.invoke(a, 0, false); setTab.invoke(a, "sstp"); snap("home")
            setTab.invoke(a, "v2"); snap("v2-home")
            setTab.invoke(a, "sstp")
            show.invoke(a, 1, false); snap("discover")
            a.openDiscover("v2"); snap("v2-discover")
            show.invoke(a, 2, false); snap("settings")
            val pages = cls.getDeclaredField("pages").apply { isAccessible = true }.get(a) as Array<*>
            (pages[2] as android.widget.ScrollView).apply { scrollTo(0, getChildAt(0).height) }; snap("settings-end")
            (pages[2] as android.widget.ScrollView).scrollTo(0, 0)
            show.invoke(a, 3, false); logsTab.invoke(a, 0); snap("status")
            logsTab.invoke(a, 1); snap("log")
            ctl.pause().stop().destroy()
        }
    }
}
