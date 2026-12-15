@file:Suppress("DEPRECATION")   // android.hardware.Camera: simple, works on every device down to Android 7

package com.tunnelix.app

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.SurfaceTexture
import android.graphics.drawable.GradientDrawable
import android.hardware.Camera
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.view.Gravity
import android.view.Surface
import android.view.TextureView
import android.view.View
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.TextView
import android.widget.Toast
import java.util.concurrent.atomic.AtomicBoolean

/**
 * v2.2: full-screen camera that reads a QR code (V2Ray share link or subscription address) and returns its text as
 * the extra [EXTRA_TEXT]. Frames are decoded on a worker thread, one at a time; nothing is stored or sent anywhere.
 */
class QrScanActivity : Activity(), TextureView.SurfaceTextureListener {
    companion object { const val EXTRA_TEXT = "text"; private const val REQ_CAM = 1 }

    private lateinit var texture: TextureView
    private lateinit var torchBtn: TextView
    private var cam: Camera? = null
    private var worker: HandlerThread? = null
    private var handler: Handler? = null
    private val busy = AtomicBoolean(false)
    @Volatile private var done = false
    private var torch = false
    private var previewW = 0
    private var previewH = 0

    private fun dp(v: Int) = (v * resources.displayMetrics.density + 0.5f).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        val root = FrameLayout(this).apply { setBackgroundColor(Color.BLACK) }
        texture = TextureView(this).apply { surfaceTextureListener = this@QrScanActivity }
        root.addView(texture, FrameLayout.LayoutParams(-1, -1))
        root.addView(Frame(this), FrameLayout.LayoutParams(-1, -1))
        root.addView(TextView(this).apply {
            text = "Point the camera at a V2Ray QR code"
            setTextColor(Color.WHITE); textSize = 16f; gravity = Gravity.CENTER
            setShadowLayer(6f, 0f, 1f, Color.BLACK)
        }, FrameLayout.LayoutParams(-1, -2, Gravity.TOP).apply { topMargin = dp(72); leftMargin = dp(24); rightMargin = dp(24) })
        fun pill(label: String, onClick: () -> Unit) = TextView(this).apply {
            text = label; setTextColor(Color.WHITE); textSize = 15f; gravity = Gravity.CENTER
            setPadding(dp(22), dp(12), dp(22), dp(12))
            background = GradientDrawable().apply { cornerRadius = dp(24).toFloat(); setColor(0x66000000); setStroke(dp(1), 0x55FFFFFF) }
            setOnClickListener { onClick() }
        }
        torchBtn = pill("Light") { setTorch(!torch) }
        root.addView(torchBtn, FrameLayout.LayoutParams(-2, -2, Gravity.BOTTOM or Gravity.START).apply { leftMargin = dp(24); bottomMargin = dp(40) })
        root.addView(pill("Cancel") { finish() }, FrameLayout.LayoutParams(-2, -2, Gravity.BOTTOM or Gravity.END).apply { rightMargin = dp(24); bottomMargin = dp(40) })
        setContentView(root)
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED)
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAM)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != REQ_CAM) return
        if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) { if (texture.isAvailable) start() }
        else { Toast.makeText(this, "Camera permission is needed to scan QR codes", Toast.LENGTH_LONG).show(); finish() }
    }

    override fun onResume() {
        super.onResume()
        if (texture.isAvailable && checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) start()
    }

    override fun onPause() { stop(); super.onPause() }

    override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) start()
    }
    override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) = fitPreview()
    override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean { stop(); return true }
    override fun onSurfaceTextureUpdated(st: SurfaceTexture) {}

    private fun start() {
        if (cam != null || done) return
        try {
            val info = Camera.CameraInfo()
            var id = 0
            for (i in 0 until Camera.getNumberOfCameras()) { Camera.getCameraInfo(i, info); if (info.facing == Camera.CameraInfo.CAMERA_FACING_BACK) { id = i; break } }
            Camera.getCameraInfo(id, info)
            val c = Camera.open(id)
            val prm = c.parameters
            // a mid-size preview decodes fast and is sharp enough for dense codes
            val size = prm.supportedPreviewSizes.filter { it.width <= 1920 && it.height <= 1080 }
                .minByOrNull { Math.abs(it.width * it.height - 1280 * 720) } ?: prm.previewSize
            prm.setPreviewSize(size.width, size.height)
            previewW = size.width; previewH = size.height
            val modes = prm.supportedFocusModes.orEmpty()
            when {
                Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE in modes -> prm.focusMode = Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE
                Camera.Parameters.FOCUS_MODE_AUTO in modes -> prm.focusMode = Camera.Parameters.FOCUS_MODE_AUTO
            }
            c.parameters = prm
            torchBtn.visibility = if (prm.supportedFlashModes?.contains(Camera.Parameters.FLASH_MODE_TORCH) == true) View.VISIBLE else View.GONE
            val rot = when (windowManager.defaultDisplay.rotation) { Surface.ROTATION_90 -> 90; Surface.ROTATION_180 -> 180; Surface.ROTATION_270 -> 270; else -> 0 }
            c.setDisplayOrientation(if (info.facing == Camera.CameraInfo.CAMERA_FACING_FRONT) (360 - (info.orientation + rot) % 360) % 360 else (info.orientation - rot + 360) % 360)
            c.setPreviewTexture(texture.surfaceTexture)
            worker = HandlerThread("qr").apply { start() }
            handler = Handler(worker!!.looper)
            c.setPreviewCallback { data, _ -> onFrame(data) }
            c.startPreview()
            if (prm.focusMode == Camera.Parameters.FOCUS_MODE_AUTO) runCatching { c.autoFocus { _, _ -> } }
            cam = c
            fitPreview()
        } catch (e: Exception) {
            Toast.makeText(this, "Camera not available: ${e.message}", Toast.LENGTH_LONG).show()
            stop(); finish()
        }
    }

    private fun onFrame(data: ByteArray?) {
        if (data == null || done || !busy.compareAndSet(false, true)) return
        val w = previewW; val h = previewH
        handler?.post {
            val text = try { Qr.decodeFrame(data, w, h) } finally { busy.set(false) }
            if (text != null && !done) {
                done = true
                runOnUiThread { setResult(RESULT_OK, Intent().putExtra(EXTRA_TEXT, text)); finish() }
            }
        } ?: busy.set(false)
    }

    /** Centre-crops the (landscape) camera picture into the view instead of stretching it. */
    private fun fitPreview() {
        if (previewW == 0 || texture.width == 0) return
        val rotated = (cam != null) && resources.configuration.orientation == android.content.res.Configuration.ORIENTATION_PORTRAIT
        val cw = (if (rotated) previewH else previewW).toFloat()
        val ch = (if (rotated) previewW else previewH).toFloat()
        val vw = texture.width.toFloat(); val vh = texture.height.toFloat()
        val s = maxOf(vw / cw, vh / ch)
        texture.setTransform(Matrix().apply { setScale(cw * s / vw, ch * s / vh, vw / 2, vh / 2) })
    }

    private fun setTorch(on: Boolean) {
        val c = cam ?: return
        try {
            val prm = c.parameters
            prm.flashMode = if (on) Camera.Parameters.FLASH_MODE_TORCH else Camera.Parameters.FLASH_MODE_OFF
            c.parameters = prm
            torch = on
            torchBtn.alpha = if (on) 1f else 0.85f
            torchBtn.text = if (on) "Light off" else "Light"
        } catch (_: Exception) {}
    }

    private fun stop() {
        cam?.let { c -> runCatching { c.setPreviewCallback(null); c.stopPreview(); c.release() } }
        cam = null
        torch = false
        worker?.quitSafely(); worker = null; handler = null
    }

    /** Dimmed screen with a clear square in the middle and accent corners. */
    private class Frame(ctx: Context) : View(ctx) {
        private val dim = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = 0x88000000.toInt() }
        private val line = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.WHITE; style = Paint.Style.STROKE; strokeCap = Paint.Cap.ROUND }
        private val path = Path()
        private val r = RectF()
        override fun onDraw(c: Canvas) {
            val d = resources.displayMetrics.density
            val side = minOf(width, height) * 0.68f
            r.set((width - side) / 2, (height - side) / 2, (width + side) / 2, (height + side) / 2)
            path.reset(); path.fillType = Path.FillType.EVEN_ODD
            path.addRect(0f, 0f, width.toFloat(), height.toFloat(), Path.Direction.CW)
            path.addRoundRect(r, 18 * d, 18 * d, Path.Direction.CW)
            c.drawPath(path, dim)
            line.strokeWidth = 4 * d
            val k = side * 0.14f
            c.drawLine(r.left, r.top + k, r.left, r.top + 10 * d, line); c.drawLine(r.left + 10 * d, r.top, r.left + k, r.top, line)
            c.drawLine(r.right, r.top + k, r.right, r.top + 10 * d, line); c.drawLine(r.right - 10 * d, r.top, r.right - k, r.top, line)
            c.drawLine(r.left, r.bottom - k, r.left, r.bottom - 10 * d, line); c.drawLine(r.left + 10 * d, r.bottom, r.left + k, r.bottom, line)
            c.drawLine(r.right, r.bottom - k, r.right, r.bottom - 10 * d, line); c.drawLine(r.right - 10 * d, r.bottom, r.right - k, r.bottom, line)
        }
    }
}
