package com.tunnelix.app

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.net.Uri
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.multi.qrcode.QRCodeMultiReader
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

/** v2.2: QR codes for V2Ray share links – drawing (share) and reading (camera frames, pictures). */
object Qr {
    private val hints = mapOf(
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.ALSO_INVERTED to true,
        DecodeHintType.CHARACTER_SET to "UTF-8",
    )
    private val fastHints = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.CHARACTER_SET to "UTF-8",
    )

    /** Black-on-white QR code of [text], [size] px square (quiet zone included). */
    fun encode(text: String, size: Int): Bitmap {
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size, mapOf(
            EncodeHintType.MARGIN to 2, EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L, EncodeHintType.CHARACTER_SET to "UTF-8"))
        val w = m.width; val h = m.height
        val px = IntArray(w * h)
        for (y in 0 until h) { val o = y * w; for (x in 0 until w) px[o + x] = if (m.get(x, y)) Color.BLACK else Color.WHITE }
        return Bitmap.createBitmap(px, w, h, Bitmap.Config.ARGB_8888)
    }

    /** One camera preview frame (NV21): the first QR code or null. Called often, so it uses the fast path. */
    fun decodeFrame(nv21: ByteArray, w: Int, h: Int): String? {
        val src = PlanarYUVLuminanceSource(nv21, w, h, 0, 0, w, h, false)
        return try { QRCodeReader().decode(BinaryBitmap(HybridBinarizer(src)), fastHints).text }
        catch (_: Exception) { null }
    }

    /** Every QR code in a picture (screenshots may hold several). */
    fun decode(bmpIn: Bitmap): List<String> {
        var bmp = bmpIn
        val max = 2000
        if (bmp.width > max || bmp.height > max) {
            val f = max.toFloat() / maxOf(bmp.width, bmp.height)
            bmp = Bitmap.createScaledBitmap(bmp, maxOf(1, (bmp.width * f).toInt()), maxOf(1, (bmp.height * f).toInt()), true)
        }
        val w = bmp.width; val h = bmp.height
        val px = IntArray(w * h)
        bmp.getPixels(px, 0, w, 0, 0, w, h)
        // transparent pixels (PNG screenshots) count as white, otherwise they read as black
        for (i in px.indices) {
            val a = px[i] ushr 24
            if (a == 255) continue
            fun ch(v: Int) = (v * a + 255 * (255 - a)) / 255
            px[i] = Color.rgb(ch(Color.red(px[i])), ch(Color.green(px[i])), ch(Color.blue(px[i])))
        }
        return decodeSource(RGBLuminanceSource(w, h, px))
    }

    private fun decodeSource(src: LuminanceSource): List<String> {
        val out = LinkedHashSet<String>()
        try { QRCodeMultiReader().decodeMultiple(BinaryBitmap(HybridBinarizer(src)), hints).forEach { if (!it.text.isNullOrBlank()) out += it.text } } catch (_: Exception) {}
        if (out.isEmpty()) try { out += QRCodeReader().decode(BinaryBitmap(GlobalHistogramBinarizer(src)), hints).text } catch (_: Exception) {}
        return out.toList()
    }

    /** Reads a picture chosen with the system picker (large photos are sampled down while loading). */
    fun decodeUri(ctx: Context, uri: Uri): List<String> {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        ctx.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
        var sample = 1
        while (maxOf(bounds.outWidth, bounds.outHeight) / sample > 3000) sample *= 2
        val bmp = ctx.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, BitmapFactory.Options().apply { inSampleSize = sample }) }
            ?: throw java.io.IOException("not a picture")
        return decode(bmp)
    }
}
