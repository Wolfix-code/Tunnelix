package com.tunnelix.app

import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Outline
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.SweepGradient
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.ViewOutlineProvider
import android.view.animation.LinearInterpolator
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView

/** Colour palette for one theme. */
class Palette(
    val dark: Boolean,
    val bg: Int, val surface: Int, val surface2: Int, val stroke: Int,
    val text: Int, val dim: Int, val faint: Int,
    val accent: Int, val accent2: Int, val green: Int, val red: Int, val orange: Int,
) {
    companion object {
        val DARK = Palette(true,
            bg = 0xFF0A0E17.toInt(), surface = 0xFF121826.toInt(), surface2 = 0xFF1A2233.toInt(), stroke = 0xFF242E44.toInt(),
            text = 0xFFEEF2FF.toInt(), dim = 0xFF8D99B5.toInt(), faint = 0xFF56627D.toInt(),
            accent = 0xFF5B7CFF.toInt(), accent2 = 0xFF9B5CFF.toInt(), green = 0xFF22C55E.toInt(), red = 0xFFF43F5E.toInt(), orange = 0xFFF59E0B.toInt())
        val LIGHT = Palette(false,
            bg = 0xFFF2F5FB.toInt(), surface = 0xFFFFFFFF.toInt(), surface2 = 0xFFEEF2F9.toInt(), stroke = 0xFFDDE3EE.toInt(),
            text = 0xFF0F172A.toInt(), dim = 0xFF5B6680.toInt(), faint = 0xFF98A2B8.toInt(),
            accent = 0xFF3D63F5.toInt(), accent2 = 0xFF7C4DFF.toInt(), green = 0xFF16A34A.toInt(), red = 0xFFE11D48.toInt(), orange = 0xFFD97706.toInt())
    }
}

fun Int.alpha(a: Float): Int = Color.argb((a * 255).toInt().coerceIn(0, 255), Color.red(this), Color.green(this), Color.blue(this))

/** Small programmatic UI toolkit (no AndroidX). */
object Ui {
    lateinit var p: Palette
    var density = 1f
    /** Disables looping animations (used by screenshot tests). */
    @JvmField var noAnim = false
    val MP = ViewGroup.LayoutParams.MATCH_PARENT
    val WC = ViewGroup.LayoutParams.WRAP_CONTENT

    fun dp(v: Int) = (v * density + 0.5f).toInt()
    fun dpf(v: Float) = v * density

    fun round(color: Int, radiusDp: Float, stroke: Int = 0, strokeDp: Float = 0f) = GradientDrawable().apply {
        setColor(color); cornerRadius = dpf(radiusDp)
        if (strokeDp > 0f) setStroke(dpf(strokeDp).toInt().coerceAtLeast(1), stroke)
    }

    fun gradient(c1: Int, c2: Int, radiusDp: Float, o: GradientDrawable.Orientation = GradientDrawable.Orientation.TL_BR) =
        GradientDrawable(o, intArrayOf(c1, c2)).apply { cornerRadius = dpf(radiusDp) }

    fun ripple(content: Drawable?, radiusDp: Float, color: Int = p.text.alpha(0.12f)): RippleDrawable =
        RippleDrawable(ColorStateList.valueOf(color), content, round(Color.WHITE, radiusDp))

    fun lp(w: Int = MP, h: Int = WC, weight: Float = 0f, l: Int = 0, t: Int = 0, r: Int = 0, b: Int = 0) =
        LinearLayout.LayoutParams(w, h, weight).apply { setMargins(dp(l), dp(t), dp(r), dp(b)) }

    fun vbox(ctx: Context, padDp: Int = 0) = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(padDp), dp(padDp), dp(padDp), dp(padDp)) }
    fun hbox(ctx: Context, padDp: Int = 0) = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; setPadding(dp(padDp), dp(padDp), dp(padDp), dp(padDp)) }

    fun card(ctx: Context, padDp: Int = 16) = vbox(ctx, padDp).apply {
        background = round(p.surface, 22f, p.stroke, 1f)
        elevation = if (p.dark) 0f else dpf(1.5f)
    }

    fun text(ctx: Context, s: CharSequence = "", sp: Float = 14f, color: Int = p.text, bold: Boolean = false, mono: Boolean = false) = TextView(ctx).apply {
        text = s; setTextSize(TypedValue.COMPLEX_UNIT_SP, sp); setTextColor(color)
        typeface = when {
            mono -> Typeface.MONOSPACE
            bold -> Typeface.create("sans-serif-medium", Typeface.BOLD)
            else -> Typeface.create("sans-serif", Typeface.NORMAL)
        }
        includeFontPadding = false
        setLineSpacing(0f, 1.15f)
    }

    fun title(ctx: Context, s: String, sp: Float = 18f) = text(ctx, s, sp, p.text, bold = true)
    fun caption(ctx: Context, s: String) = text(ctx, s.uppercase(), 11.5f, p.dim, bold = true).apply { letterSpacing = 0.08f }

    fun icon(ctx: Context, res: Int, color: Int = p.text, sizeDp: Int = 22) = ImageView(ctx).apply {
        setImageResource(res); setColorFilter(color)
        layoutParams = LinearLayout.LayoutParams(dp(sizeDp), dp(sizeDp))
        scaleType = ImageView.ScaleType.FIT_CENTER
    }

    /** Round icon button with ripple. */
    fun iconButton(ctx: Context, res: Int, color: Int = p.text, bg: Int = p.surface2, sizeDp: Int = 42, onClick: (View) -> Unit) =
        FrameLayout(ctx).apply {
            layoutParams = LinearLayout.LayoutParams(dp(sizeDp), dp(sizeDp))
            background = ripple(round(bg, sizeDp / 2f), sizeDp / 2f)
            val iv = icon(ctx, res, color, (sizeDp * 0.5f).toInt())
            addView(iv, FrameLayout.LayoutParams(dp((sizeDp * 0.5f).toInt()), dp((sizeDp * 0.5f).toInt()), Gravity.CENTER))
            isClickable = true; isFocusable = true
            setOnClickListener(onClick)
        }

    /** Primary (gradient) or secondary pill button with optional leading icon. */
    fun button(ctx: Context, label: String, iconRes: Int = 0, primary: Boolean = true, danger: Boolean = false, onClick: (View) -> Unit) =
        hbox(ctx).apply {
            gravity = Gravity.CENTER
            setPadding(dp(18), dp(12), dp(18), dp(12))
            val fg = if (primary || danger) Color.WHITE else p.text
            val bg: Drawable = when {
                danger -> round(p.red, 14f)
                primary -> gradient(p.accent, p.accent2, 14f, GradientDrawable.Orientation.LEFT_RIGHT)
                else -> round(p.surface2, 14f, p.stroke, 1f)
            }
            background = ripple(bg, 14f, Color.WHITE.alpha(0.25f))
            if (iconRes != 0) addView(icon(ctx, iconRes, fg, 18), lp(dp(18) / 1, WC, r = 8).apply { width = dp(18); height = dp(18) })
            addView(text(ctx, label, 14.5f, fg, bold = true))
            isClickable = true; isFocusable = true
            setOnClickListener(onClick)
        }

    @SuppressLint("ClickableViewAccessibility")
    fun input(ctx: Context, hint: String, value: String = "", type: Int = InputType.TYPE_CLASS_TEXT, mono: Boolean = false) = EditText(ctx).apply {
        setText(value); this.hint = hint
        setTextColor(p.text); setHintTextColor(p.faint)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        if (mono) typeface = Typeface.MONOSPACE
        inputType = type
        isSingleLine = (type and InputType.TYPE_TEXT_FLAG_MULTI_LINE) == 0
        setPadding(dp(14), dp(12), dp(14), dp(12))
        background = round(p.surface2, 14f, p.stroke, 1f)
        setOnFocusChangeListener { _, f -> background = round(p.surface2, 14f, if (f) p.accent else p.stroke, if (f) 1.6f else 1f) }
        layoutParams = lp(MP, WC)
    }

    fun flag(ctx: Context, code: String, wDp: Int = 30, hDp: Int = 20) = ImageView(ctx).apply {
        layoutParams = LinearLayout.LayoutParams(dp(wDp), dp(hDp))
        scaleType = ImageView.ScaleType.CENTER_CROP
        outlineProvider = object : ViewOutlineProvider() {
            override fun getOutline(view: View, outline: Outline) { outline.setRoundRect(0, 0, view.width, view.height, dpf(4f)) }
        }
        clipToOutline = true
        setFlag(this, code)
    }

    fun setFlag(iv: ImageView, code: String) {
        val bmp = Flags.bitmap(code)
        if (bmp != null) {
            iv.setImageBitmap(bmp); iv.background = null; iv.setPadding(0, 0, 0, 0); iv.clearColorFilter()
            iv.foreground = round(Color.TRANSPARENT, 4f, p.text.alpha(if (p.dark) 0.18f else 0.14f), 1f)
        }
        else { iv.setImageResource(R.drawable.ic_public); iv.setColorFilter(p.dim); iv.background = round(p.surface2, 4f); iv.foreground = null; val q = dp(2); iv.setPadding(q, q, q, q) }
    }

    /** Small rounded label (badge). */
    fun badge(ctx: Context, s: String, color: Int, iconRes: Int = 0) = hbox(ctx).apply {
        setPadding(dp(8), dp(4), dp(9), dp(4))
        background = round(color.alpha(if (p.dark) 0.16f else 0.11f), 8f)
        if (iconRes != 0) addView(icon(ctx, iconRes, color, 12), lp(dp(12), dp(12), r = 4).apply { width = dp(12); height = dp(12) })
        addView(text(ctx, s, 11.5f, color, bold = true).apply { setSingleLine(true) })
    }

    fun divider(ctx: Context) = View(ctx).apply { setBackgroundColor(p.stroke); layoutParams = lp(MP, dp(1) / 1, t = 0).apply { height = maxOf(1, dp(1) / 1) } }

    fun space(ctx: Context, hDp: Int) = View(ctx).apply { layoutParams = LinearLayout.LayoutParams(1, dp(hDp)) }
}

/** iOS/Material-3 style toggle switch. */
class Toggle(ctx: Context, initial: Boolean, private val onChange: (Boolean) -> Unit) : View(ctx) {
    var checked = initial; private set
    private var pos = if (initial) 1f else 0f
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val rect = RectF()
    private var anim: ValueAnimator? = null

    init {
        isClickable = true; isFocusable = true
        setLayerType(LAYER_TYPE_SOFTWARE, null)
        setOnClickListener { set(!checked, true) }
    }

    fun set(v: Boolean, notify: Boolean = false) {
        if (v == checked) return
        checked = v
        anim?.cancel()
        anim = ValueAnimator.ofFloat(pos, if (v) 1f else 0f).apply {
            duration = if (Ui.noAnim) 0 else 260; interpolator = android.view.animation.OvershootInterpolator(1.4f)
            addUpdateListener { pos = (it.animatedValue as Float).coerceIn(-0.08f, 1.08f); invalidate() }; start()
        }
        if (notify) onChange(v)
    }

    override fun onMeasure(w: Int, h: Int) = setMeasuredDimension(Ui.dp(50), Ui.dp(30))

    override fun onDraw(c: Canvas) {
        val p = Ui.p
        val w = width.toFloat(); val h = height.toFloat()
        rect.set(0f, 0f, w, h)
        paint.shader = null
        paint.color = blend(if (p.dark) p.stroke else 0xFFD3DAE6.toInt(), p.accent, pos.coerceIn(0f, 1f))
        if (isEnabled) paint.alpha = 255 else paint.alpha = 90
        c.drawRoundRect(rect, h / 2, h / 2, paint)
        val r = h / 2 - Ui.dpf(3.5f)
        val cx = h / 2 + (w - h) * pos
        paint.color = Color.WHITE
        if (!isEnabled) paint.alpha = 160
        paint.setShadowLayer(Ui.dpf(2f), 0f, Ui.dpf(1f), 0x33000000)
        c.drawCircle(cx, h / 2, r, paint)
        paint.clearShadowLayer()
    }

    private fun blend(a: Int, b: Int, t: Float) = Color.rgb(
        (Color.red(a) + (Color.red(b) - Color.red(a)) * t).toInt(),
        (Color.green(a) + (Color.green(b) - Color.green(a)) * t).toInt(),
        (Color.blue(a) + (Color.blue(b) - Color.blue(a)) * t).toInt())

    override fun setEnabled(enabled: Boolean) { super.setEnabled(enabled); invalidate() }
}

/** The big round connect button with glow, rotating arc while connecting and a power glyph. */
class PowerButton(ctx: Context) : View(ctx) {
    enum class Mode { OFF, BUSY, ON }
    var mode = Mode.OFF
        set(v) { if (field != v) { field = v; updateAnim(); invalidate() } }
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val oval = RectF()
    private var spin = 0f
    private var pulse = 0f
    private var animator: ValueAnimator? = null
    private var pressedScale = 1f

    init {
        isClickable = true; isFocusable = true
        updateAnim()
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(e: MotionEvent): Boolean {
        when (e.action) {
            MotionEvent.ACTION_DOWN -> { pressedScale = 0.95f; invalidate() }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> { pressedScale = 1f; invalidate() }
        }
        return super.onTouchEvent(e)
    }

    private fun updateAnim() {
        animator?.cancel(); animator = null
        if (mode == Mode.OFF || Ui.noAnim) return
        animator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = if (mode == Mode.BUSY) 1100 else 2600
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
            addUpdateListener { val f = it.animatedValue as Float; spin = f * 360f; pulse = f; invalidate() }
            start()
        }
    }

    override fun onAttachedToWindow() { super.onAttachedToWindow(); updateAnim() }
    override fun onDetachedFromWindow() { animator?.cancel(); super.onDetachedFromWindow() }

    override fun onDraw(c: Canvas) {
        val p = Ui.p
        val w = width.toFloat(); val h = height.toFloat()
        val cx = w / 2; val cy = h / 2
        val R = minOf(w, h) / 2
        c.save(); c.scale(pressedScale, pressedScale, cx, cy)
        val col = when (mode) { Mode.OFF -> p.accent; Mode.BUSY -> p.orange; Mode.ON -> p.green }
        val col2 = when (mode) { Mode.OFF -> p.accent2; Mode.BUSY -> 0xFFFF7A45.toInt(); Mode.ON -> 0xFF10B9A0.toInt() }

        // glow
        val glowA = when (mode) { Mode.OFF -> 0.22f; Mode.BUSY -> 0.30f; Mode.ON -> 0.28f + 0.12f * kotlin.math.sin(pulse * 2 * Math.PI).toFloat() }
        paint.style = Paint.Style.FILL
        paint.shader = RadialGradient(cx, cy, R, intArrayOf(col.alpha(glowA), col.alpha(glowA * 0.5f), Color.TRANSPARENT), floatArrayOf(0.55f, 0.75f, 1f), Shader.TileMode.CLAMP)
        c.drawCircle(cx, cy, R, paint)

        // outer track ring
        val ringR = R * 0.80f
        val ringW = R * 0.045f
        paint.shader = null; paint.style = Paint.Style.STROKE; paint.strokeWidth = ringW
        paint.color = col.alpha(0.22f)
        c.drawCircle(cx, cy, ringR, paint)
        oval.set(cx - ringR, cy - ringR, cx + ringR, cy + ringR)
        paint.strokeCap = Paint.Cap.ROUND
        when (mode) {
            Mode.BUSY -> {
                paint.shader = SweepGradient(cx, cy, intArrayOf(Color.TRANSPARENT, col, col2), floatArrayOf(0f, 0.7f, 1f))
                c.save(); c.rotate(spin, cx, cy); c.drawArc(oval, 0f, 300f, false, paint); c.restore()
            }
            Mode.ON -> { paint.shader = SweepGradient(cx, cy, intArrayOf(col, col2, col), null); c.drawCircle(cx, cy, ringR, paint) }
            Mode.OFF -> { paint.color = col.alpha(0.55f); c.drawArc(oval, -90f, 360f, false, paint) }
        }

        // inner disc
        val discR = R * 0.66f
        paint.style = Paint.Style.FILL; paint.strokeWidth = 0f
        if (mode == Mode.OFF) {
            paint.shader = LinearGradient(cx, cy - discR, cx, cy + discR, p.surface2, p.surface, Shader.TileMode.CLAMP)
            c.drawCircle(cx, cy, discR, paint)
            paint.shader = null; paint.style = Paint.Style.STROKE; paint.strokeWidth = Ui.dpf(1f); paint.color = p.stroke
            c.drawCircle(cx, cy, discR, paint)
        } else {
            paint.shader = LinearGradient(cx - discR, cy - discR, cx + discR, cy + discR, col, col2, Shader.TileMode.CLAMP)
            c.drawCircle(cx, cy, discR, paint)
        }

        // power glyph
        val g = discR * 0.42f
        paint.shader = null; paint.style = Paint.Style.STROKE; paint.strokeCap = Paint.Cap.ROUND
        paint.strokeWidth = discR * 0.10f
        paint.color = if (mode == Mode.OFF) col else Color.WHITE
        oval.set(cx - g, cy - g, cx + g, cy + g)
        c.drawArc(oval, -60f, 300f, false, paint)
        c.drawLine(cx, cy - g * 1.25f, cx, cy - g * 0.15f, paint)
        c.restore()
    }
}
