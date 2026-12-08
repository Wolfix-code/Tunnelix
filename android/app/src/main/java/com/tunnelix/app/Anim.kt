package com.tunnelix.app

import android.animation.Animator
import android.animation.AnimatorListenerAdapter
import android.animation.ArgbEvaluator
import android.animation.LayoutTransition
import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.view.animation.Interpolator
import android.view.animation.OvershootInterpolator
import android.view.animation.PathInterpolator
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.TextView

/** Small, dependency-free animation toolkit. Everything is a no-op when [Ui.noAnim] is set (tests). */
object Anim {
    /** Material "emphasized decelerate" curve – fast start, gentle landing. */
    val EMPHASIZED: Interpolator = PathInterpolator(0.05f, 0.7f, 0.1f, 1f)
    val STANDARD: Interpolator = PathInterpolator(0.2f, 0f, 0f, 1f)
    private val decel = DecelerateInterpolator(2f)

    val off get() = Ui.noAnim

    /** Springy scale-down while the finger is on the view (does not consume the touch). */
    @SuppressLint("ClickableViewAccessibility")
    fun pressable(v: View, scale: Float = 0.965f): View {
        v.setOnTouchListener { view, e ->
            if (!off) when (e.actionMasked) {
                MotionEvent.ACTION_DOWN -> view.animate().scaleX(scale).scaleY(scale).setDuration(110).setInterpolator(STANDARD).start()
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL ->
                    view.animate().scaleX(1f).scaleY(1f).setDuration(260).setInterpolator(OvershootInterpolator(2.2f)).start()
            }
            false
        }
        return v
    }

    /** Cross-fades between two pages with a short directional slide. */
    /** Hides [v] at once and resets what a running page animation left behind. */
    fun hideNow(v: View) {
        v.animate().setListener(null); v.animate().cancel()
        v.visibility = View.GONE; v.alpha = 1f; v.translationX = 0f
    }

    fun switchPage(from: View?, to: View, forward: Boolean) {
        if (from === to) { to.animate().setListener(null); to.animate().cancel(); to.visibility = View.VISIBLE; to.alpha = 1f; to.translationX = 0f; return }
        val dx = Ui.dpf(28f) * if (forward) 1 else -1
        if (off || from == null) {
            from?.visibility = View.GONE
            to.visibility = View.VISIBLE; to.alpha = 1f; to.translationX = 0f
            return
        }
        // drop the end-listener first: a cancelled fade-out must not hide a page that is coming back
        from.animate().setListener(null); from.animate().cancel()
        to.animate().setListener(null); to.animate().cancel()
        from.animate().alpha(0f).translationX(-dx * 0.5f).setDuration(140).setInterpolator(STANDARD)
            .setListener(object : AnimatorListenerAdapter() {
                override fun onAnimationEnd(a: Animator) { from.visibility = View.GONE; from.alpha = 1f; from.translationX = 0f; from.animate().setListener(null) }
            }).start()
        to.visibility = View.VISIBLE
        to.alpha = 0f; to.translationX = dx
        to.animate().alpha(1f).translationX(0f).setStartDelay(60).setDuration(300).setInterpolator(EMPHASIZED).setListener(null).start()
    }

    /** Fade + rise for list items / cards that appear. */
    fun enter(v: View, delay: Long = 0, rise: Float = 14f) {
        if (off) return
        v.alpha = 0f; v.translationY = Ui.dpf(rise)
        v.animate().alpha(1f).translationY(0f).setStartDelay(delay).setDuration(340).setInterpolator(EMPHASIZED).start()
    }

    /** Animated show/hide (height is handled by the parent's LayoutTransition when present). */
    fun show(v: View, visible: Boolean) {
        val want = if (visible) View.VISIBLE else View.GONE
        if (v.visibility == want) return
        if (off) { v.visibility = want; return }
        if (visible) {
            v.visibility = View.VISIBLE; v.alpha = 0f; v.translationY = -Ui.dpf(6f)
            v.animate().alpha(1f).translationY(0f).setDuration(240).setInterpolator(EMPHASIZED).setListener(null).start()
        } else {
            v.animate().alpha(0f).setDuration(140).setListener(object : AnimatorListenerAdapter() {
                override fun onAnimationEnd(a: Animator) { v.visibility = View.GONE; v.alpha = 1f; v.animate().setListener(null) }
            }).start()
        }
    }

    /** Gives a container smooth child add/remove/visibility and size changes. */
    fun smoothLayout(g: ViewGroup): ViewGroup {
        if (off) return g
        g.layoutTransition = LayoutTransition().apply {
            enableTransitionType(LayoutTransition.CHANGING)
            setDuration(220)
            setInterpolator(LayoutTransition.CHANGING, STANDARD)
            setInterpolator(LayoutTransition.CHANGE_APPEARING, STANDARD)
            setInterpolator(LayoutTransition.CHANGE_DISAPPEARING, STANDARD)
        }
        return g
    }

    /** Smoothly animates a text colour change. */
    fun textColor(tv: TextView, to: Int) {
        val from = tv.currentTextColor
        if (from == to) return
        if (off) { tv.setTextColor(to); return }
        (tv.getTag(R.id.anim_color) as? ValueAnimator)?.cancel()
        val a = ValueAnimator.ofObject(ArgbEvaluator(), from, to).setDuration(320)
        a.addUpdateListener { tv.setTextColor(it.animatedValue as Int) }
        tv.setTag(R.id.anim_color, a)
        a.start()
    }

    /** Swaps text with a quick vertical cross-fade (for state labels). */
    fun swapText(tv: TextView, text: CharSequence) {
        if (tv.text.toString() == text.toString()) return
        if (off || !tv.isAttachedToWindow) { tv.text = text; return }
        tv.animate().cancel()
        tv.animate().alpha(0f).translationY(-Ui.dpf(5f)).setDuration(110).withEndAction {
            tv.text = text
            tv.translationY = Ui.dpf(6f)
            tv.animate().alpha(1f).translationY(0f).setDuration(260).setInterpolator(EMPHASIZED).start()
        }.start()
    }

    /** Pops a view (e.g. a check mark that just changed). */
    fun pop(v: View) {
        if (off) return
        v.scaleX = 0.6f; v.scaleY = 0.6f
        v.animate().scaleX(1f).scaleY(1f).setDuration(380).setInterpolator(OvershootInterpolator(3f)).start()
    }

    /** Animates a number shown in a TextView (rates, totals) from the previous value to [value]. */
    fun number(tv: TextView, value: Long, format: (Long) -> String) {
        val prev = (tv.getTag(R.id.anim_value) as? Long) ?: value
        tv.setTag(R.id.anim_value, value)
        (tv.getTag(R.id.anim_number) as? ValueAnimator)?.cancel()
        if (off || prev == value) { tv.text = format(value); return }
        val a = ValueAnimator.ofFloat(0f, 1f).setDuration(650)
        a.interpolator = decel
        a.addUpdateListener { tv.text = format(prev + ((value - prev) * (it.animatedValue as Float)).toLong()) }
        tv.setTag(R.id.anim_number, a)
        a.start()
    }

    // ------------------------------------------------------------------ theme cross-fade

    private var themeShot: Bitmap? = null

    /** Call before recreate(): remembers what the screen looked like. */
    fun captureForThemeChange(a: Activity) {
        if (off) return
        try {
            val v = a.window.decorView
            if (v.width <= 0 || v.height <= 0) return
            val b = Bitmap.createBitmap(v.width, v.height, Bitmap.Config.ARGB_8888)
            v.draw(Canvas(b))
            themeShot = b
        } catch (_: Throwable) { themeShot = null }
    }

    /** Call after setContentView(): fades the old screenshot out over the new theme. */
    fun revealAfterThemeChange(a: Activity) {
        val b = themeShot ?: return
        themeShot = null
        val root = a.window.decorView as? ViewGroup ?: return
        val iv = ImageView(a).apply { setImageBitmap(b); scaleType = ImageView.ScaleType.FIT_XY; isClickable = true }
        root.addView(iv, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        iv.animate().alpha(0f).setStartDelay(40).setDuration(420).setInterpolator(STANDARD).withEndAction {
            root.removeView(iv); b.recycle()
        }.start()
    }
}

/** Lays children out left-to-right and wraps to new lines – used for badge/chip rows that must never clip. */
class FlowLayout(ctx: Context, private val hGapDp: Int = 6, private val vGapDp: Int = 6) : ViewGroup(ctx) {
    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val maxW = MeasureSpec.getSize(widthMeasureSpec) - paddingLeft - paddingRight
        val unbounded = MeasureSpec.getMode(widthMeasureSpec) == MeasureSpec.UNSPECIFIED
        val hg = Ui.dp(hGapDp); val vg = Ui.dp(vGapDp)
        var x = 0; var y = 0; var lineH = 0; var widest = 0
        for (i in 0 until childCount) {
            val c = getChildAt(i)
            if (c.visibility == GONE) continue
            c.measure(MeasureSpec.makeMeasureSpec(if (unbounded) 0 else maxW, if (unbounded) MeasureSpec.UNSPECIFIED else MeasureSpec.AT_MOST),
                MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED))
            if (!unbounded && x > 0 && x + c.measuredWidth > maxW) { y += lineH + vg; x = 0; lineH = 0 }
            x += c.measuredWidth + hg
            widest = maxOf(widest, x - hg)
            lineH = maxOf(lineH, c.measuredHeight)
        }
        val h = y + lineH + paddingTop + paddingBottom
        val w = if (unbounded) widest + paddingLeft + paddingRight else MeasureSpec.getSize(widthMeasureSpec)
        setMeasuredDimension(resolveSize(w, widthMeasureSpec), resolveSize(h, heightMeasureSpec))
    }

    override fun onLayout(changed: Boolean, l: Int, t: Int, r: Int, b: Int) {
        val maxW = r - l - paddingLeft - paddingRight
        val hg = Ui.dp(hGapDp); val vg = Ui.dp(vGapDp)
        var x = 0; var y = 0; var lineH = 0
        for (i in 0 until childCount) {
            val c = getChildAt(i)
            if (c.visibility == GONE) continue
            if (x > 0 && x + c.measuredWidth > maxW) { y += lineH + vg; x = 0; lineH = 0 }
            c.layout(paddingLeft + x, paddingTop + y, paddingLeft + x + c.measuredWidth, paddingTop + y + c.measuredHeight)
            x += c.measuredWidth + hg
            lineH = maxOf(lineH, c.measuredHeight)
        }
    }
}
