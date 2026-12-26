package io.github.joffrey_b.solanum

import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.text.Html
import android.view.View
import android.view.WindowManager
import android.webkit.WebView
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import java.lang.ref.WeakReference

// What Android's window does while a remote desktop (RDP) is on the screen:
// the system bars hidden, the screen kept on, no autofill for what is typed.
// The page says so through Rust (`android_remote_desktop`), again at every
// change; `close_profile` undoes it. FLAG_SECURE is ScreenPrivacy's, and is
// not touched here.
//
// Everything here runs on the main thread.
object RemoteDesktop {
    // A phone left alone on a logged-in desktop must lock in the end: without
    // a touch or a key for this long, the screen goes off as usual. A desktop
    // that connects again by itself is no such use (`onUse`, or `used`).
    private const val AWAKE_MS = 10 * 60 * 1000L

    private val main = Handler(Looper.getMainLooper())
    private var shown = false
    private var awake = false
    private var lastUse = 0L
    private var webView: WeakReference<WebView>? = null

    private val doze = object : Runnable {
        override fun run() {
            if (shown && left() > 0) main.postDelayed(this, left()) else letScreenGo()
        }
    }

    fun onWebViewCreate(webView: WebView) {
        this.webView = WeakReference(webView)
        autofill()
    }

    // `used`: someone typed on the screen's keyboard, which is another app's
    // window, so that Android does not say it itself.
    fun set(activity: Activity, shown: Boolean, fullscreen: Boolean, used: Boolean) {
        this.shown = shown
        val bars = WindowCompat.getInsetsController(activity.window, activity.window.decorView)
        if (shown && fullscreen) {
            bars.systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
            bars.hide(WindowInsetsCompat.Type.systemBars())
        } else {
            bars.show(WindowInsetsCompat.Type.systemBars())
        }
        autofill()
        if (used) lastUse = SystemClock.uptimeMillis()
        if (shown && left() > 0) keepScreenOn() else letScreenGo()
    }

    // A touch or a key, anywhere in Solanum: the tap that opens a desktop
    // starts its 10 minutes.
    fun onUse() {
        lastUse = SystemClock.uptimeMillis()
        if (shown && !awake) keepScreenOn()
    }

    private fun left() = lastUse + AWAKE_MS - SystemClock.uptimeMillis()

    fun onActivityGone() {
        shown = false
        awake = false
        main.removeCallbacks(doze)
        webView = null
    }

    private fun keepScreenOn() {
        val window = KeepAlive.currentActivity()?.window ?: return letScreenGo()
        main.removeCallbacks(doze)
        awake = true
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        main.postDelayed(doze, left())
    }

    private fun letScreenGo() {
        main.removeCallbacks(doze)
        awake = false
        KeepAlive.currentActivity()?.window?.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
    }

    // No password manager may offer to keep what is typed on the server.
    private fun autofill() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        webView?.get()?.importantForAutofill =
            if (shown) View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS else View.IMPORTANT_FOR_AUTOFILL_AUTO
    }

    // The window's sides in the screen's own pixels, less the camera cutout:
    // what a full-screen desktop has, whichever way the phone is held.
    fun size(activity: Activity): Pair<Int, Int> {
        val decor = activity.window.decorView
        var width = decor.width
        var height = decor.height
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            decor.rootWindowInsets?.displayCutout?.let {
                width -= it.safeInsetLeft + it.safeInsetRight
                height -= it.safeInsetTop + it.safeInsetBottom
            }
        }
        return Pair(width, height)
    }

    // The clipboard's text, "" when it holds none, null when Android does not
    // let Solanum look (only the app in use may) or the read failed. Text
    // only: a content URI in it is never opened.
    fun clipboardText(activity: Activity?): String? {
        if (activity == null || !activity.hasWindowFocus()) return null
        return try {
            val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clip = clipboard.primaryClip
            val item = if (clip != null && clip.itemCount > 0) clip.getItemAt(0) else null
            item?.text?.toString()
                ?: item?.htmlText?.let { Html.fromHtml(it, Html.FROM_HTML_MODE_LEGACY).toString() }
                ?: ""
        } catch (e: RuntimeException) {
            null
        }
    }
}
