package io.elftrace.app.core

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import java.io.InputStream

/** The colour a picture reads as, for "accent from an image". */
object ImageColor {
    private const val SIDE = 128

    /**
     * The average colour of the image [open] reads, or null if it is not an
     * image or is fully transparent. The picture is decoded small: a photo at
     * full size would not fit in memory.
     */
    fun average(open: () -> InputStream?): Int? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        open()?.use { BitmapFactory.decodeStream(it, null, bounds) }
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        var sample = 1
        while (bounds.outWidth / sample > SIDE || bounds.outHeight / sample > SIDE) sample *= 2
        val options = BitmapFactory.Options().apply { inSampleSize = sample }
        val bitmap = open()?.use { BitmapFactory.decodeStream(it, null, options) } ?: return null
        return average(bitmap)
    }

    private fun average(bitmap: Bitmap): Int? {
        val pixels = IntArray(bitmap.width * bitmap.height)
        bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
        var red = 0L
        var green = 0L
        var blue = 0L
        var count = 0L
        for (pixel in pixels) {
            if (Color.alpha(pixel) < 128) continue
            red += Color.red(pixel)
            green += Color.green(pixel)
            blue += Color.blue(pixel)
            count++
        }
        if (count == 0L) return null
        return Color.rgb((red / count).toInt(), (green / count).toInt(), (blue / count).toInt())
    }

    /** [color] with its brightness kept where it shows on a dark page and a light one. */
    fun legible(color: Int): Int {
        val hsv = FloatArray(3)
        Color.colorToHSV(color, hsv)
        hsv[2] = hsv[2].coerceIn(0.55f, 0.85f)
        return Color.HSVToColor(hsv)
    }
}
