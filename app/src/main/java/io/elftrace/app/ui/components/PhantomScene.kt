package io.elftrace.app.ui.components

import android.animation.ValueAnimator
import android.os.Build
import android.provider.Settings
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Fill
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.PHANTOM_GROUND
import io.elftrace.app.ui.theme.PhantomEyes
import io.elftrace.app.ui.theme.PhantomFigure
import io.elftrace.app.ui.theme.PhantomScenery
import io.elftrace.app.ui.theme.PicturePart
import kotlinx.coroutines.launch

/** False when the user switched Android's animations off. */
@Composable
internal fun animationsOn(): Boolean {
    val context = LocalContext.current
    return remember {
        if (Build.VERSION.SDK_INT >= 26) {
            ValueAnimator.areAnimatorsEnabled()
        } else {
            Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) > 0f
        }
    }
}

private const val DRAW_MS = 850

/** How much of the time the flight takes; the eyes light up in the rest. */
private const val FLIGHT_END = 0.7f

/** Star positions (x, y, radius) as parts of the scene's width and height. */
private val Stars = floatArrayOf(
    0.11f, 0.40f, 1.2f, 0.33f, 0.08f, 1.0f, 0.44f, 0.05f, 0.8f, 0.05f, 0.09f, 0.9f, 0.66f, 0.16f, 0.9f,
    0.83f, 0.24f, 1.0f, 0.72f, 0.05f, 1.2f, 0.94f, 0.36f, 1.3f, 0.27f, 0.17f, 0.7f, 0.04f, 0.56f, 0.8f
)

private const val SKY_TOP = 0xFF0B2447
private const val SKY_BOTTOM = 0xFF4C9CC4
private const val MOON = 0xFFDCEFFA
private const val MOON_SHADE = 0xFFA9CFE6
private const val STAR = 0xFFEAF6FD
private const val EYE = 0xFFB981FF
private const val EYE_CORE = 0xFFF6E9FF

/** The scenery's own size, and the part of the traced picture that the phantom fills. */
private const val SCENE_W = 360f
private const val SCENE_H = 280f
private const val FIGURE_X = 269f
private const val FIGURE_Y = 397f
private const val FIGURE_H = 437f

private class DrawnPart(val path: Path, val brush: Brush, val stroke: Stroke?)

private fun List<PicturePart>.drawn() = map { part ->
    val path = part.data.toPath()
    val box = path.getBounds()
    DrawnPart(
        path,
        Brush.verticalGradient(listOf(Color(part.top), Color(part.bottom)), box.top, maxOf(box.bottom, box.top + 1f)),
        if (part.stroke > 0f) Stroke(part.stroke, cap = StrokeCap.Round, join = StrokeJoin.Round) else null
    )
}

private fun String.toPath() = PathParser().parsePathString(this).toPath()

private fun DrawScope.draw(parts: List<DrawnPart>, alpha: Float = 1f) =
    parts.forEach { drawPath(it.path, it.brush, alpha, it.stroke ?: Fill) }

/**
 * The phantom over snowy mountains at night. When [animate] is set it flies in and
 * its eyes light up. It is there to look at only: nothing waits for it, and a tap
 * finishes it.
 */
@Composable
internal fun PhantomScene(animate: Boolean, modifier: Modifier = Modifier, onDone: () -> Unit = {}) {
    val page = LocalELFTraceColors.current.bg
    val progress = remember { Animatable(if (animate) 0f else 1f) }
    val scope = rememberCoroutineScope()
    LaunchedEffect(Unit) {
        progress.animateTo(1f, tween(DRAW_MS, easing = LinearEasing))
        onDone()
    }
    val scenery = remember { PhantomScenery.drawn() }
    val figure = remember { PhantomFigure.drawn() }
    val ground = remember { PHANTOM_GROUND.toPath() }
    Canvas(modifier.clipToBounds().pointerInput(Unit) { detectTapGestures { scope.launch { progress.snapTo(1f) } } }) {
        val at = progress.value
        // A dark page runs into the sky; a light one starts it at its own blue.
        val top = if (page.luminance() < 0.2f) page else Color(SKY_TOP)
        drawRect(Brush.verticalGradient(0f to top, 0.35f to Color(SKY_TOP), 1f to Color(SKY_BOTTOM)))
        sky()
        scale(size.width / SCENE_W, size.height / SCENE_H, Offset.Zero) { draw(scenery) }

        val flight = FastOutSlowInEasing.transform((at / FLIGHT_END).coerceAtMost(1f))
        val still = size.height * 0.84f / FIGURE_H
        withTransform({
            translate(
                size.width * (0.51f + 0.32f * (1f - flight)),
                size.height * (0.46f + 0.2f * (1f - flight))
            )
            scale(still * (0.55f + 0.45f * flight), still * (0.55f + 0.45f * flight), Offset.Zero)
            translate(-FIGURE_X, -FIGURE_Y)
        }) {
            draw(figure, (flight * 2f).coerceAtMost(1f))
            eyes(eyesOpen(((at - FLIGHT_END) / (1f - FLIGHT_END)).coerceIn(0f, 1f)))
        }
        scale(size.width / SCENE_W, size.height / SCENE_H, Offset.Zero) { drawPath(ground, page) }
    }
}

private fun DrawScope.sky() {
    for (i in Stars.indices step 3) {
        drawCircle(Color(STAR), Stars[i + 2] * density, Offset(Stars[i] * size.width, Stars[i + 1] * size.height))
    }
    val r = size.height * 0.073f
    val moon = Offset(size.width * 0.15f, size.height * 0.2f)
    drawCircle(Color(MOON), r * 1.35f, moon, alpha = 0.18f)
    drawCircle(Color(MOON), r, moon)
    drawCircle(Color(MOON_SHADE), r * 0.24f, moon + Offset(-r * 0.3f, -r * 0.2f))
    drawCircle(Color(MOON_SHADE), r * 0.3f, moon + Offset(r * 0.35f, r * 0.3f))
}

/** In the picture's pixels; [open] squeezes them to a line and lights them. */
private fun DrawScope.eyes(open: Float) {
    if (open <= 0f) return
    for (i in PhantomEyes.indices step 2) {
        val middle = Offset(PhantomEyes[i], PhantomEyes[i + 1])
        drawCircle(Color(EYE), 18f, middle, alpha = 0.3f * open)
        scale(1f, open, middle) {
            drawCircle(Color(EYE), 10.5f, middle)
            drawCircle(Color(EYE_CORE), 7f, middle)
        }
    }
}

/** They open, blink once and stay open. */
internal fun eyesOpen(time: Float): Float = when {
    time < 0.35f -> time / 0.35f
    time < 0.6f -> 1f
    time < 0.72f -> 1f - (time - 0.6f) / 0.12f
    time < 0.84f -> (time - 0.72f) / 0.12f
    else -> 1f
}
