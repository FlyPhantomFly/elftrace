package io.elftrace.app.ui.components

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.res.painterResource
import io.elftrace.app.core.AppLogo

/** [logo] the way a launcher crops it: the middle two thirds of its picture. */
@Composable
internal fun LogoImage(logo: AppLogo, modifier: Modifier = Modifier) {
    Box(modifier.clip(RoundedCornerShape(percent = 28))) {
        val cropped = Modifier.fillMaxSize().scale(1.5f)
        Image(painterResource(logo.background), contentDescription = null, modifier = cropped)
        Image(painterResource(logo.foreground), contentDescription = null, modifier = cropped)
    }
}
