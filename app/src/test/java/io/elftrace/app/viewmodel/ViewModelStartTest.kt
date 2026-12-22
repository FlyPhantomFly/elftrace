package io.elftrace.app.viewmodel

import androidx.lifecycle.viewModelScope
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.Job
import kotlinx.coroutines.job
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * Properties are set from top to bottom, so work that the constructor starts on
 * another thread can find the later ones still null. The app crashed at start
 * that way, now and then.
 */
@RunWith(RobolectricTestRunner::class)
class ViewModelStartTest {
    @Test
    fun `building the view model starts nothing in the background`() {
        val model = ELFTraceViewModel(ApplicationProvider.getApplicationContext())
        assertEquals(emptyList<Job>(), model.viewModelScope.coroutineContext.job.children.toList())
        model.loadRemembered()
        assertEquals(1, model.viewModelScope.coroutineContext.job.children.count())
    }
}
