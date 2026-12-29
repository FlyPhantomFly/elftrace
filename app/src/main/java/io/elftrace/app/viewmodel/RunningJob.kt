package io.elftrace.app.viewmodel

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.flow.stateIn

/** Something the app is working on, wherever the user is. */
data class RunningJob(
    /** English, translated when shown. */
    val title: String,
    val detail: String = "",
    /** 0 to 1, or null while the length is unknown. */
    val progress: Float? = null,
    /** The user chose to run it, so it goes on when they leave the app. */
    val lasting: Boolean = false,
    /** Null for work that cannot be stopped halfway. */
    val cancel: (() -> Unit)? = null,
    /** Shows the screen or sheet it belongs to. */
    val open: () -> Unit = {}
)

/** The jobs of [sources] that are running, in that order. */
internal fun runningJobs(scope: CoroutineScope, sources: List<Flow<RunningJob?>>): StateFlow<List<RunningJob>> =
    combine(sources.map { source -> source.distinctUntilChanged().onStart { emit(null) } }) { it.filterNotNull() }
        .stateIn(scope, SharingStarted.Lazily, emptyList())
