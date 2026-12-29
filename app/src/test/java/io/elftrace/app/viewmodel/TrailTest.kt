package io.elftrace.app.viewmodel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TrailTest {
    private var now = 0L
    private val trail = Trail { now }
    private lateinit var here: Place

    /** A jump by hand: well after the one before. */
    private fun go(to: Place) {
        now += 1000
        trail.leave(here)
        here = to
    }

    private fun code(address: Long, tab: Int = 0, row: Long = address) =
        Place(Screen.Code, codeTab = tab, address = address, name = "f$address", row = row)

    @Test
    fun `back walks a whole trip in reverse and forward repeats it`() {
        val trip = listOf(
            Place(Screen.Files),
            Place(Screen.Files, address = 1, name = "first"),
            code(0x10, row = 0x18),
            Place(Screen.Analysis, analysisTab = ANALYSIS_TAB_STRINGS, address = 0x10, name = "f16"),
            code(0x20, tab = 1),
            code(0x30)
        )
        here = trip.first()
        trip.drop(1).forEach(::go)
        for (place in trip.reversed().drop(1)) {
            here = trail.back(here)!!
            assertEquals(place, here)
        }
        assertNull(trail.back(here))
        for (place in trip.drop(1)) {
            here = trail.forward(here)!!
            assertEquals(place, here)
        }
        assertNull(trail.forward(here))
    }

    @Test
    fun `a jump that changes function and screen in two calls is one step`() {
        here = Place(Screen.Files, address = 1)
        now = 1000
        trail.leave(here)
        now += 5
        trail.leave(here.copy(address = 2))
        assertEquals(1, trail.state.value.back.size)
    }

    @Test
    fun `a jump after going back forgets the way forward`() {
        here = code(1)
        go(code(2))
        here = trail.back(here)!!
        go(code(3))
        assertNull(trail.forward(here))
        assertEquals(code(1), trail.back(here))
    }

    @Test
    fun `the code buttons pass over places without other code`() {
        here = code(1)
        go(code(2))
        go(Place(Screen.Analysis, address = 2))
        assertTrue(trail.state.value.canStepBack(here))
        assertEquals(code(1), trail.codeBack(here))
        assertFalse(trail.state.value.canStepBack(code(1)))
        assertEquals(code(2), trail.codeForward(code(1)))
    }

    @Test
    fun `going to and fro between two screens piles up nothing`() {
        here = code(1)
        repeat(4) {
            now += 1000
            trail.choose(here, Screen.Analysis)
            here = Place(Screen.Analysis, address = 1)
            now += 1000
            trail.choose(here, Screen.Code)
            here = code(1)
        }
        assertTrue(trail.state.value.back.size <= 1)
    }

    @Test
    fun `another file leaves no code of the old one behind`() {
        here = code(1)
        go(code(2))
        trail.newFile(Place(Screen.Files, address = 2, name = "old"))
        assertEquals(listOf(Place(Screen.Files)), trail.state.value.back)
        assertEquals(emptyList<Place>(), trail.recent(code(9)))
    }

    @Test
    fun `recent places are newest first and each once`() {
        here = code(1)
        go(code(2))
        go(code(1))
        go(code(3))
        go(code(4))
        assertEquals(listOf(3L, 1L, 2L), trail.recent(here).map { it.address })
    }
}
