package io.elftrace.app.viewmodel

import io.elftrace.app.core.DexPage
import io.elftrace.app.core.DexTarget
import io.elftrace.app.core.PackageEngine
import io.elftrace.app.core.PackageEngineException
import io.elftrace.app.core.ResourcePage
import io.elftrace.app.core.models.DexClass
import io.elftrace.app.core.models.DexCode
import io.elftrace.app.core.models.DexEdit
import io.elftrace.app.core.models.DexEditPreview
import io.elftrace.app.core.models.DexInstruction
import io.elftrace.app.core.models.DexReference
import io.elftrace.app.core.models.DexString
import io.elftrace.app.core.models.PackageComponent
import io.elftrace.app.core.models.PackageResource
import io.elftrace.app.core.models.PackageSummary
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExecutorCoroutineDispatcher
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The package screen's state against an engine that records what it is asked. */
class PackageBrowserTest {
    private val asked: MutableList<String> = Collections.synchronizedList(mutableListOf())
    private val opened: MutableSet<Long> = Collections.synchronizedSet(mutableSetOf())
    private val canceled: MutableSet<Long> = Collections.synchronizedSet(mutableSetOf())

    @Volatile private var holdOpen: CountDownLatch? = null

    @Volatile private var failure: String? = null

    private val engine = object : PackageEngine {
        private var tokens = 0L
        private var sessions = 0L

        private fun note(text: String) {
            asked += text
            failure?.let { throw PackageEngineException(it) }
        }

        override fun summary(path: String): PackageSummary {
            note("summary $path")
            return PackageSummary(path = path, packageName = "com.example")
        }

        override fun open(paths: List<String>, token: Long): Long {
            asked += "open"
            holdOpen?.await(5, TimeUnit.SECONDS)
            return (++sessions).also { opened += it }
        }

        override fun close(session: Long) {
            opened -= session
        }

        override fun classes(session: Long, filter: String, offset: Int, token: Long): DexPage<DexClass> {
            note("classes '$filter' $offset")
            return DexPage(List(2) { DexClass(descriptor = "L$filter${offset + it};") }, 5, offset + 2 < 5)
        }

        override fun classDetail(session: Long, descriptor: String, token: Long): DexClass {
            note("class $descriptor")
            return DexClass(descriptor = descriptor)
        }

        override fun strings(session: Long, filter: String, offset: Int, token: Long): DexPage<DexString> {
            note("strings '$filter' $offset")
            return DexPage(listOf(DexString(value = filter)), 1, false)
        }

        override fun code(
            session: Long, descriptor: String, method: String, signature: String, offset: Int, token: Long
        ): DexCode {
            note("code $method $offset")
            return DexCode(
                descriptor = descriptor, name = method, signature = signature, total = 50,
                truncated = offset + 10 < 50, instructions = List(10) { DexInstruction(offset + it, "nop") }
            )
        }

        override fun uses(
            session: Long, target: DexTarget, exact: Boolean, offset: Int, token: Long
        ): DexPage<DexReference> {
            note("uses ${target.text} $exact $offset")
            return DexPage(listOf(DexReference(descriptor = "Luser;", method = "m")), -1, false)
        }

        override fun previewEdit(session: Long, edit: DexEdit, token: Long): DexEditPreview {
            note("preview ${edit.kind} ${edit.value}")
            if (edit.value == "bad") throw PackageEngineException("'bad' is not a number")
            return DexEditPreview(edit.dex, 0, listOf("0000  mul-int"), listOf("0000  const/4 v0, 1", "0001  return v0"))
        }

        override fun writeEdits(session: Long, edits: List<DexEdit>, dir: String, token: Long): io.elftrace.app.core.DexWriteFiles {
            note("write ${edits.size}")
            return io.elftrace.app.core.DexWriteFiles(replaced = edits.associate { it.dex to "$dir/patched.dex" })
        }

        override fun hashes(session: Long, token: Long): Map<String, String> {
            note("hashes")
            return mapOf("classes.dex" to "aa", "classes2.dex" to "bb")
        }

        override fun components(path: String): List<PackageComponent> {
            note("components $path")
            if ("split" in path) throw PackageEngineException("the package has no AndroidManifest.xml at its root")
            return listOf(PackageComponent("activity", "Main"))
        }

        override fun resources(paths: List<String>, filter: String, type: String?, offset: Int): ResourcePage {
            note("resources $paths '$filter' $type $offset")
            return ResourcePage(DexPage(List(2) { PackageResource("$filter${offset + it}") }, -1, offset == 0), mapOf("string" to 4))
        }

        override fun newToken(): Long = ++tokens
        override fun cancel(token: Long) {
            canceled += token
        }
    }

    // One thread stands in for the main thread, as the browser expects.
    private val main: ExecutorCoroutineDispatcher =
        java.util.concurrent.Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + main)
    private val browser = PackageBrowser(scope, engine, Dispatchers.IO, paths = { it.paths })
    private val state get() = browser.state.value

    @After
    fun stop() {
        scope.cancel()
        main.close()
    }

    private fun on(action: PackageBrowser.() -> Unit) = runBlocking { withContext(main) { browser.action() } }

    private fun waitFor(what: String, condition: () -> Boolean) {
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (!condition()) {
            if (System.nanoTime() > end) throw AssertionError("no $what: $state, asked $asked")
            Thread.sleep(2)
        }
    }

    private fun openPackage() {
        on {
            setSource(ApkSource("demo", listOf("/a.apk")))
            open()
        }
        waitFor("overview") { state.overview.value != null }
    }

    @Test
    fun anEditIsPreviewedKeptReplacedAndWritten() {
        openPackage()
        val gate = DexEdit("classes.dex", "LGate;", "licensed", "(I)Z", "return", value = "true")
        on { previewEdit(gate.copy(value = "bad")) }
        waitFor("refusal") { state.draft?.preview?.error != null }
        assertEquals("'bad' is not a number", state.draft?.preview?.error)
        on { keepEdit() }
        assertTrue("a refused edit is not kept", state.edits.isEmpty())

        on { previewEdit(gate) }
        waitFor("preview") { state.draft?.preview?.value != null }
        assertEquals(listOf("0000  const/4 v0, 1", "0001  return v0"), state.draft?.preview?.value?.after)
        on { keepEdit() }
        assertEquals(listOf(gate), state.edits)
        assertNull(state.draft)

        // A second return for the same method replaces the first.
        val other = gate.copy(value = "false")
        on { previewEdit(other) }
        waitFor("preview 2") { state.draft?.preview?.value != null }
        on { keepEdit() }
        assertEquals(listOf(other), state.edits)
        assertEquals("Return false", other.label)
        assertEquals("Gate.licensed", other.where)

        val written = runBlocking { browser.writeEdits("/out", state.edits) }
        assertEquals(mapOf("classes.dex" to "/out/patched.dex"), written.replaced)
        on { removeEdit(other) }
        assertTrue(state.edits.isEmpty())
    }

    @Test
    fun theBytecodeIsUnpackedOnceAndFreedOnClose() {
        openPackage()
        assertFalse("the overview does not need it", "open" in asked)
        on { selectTab(PackageTab.Classes) }
        waitFor("classes") { state.classes.rows.size == 2 }
        on { selectTab(PackageTab.Strings) }
        waitFor("strings") { state.strings.rows.isNotEmpty() }
        assertEquals(1, asked.count { it == "open" })
        assertEquals(1, opened.size)
        on { close() }
        waitFor("close") { opened.isEmpty() }
        assertFalse(state.open)
        // What was read is still there; the next question opens it again.
        on { open() }
        assertEquals(PackageTab.Strings, state.place.tab)
        on { openClass("La;") }
        waitFor("class") { state.classDetail.value?.descriptor == "La;" }
        assertEquals(2, asked.count { it == "open" })
    }

    @Test
    fun aSessionThatOpensAfterTheScreenClosedIsClosedToo() {
        openPackage()
        holdOpen = CountDownLatch(1)
        on { selectTab(PackageTab.Classes) }
        waitFor("open call") { "open" in asked }
        on { close() }
        assertFalse("no spinner is left behind", state.classes.loading)
        holdOpen!!.countDown()
        waitFor("session") { canceled.isNotEmpty() }
        waitFor("late close") { opened.isEmpty() }
        assertTrue(state.classes.rows.isEmpty())
    }

    @Test
    fun typingAsksOnceForTheLastText() {
        openPackage()
        on { selectTab(PackageTab.Classes) }
        waitFor("classes") { state.classes.rows.isNotEmpty() }
        on { setClassFilter("a") }
        on { setClassFilter("ab") }
        on { setClassFilter("abc ") }
        assertTrue("the old rows stay meanwhile", state.classes.rows.isNotEmpty())
        waitFor("answer") { state.classes.rows.firstOrNull()?.descriptor == "Labc0;" }
        assertEquals(listOf("classes 'abc' 0"), asked.filter { "'a" in it })
    }

    @Test
    fun aListGrowsToItsEndAndStops() {
        openPackage()
        on { selectTab(PackageTab.Classes) }
        waitFor("page 1") { state.classes.rows.size == 2 && !state.classes.loading }
        on { loadMore(); loadMore() }
        waitFor("page 2") { state.classes.rows.size == 4 && !state.classes.loading }
        on { loadMore() }
        waitFor("page 3") { state.classes.rows.size == 6 }
        assertFalse(state.classes.more)
        on { loadMore() }
        assertEquals(3, asked.count { it.startsWith("classes") })
        assertEquals(listOf(0, 2, 4), asked.filter { it.startsWith("classes") }.map { it.substringAfterLast(' ').toInt() })
    }

    @Test
    fun linksAreWalkedBackAndTabsStartOver() {
        openPackage()
        on { selectTab(PackageTab.Classes) }
        on { openClass("La;") }
        on { openMethod("La;", "f", "()V") }
        waitFor("code") { state.code.value?.name == "f" }
        val target = DexTarget(DexTarget.Kind.Method, "La;->f()V")
        on { findUses(target) }
        waitFor("uses") { state.uses.rows.isNotEmpty() }
        assertTrue("uses La;->f()V true 0" in asked)
        on { openMethod("Luser;", "m", "()V", 3) }
        waitFor("caller") { state.code.value?.name == "m" }

        on { back() }
        assertEquals(PackageTab.Uses, state.place.tab)
        on { back() }
        assertEquals("f", (state.place as PackagePlace.MethodPage).name)
        waitFor("f again") { state.code.value?.name == "f" }
        on { back() }
        assertEquals(PackagePlace.ClassPage("La;"), state.place)
        on { selectTab(PackageTab.Uses) }
        assertEquals("the last search is still shown", target, state.usesQuery?.target)
        on { assertFalse(back()) }
        assertFalse(state.open)
    }

    @Test
    fun aSearchFromTheFieldReplacesTheLastOne() {
        openPackage()
        on { selectTab(PackageTab.Uses) }
        on { findUses(DexTarget(DexTarget.Kind.Text, "a"), false) }
        on { findUses(DexTarget(DexTarget.Kind.Text, "b"), false) }
        assertEquals(1, state.history.size)
        waitFor("b") { "uses b false 0" in asked && state.uses.rows.isNotEmpty() }
    }

    @Test
    fun aUseFarIntoAMethodIsLoadedBeforeItIsShown() {
        openPackage()
        on { openMethod("La;", "long", "()V", 34) }
        waitFor("code") { state.code.value != null }
        assertEquals(40, state.code.value!!.instructions.size)
        on { loadMore() }
        waitFor("rest") { state.code.value!!.instructions.size == 50 }
        assertFalse(state.code.value!!.truncated)
        assertEquals((0 until 50).toList(), state.code.value!!.instructions.map { it.offset })
    }

    @Test
    fun aRefusalIsShownAndCanBeRetried() {
        openPackage()
        failure = "no class Lx; in this package"
        on { openClass("Lx;") }
        waitFor("error") { state.classDetail.error != null }
        assertNull(state.classDetail.value)
        failure = null
        on { retry() }
        waitFor("class") { state.classDetail.value != null }
    }

    @Test
    fun anotherPackageStartsClean() {
        openPackage()
        on { selectTab(PackageTab.Classes) }
        waitFor("classes") { state.classes.rows.isNotEmpty() }
        on { setSource(ApkSource("other", listOf("/b.apk"))) }
        waitFor("close") { opened.isEmpty() }
        assertEquals(PackageUiState(label = "other"), state)
        on { setSource(null) }
        on { open() }
        assertFalse("nothing to open", state.open)
    }

    @Test
    fun componentsAndResourcesNeedNoBytecode() {
        on {
            setSource(ApkSource("demo", listOf("/a.apk", "/split.apk")))
            open()
            selectTab(PackageTab.Components)
        }
        waitFor("components") { state.components.value != null }
        assertEquals(listOf("Main"), state.components.value?.map { it.name })
        on { selectTab(PackageTab.Resources) }
        waitFor("resources") { state.resources.rows.size == 2 }
        assertEquals(mapOf("string" to 4), state.resourceTypes)
        on { loadMore() }
        waitFor("more resources") { state.resources.rows.size == 4 }
        on { setResourceType("string") }
        waitFor("one type") { "resources [/a.apk, /split.apk] '' string 0" in asked }
        on { setResourceFilter(" app ") }
        waitFor("a name") { state.resources.rows.firstOrNull()?.id == "app0" }
        assertFalse("open" in asked)
        // Coming back asks nothing again.
        val before = asked.size
        on { selectTab(PackageTab.Components) }
        on { selectTab(PackageTab.Resources) }
        assertEquals(before, asked.size)
    }

    @Test
    fun aPackageWithoutAnyManifestSaysSo() {
        on {
            setSource(ApkSource("demo", listOf("/split.apk")))
            open()
            selectTab(PackageTab.Components)
        }
        waitFor("the reason") { state.components.error != null }
    }
}
