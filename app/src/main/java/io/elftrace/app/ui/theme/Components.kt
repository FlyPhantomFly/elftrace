package io.elftrace.app.ui.theme

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.text.input.selectAll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.flow.drop

/** Marks a title, so a screen reader can jump from one to the next. */
fun Modifier.heading(): Modifier = semantics { this.heading() }

/**
 * Small label that names a group of controls or a block of metadata.
 * Quiet on purpose: uppercase, tracked, secondary color.
 */
@Composable
fun Eyebrow(
    text: String,
    modifier: Modifier = Modifier,
    color: Color? = null
) {
    val colors = LocalELFTraceColors.current
    Text(
        text = tr(text),
        color = color ?: colors.textSecondary,
        fontSize = SmallText,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 1.1.sp,
        maxLines = 1,
        modifier = modifier.heading()
    )
}

/** A mutually exclusive filter chip: All / Functions / JNI, Referenced / Unreferenced. */
@Composable
fun ChoiceChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    /** False when [label] is data, such as a symbol name. */
    translate: Boolean = true
) {
    val colors = LocalELFTraceColors.current
    val compact = LocalCompactRows.current
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = colors.card,
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
        border = BorderStroke(
            1.dp,
            if (selected) colors.primary else colors.border
        ),
        modifier = modifier
            .clip(RoundedCornerShape(8.dp))
            .clickable(onClick = onClick)
    ) {
        Box(
            modifier = Modifier.heightIn(min = if (compact) 32.dp else 48.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = if (translate) tr(label) else label,
                color = if (selected) colors.primary else colors.textSecondary,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.2.sp,
                maxLines = 1,
                modifier = Modifier.padding(
                    PaddingValues(
                        horizontal = if (compact) 10.dp else 14.dp,
                        vertical = if (compact) 4.dp else 7.dp
                    )
                )
            )
        }
    }
}

/**
 * Tiny status tag (rules count, RHAI, THUMB). Warm sand for annotations so it
 * reads as metadata, never as an action.
 */
@Composable
fun MetaChip(
    text: String,
    modifier: Modifier = Modifier,
    tone: MetaTone = MetaTone.Annotation
) {
    val colors = LocalELFTraceColors.current
    val fg = when (tone) {
        MetaTone.Annotation -> colors.annotation
        MetaTone.Muted -> colors.textSecondary
        MetaTone.Action -> colors.primary
    }
    Surface(
        shape = RoundedCornerShape(4.dp),
        color = if (tone == MetaTone.Annotation) colors.annotationBg else fg.copy(alpha = 0.12f),
        modifier = modifier
    ) {
        Box(contentAlignment = Alignment.Center) {
            Text(
                text = tr(text),
                color = fg,
                fontSize = SmallText,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.6.sp,
                maxLines = 1,
                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
            )
        }
    }
}

enum class MetaTone { Annotation, Muted, Action }

/**
 * One inline annotation: a string, JNI call or syscall note beside an
 * instruction. Normal weight and mono so it reads as commentary under the
 * payload; the color comes from [ELFTraceColors.annotation] so light theme
 * gets its darker bronze variant instead of unreadable gold.
 */
@Composable
fun AnnotationText(
    text: String,
    modifier: Modifier = Modifier,
    maxLines: Int = Int.MAX_VALUE,
    overflow: TextOverflow = TextOverflow.Clip
) {
    val colors = LocalELFTraceColors.current
    Text(
        text = text,
        color = colors.annotation,
        fontFamily = LocalCodeFontFamily.current,
        fontSize = 11.sp,
        fontWeight = FontWeight.Normal,
        maxLines = maxLines,
        overflow = overflow,
        modifier = modifier
    )
}

/**
 * Height one dialog card may occupy: a compact share of the window (68 %,
 * never more than 520 dp). Every dialog that can grow with its content caps
 * its surface with this and lets the list scroll inside it
 * (`Modifier.weight(1f, fill = false)`), so a sheet never pushes its title or
 * action row off-screen and short content still shrink-wraps.
 */
@Composable
fun dialogMaxHeight(fraction: Float = 0.68f, max: Dp = 520.dp): Dp {
    val screenHeight = LocalConfiguration.current.screenHeightDp.dp
    return dialogMaxHeight(screenHeight, fraction, max)
}

/** Width of a dialog that sets its own: the edges on a phone, a readable measure on a tablet. */
val WideDialogMax = 560.dp

/** Same cap measured against the space a dialog actually has (insets, keyboard). */
fun dialogMaxHeight(windowHeight: Dp, fraction: Float = 0.68f, max: Dp = 520.dp): Dp =
    minOf(windowHeight * fraction, max)

/**
 * A flat text action for places where a boxed button would compete with the
 * content (inline "Settings" next to a title, a tab action). Dialog footers
 * use [DialogSecondaryButton] / [DialogPrimaryButton] / [DialogCloseButton]
 * instead, so every sheet ends in the same 36 dp controls.
 */
@Composable
fun DialogTextButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    tint: Color? = null,
    enabled: Boolean = true,
    bold: Boolean = false
) {
    val colors = LocalELFTraceColors.current
    TextButton(
        onClick = onClick,
        modifier = modifier.height(scaledHeight(if (LocalCompactRows.current) 32.dp else 48.dp)),
        enabled = enabled,
        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp)
    ) {
        Text(
            tr(label),
            color = tint ?: colors.textSecondary,
            fontSize = 12.sp,
            fontWeight = if (bold) FontWeight.SemiBold else FontWeight.Medium
        )
    }
}

/**
 * The one selectable chip look, matching the `Files` / `Strings` choice chips.
 *
 * Material's `FilterChip` defaults to a purple selected tint; every filter chip
 * in a dialog goes through here instead. Selected and unselected chips share the
 * same `colors.card` fill — in dark mode a transparent selected fill reads as a
 * sunken black hole beside its neighbors — so selection is carried only by the
 * `colors.primary` border and label on a flat, zero-elevation chip.
 */
@Composable
fun SelectableChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    fontSize: TextUnit = 11.sp,
    /** False when [label] is data, such as a library name. */
    translate: Boolean = true
) {
    val colors = LocalELFTraceColors.current
    val shown = if (translate) tr(label) else label
    FilterChip(
        selected = selected,
        onClick = onClick,
        enabled = enabled,
        modifier = modifier,
        label = { Text(shown, fontSize = fontSize, fontWeight = if (selected) FontWeight.Medium else FontWeight.Normal) },
        shape = RoundedCornerShape(8.dp),
        colors = FilterChipDefaults.filterChipColors(
            containerColor = colors.card,
            labelColor = colors.textSecondary,
            disabledContainerColor = colors.card,
            disabledLabelColor = colors.textSecondary.copy(alpha = 0.45f),
            selectedContainerColor = colors.card,
            disabledSelectedContainerColor = colors.card,
            selectedLabelColor = colors.primary
        ),
        border = FilterChipDefaults.filterChipBorder(
            enabled = enabled,
            selected = selected,
            borderColor = colors.border,
            selectedBorderColor = colors.primary,
            borderWidth = 1.dp,
            selectedBorderWidth = 1.dp
        ),
        elevation = FilterChipDefaults.filterChipElevation(
            elevation = 0.dp,
            pressedElevation = 0.dp,
            focusedElevation = 0.dp,
            hoveredElevation = 0.dp,
            draggedElevation = 0.dp,
            disabledElevation = 0.dp
        )
    )
}

/**
 * Shared dialog footer metrics: one 36 dp band and one 9 dp corner, matching
 * the Emulation panel, so a sheet's actions are the same size everywhere.
 */
val DialogButtonHeight: Dp = 48.dp
val DialogButtonShape = RoundedCornerShape(9.dp)

/** Height of a dialog's footer buttons: 48 dp normally, 36 dp in the compact density. */
@Composable
fun dialogButtonHeight(): Dp = if (LocalCompactRows.current) 36.dp else DialogButtonHeight

/** Diameter of an icon button's touch target: 48 dp normally, 40 dp compact. */
@Composable
fun touchTarget(): Dp = if (LocalCompactRows.current) 40.dp else 48.dp

/** A row's minimum height: 48 dp normally, 36 dp compact (30/24 for dense code rows). */
@Composable
fun rowHeight(tall: Dp = 48.dp, compact: Dp = 36.dp): Dp =
    if (LocalCompactRows.current) compact else tall

/** An icon button's touch target, 48 dp unless the compact density is on. */
@Composable
fun Modifier.touchIconSize(): Modifier = this.size(touchTarget())

/** At least a 48 dp target for a text action, except in compact rows. */
@Composable
fun Modifier.tapTarget(): Modifier =
    if (LocalCompactRows.current) this else this.minimumInteractiveComponentSize()

/**
 * A quiet footer action (Cancel / No) paired with a [DialogPrimaryButton].
 * Outlined on the dialog border so the pair reads as one row of controls.
 *
 * [accent] marks the one outline action that only unlocks after a selection
 * (XREFs on a picked string): a primary 1 dp border and primary label while it
 * can be pressed, a faded outline and faded label while it cannot.
 */
@Composable
fun DialogSecondaryButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    accent: Boolean = false
) {
    val colors = LocalELFTraceColors.current
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(dialogButtonHeight()),
        shape = DialogButtonShape,
        border = BorderStroke(
            1.dp,
            when {
                !accent -> colors.border
                enabled -> colors.primary
                else -> colors.border.copy(alpha = 0.45f)
            }
        ),
        contentPadding = PaddingValues(horizontal = 16.dp),
        colors = ButtonDefaults.outlinedButtonColors(
            containerColor = Color.Transparent,
            contentColor = if (accent) colors.primary else colors.textSecondary,
            disabledContentColor = colors.textSecondary.copy(alpha = 0.45f)
        )
    ) {
        Text(tr(label), fontSize = 12.5.sp, fontWeight = FontWeight.Medium)
    }
}

/** The one filled action in a dialog footer (Jump / Run / Apply / Patch). */
@Composable
fun DialogPrimaryButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    loading: Boolean = false
) {
    val colors = LocalELFTraceColors.current
    // Same rule the segmented tabs use: the bright dark-theme teal takes the
    // page background, the darker light-theme blue keeps white.
    val onPrimary = colors.onPrimary
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(dialogButtonHeight()),
        shape = DialogButtonShape,
        contentPadding = PaddingValues(horizontal = 16.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = colors.primary,
            contentColor = onPrimary,
            disabledContainerColor = colors.primary.copy(alpha = 0.38f),
            disabledContentColor = onPrimary.copy(alpha = 0.6f)
        )
    ) {
        if (loading) {
            CircularProgressIndicator(
                modifier = Modifier.size(14.dp),
                strokeWidth = 2.dp,
                color = onPrimary
            )
        } else {
            Text(tr(label), fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

/**
 * The dismiss action every dialog ends with. Same outlined 40 dp box as a
 * paired Cancel, so close-only sheets match the ones with a primary action.
 */
@Composable
fun DialogCloseButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    DialogSecondaryButton(label = "Close", onClick = onClick, modifier = modifier)
}

/**
 * The last row of a dialog: right-aligned actions with one consistent 8 dp
 * gap above and nothing below it (the card's own bottom padding is the
 * inset). Using this instead of a Spacer + Row keeps every footer the same
 * distance from the content and from the card edge.
 */
@Composable
fun DialogFooter(
    modifier: Modifier = Modifier,
    horizontalArrangement: Arrangement.Horizontal = Arrangement.End,
    content: @Composable RowScope.() -> Unit
) {
    Row(
        modifier = modifier.fillMaxWidth().padding(top = 8.dp),
        horizontalArrangement = horizontalArrangement,
        verticalAlignment = Alignment.CenterVertically,
        content = content
    )
}

/**
 * A row in a long list: no border, no card, one 44 dp line of content on the
 * page background. Selection is a tinted fill plus, by default, a 3 dp leading
 * accent bar, so the eye lands on the row without a second outline competing
 * with the payload text that has to stay readable. Lists whose rows carry their
 * own payload marker (Hermes functions) pass [selectionBar] off and keep only
 * the tint. [dense] is for a code listing, where context counts for more than a
 * roomy target.
 *
 * A row with a click has no long press of its own unless [onLongClick] is given.
 */
@Composable
fun FlatRow(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    onClickLabel: String? = null,
    onLongClick: (() -> Unit)? = null,
    onLongClickLabel: String? = null,
    selected: Boolean = false,
    selectionBar: Boolean = true,
    dense: Boolean = false,
    content: @Composable RowScope.() -> Unit
) {
    val colors = LocalELFTraceColors.current
    val compact = LocalCompactRows.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(6.dp))
            .background(if (selected) colors.primary.copy(alpha = 0.12f) else Color.Transparent)
            .then(
                if (onClick != null) {
                    Modifier.combinedClickable(
                        role = Role.Button,
                        onClickLabel = onClickLabel,
                        onLongClick = onLongClick,
                        onLongClickLabel = onLongClickLabel,
                        onClick = onClick
                    )
                } else {
                    Modifier
                }
            )
            .heightIn(
                min = when {
                    dense && compact -> 24.dp
                    dense -> 30.dp
                    compact -> 36.dp
                    else -> 48.dp
                }
            )
            .padding(
                start = if (compact) 7.dp else 9.dp,
                end = if (compact) 10.dp else 12.dp,
                top = when {
                    dense && compact -> 3.dp
                    dense -> 5.dp
                    compact -> 5.dp
                    else -> 8.dp
                },
                bottom = when {
                    dense && compact -> 3.dp
                    dense -> 5.dp
                    compact -> 5.dp
                    else -> 8.dp
                }
            ),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (selected && selectionBar) {
            Box(
                Modifier
                    .width(3.dp)
                    .height(if (compact) 18.dp else 24.dp)
                    .background(colors.primary, RoundedCornerShape(2.dp))
            )
            Spacer(Modifier.width(9.dp))
        }
        content()
    }
}

/**
 * A two-or-more way switch for a dialog's sections: a sunken track with one
 * filled pill on the selected label. Counts belong in the label
 * ("Callers (12)"), so the width alone tells the reader where the rows are.
 */
@Composable
fun SegmentedTabs(
    labels: List<String>,
    selected: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
    minTabHeight: Dp = 0.dp
) {
    val colors = LocalELFTraceColors.current
    // White on the dark-theme teal sits at ~2.7:1; the page color on it is ~7:1.
    // The light-theme sky blue is dark enough that white stays the readable choice.
    val onActive = colors.onPrimary
    val minimum = if (LocalCompactRows.current) 34.dp else maxOf(minTabHeight, 48.dp)
    // Names that do not fit side by side (large text) go onto a second row.
    FitRow(
        modifier = modifier
            .fillMaxWidth()
            .background(colors.card, RoundedCornerShape(8.dp))
            .selectableGroup()
            .padding(2.dp)
    ) {
        labels.forEachIndexed { index, label ->
            val active = index == selected
            Box(
                modifier = Modifier
                    .heightIn(min = minimum)
                    .clip(RoundedCornerShape(8.dp))
                    .background(if (active) colors.primary else Color.Transparent)
                    .selectable(selected = active, role = Role.Tab) { onSelect(index) }
                    .padding(vertical = 6.dp, horizontal = 4.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = tr(label),
                    color = if (active) onActive else colors.textSecondary,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    textAlign = TextAlign.Center,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

/**
 * One action in a dialog grid: a small icon over a short label, in the same
 * 9 dp semi-box the patch presets and dialog footers use. Two fit on a 360 dp
 * row, so a pair never leaves a gap on the right.
 *
 * The tile is roomy by default (54 dp); [inline] puts the icon beside the
 * label instead of above it, which is how the shorter 38 dp footer actions
 * (Undo / Export) stay on one crisp line.
 */
@Composable
fun SheetActionTile(
    label: String,
    icon: ImageVector,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    tint: Color? = null,
    enabled: Boolean = true,
    height: Dp = 54.dp,
    inline: Boolean = false
) {
    val colors = LocalELFTraceColors.current
    val iconTint = if (enabled) (tint ?: colors.primary) else colors.textSecondary
    val labelColor = if (enabled) colors.textPrimary else colors.textSecondary
    val actual = if (LocalCompactRows.current) minOf(height, 38.dp) else maxOf(height, 48.dp)
    Surface(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(9.dp),
        color = colors.card,
        modifier = modifier.height(actual)
    ) {
        if (inline) {
            Row(
                modifier = Modifier.fillMaxSize().padding(horizontal = 8.dp),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    icon,
                    contentDescription = null,
                    tint = iconTint,
                    modifier = Modifier.size(15.dp)
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    tr(label),
                    color = labelColor,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis
                )
            }
        } else {
            Column(
                modifier = Modifier.fillMaxSize(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center
            ) {
                Icon(
                    icon,
                    contentDescription = null,
                    tint = iconTint,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    tr(label),
                    color = labelColor,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

/**
 * A quieter switch than the Material default: an outlined pill with no filled
 * track, one theme-colored thumb, and 36×20dp instead of 52×32dp so it sits
 * level with the label text instead of shouting.
 */
@Composable
fun ThemedSwitch(
    checked: Boolean,
    modifier: Modifier = Modifier,
    onCheckedChange: ((Boolean) -> Unit)? = null,
    contentDescription: String? = null
) {
    val colors = LocalELFTraceColors.current
    val progress by animateFloatAsState(if (checked) 1f else 0f, label = "switch")
    val thumbColor by animateColorAsState(
        if (checked) colors.primary else colors.textSecondary.copy(alpha = 0.55f),
        label = "switchThumb"
    )
    val trackWidth = 36.dp
    val trackHeight = 20.dp
    val inset = 3.dp
    val thumbSize = 12.dp
    val touch = touchTarget()
    val interactionSource = remember { MutableInteractionSource() }
    Box(
        // A 48×48dp tap target around the 36×20dp pill, flush with the row's
        // right edge like the M3 switch it replaces. No indication: the
        // ripple/state layer was the gray block the pill sat inside on tap.
        // A null callback is for a visual switch inside a toggleable row.
        modifier = modifier
            .size(width = touch, height = touch)
            .then(
                if (onCheckedChange != null) {
                    Modifier.toggleable(
                        value = checked,
                        interactionSource = interactionSource,
                        indication = null,
                        role = Role.Switch,
                        onValueChange = onCheckedChange
                    )
                } else {
                    Modifier
                }
            )
            .then(
                if (contentDescription != null) {
                    Modifier.semantics { this.contentDescription = contentDescription }
                } else {
                    Modifier
                }
            ),
        contentAlignment = Alignment.CenterEnd
    ) {
        Box(
            modifier = Modifier
                .size(trackWidth, trackHeight)
                .clip(CircleShape)
                .border(
                    1.dp,
                    if (checked) colors.primary.copy(alpha = 0.75f) else colors.border,
                    CircleShape
                )
        ) {
            Box(
                modifier = Modifier
                    .align(Alignment.CenterStart)
                    .offset { IntOffset((inset + (trackWidth - inset * 2 - thumbSize) * progress).roundToPx(), 0) }
                    .size(thumbSize)
                    .background(thumbColor, CircleShape)
            )
        }
    }
}

/** One action inside an [OverflowMenu]. */
data class OverflowAction(
    val label: String,
    val enabled: Boolean = true,
    val onClick: () -> Unit
)

/**
 * The ⋮ button and its menu: actions that are not worth a permanent button.
 * The menu closes itself after an action, so a caller never has to track an
 * expanded flag of its own.
 */
@Composable
fun OverflowMenu(
    actions: List<OverflowAction>,
    modifier: Modifier = Modifier,
    contentDescription: String = "More actions"
) {
    val colors = LocalELFTraceColors.current
    var open by remember { mutableStateOf(false) }
    Box(modifier = modifier) {
        IconButton(onClick = { open = true }, modifier = Modifier.touchIconSize()) {
            Icon(
                Icons.Default.MoreVert,
                contentDescription = tr(contentDescription),
                tint = colors.textSecondary,
                modifier = Modifier.size(20.dp)
            )
        }
        DropdownMenu(
            expanded = open,
            onDismissRequest = { open = false },
            containerColor = colors.card,
            shape = RoundedCornerShape(12.dp),
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier.widthIn(min = 184.dp)
        ) {
            actions.forEach { action ->
                DropdownMenuItem(
                    text = {
                        Text(
                            tr(action.label),
                            color = if (action.enabled) colors.textPrimary else colors.textSecondary,
                            fontSize = 13.sp
                        )
                    },
                    enabled = action.enabled,
                    onClick = {
                        open = false
                        action.onClick()
                    }
                )
            }
        }
    }
}

/**
 * The one-line search and filter field of every list: 40 dp, no floating
 * label, a cross to clear it. [trailing] goes between the text and the cross,
 * for a match counter. It never corrects: names and constants are not prose.
 */
@Composable
fun FilterField(
    state: TextFieldState,
    placeholder: String,
    modifier: Modifier = Modifier,
    onSubmit: (() -> Unit)? = null,
    trailing: @Composable RowScope.() -> Unit = {}
) {
    val colors = LocalELFTraceColors.current
    val keyboard = LocalSoftwareKeyboardController.current
    var focused by remember { mutableStateOf(false) }
    val hint = tr(placeholder)
    BasicTextField(
        state = state,
        lineLimits = TextFieldLineLimits.SingleLine,
        textStyle = TextStyle(
            color = colors.textPrimary,
            fontSize = 12.sp,
            fontFamily = LocalCodeFontFamily.current
        ),
        cursorBrush = SolidColor(colors.primary),
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, imeAction = ImeAction.Search),
        onKeyboardAction = {
            keyboard?.hide()
            onSubmit?.invoke()
        },
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = rowHeight(tall = 48.dp, compact = 36.dp))
            .onFocusChanged { focused = it.isFocused }
            .semantics { contentDescription = hint },
        decorator = { inner ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = rowHeight(tall = 48.dp, compact = 36.dp))
                    .background(colors.card, RoundedCornerShape(8.dp))
                    .border(
                        1.dp,
                        if (focused) colors.primary else colors.border,
                        RoundedCornerShape(8.dp)
                    )
                    .padding(start = 10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    Icons.Default.Search,
                    contentDescription = null,
                    tint = colors.textSecondary,
                    modifier = Modifier.size(15.dp)
                )
                Spacer(Modifier.width(6.dp))
                Box(Modifier.weight(1f)) {
                    if (state.text.isEmpty()) {
                        Text(
                            text = hint,
                            color = colors.textSecondary,
                            fontFamily = LocalCodeFontFamily.current,
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.clearAndSetSemantics {}
                        )
                    }
                    inner()
                }
                trailing()
                if (state.text.isNotEmpty()) {
                    IconButton(onClick = { state.clearText() }, modifier = Modifier.touchIconSize()) {
                        Icon(
                            Icons.Default.Close,
                            contentDescription = tr("Clear filter"),
                            tint = colors.textSecondary,
                            modifier = Modifier.size(15.dp)
                        )
                    }
                } else {
                    Spacer(Modifier.width(10.dp))
                }
            }
        }
    )
}

/**
 * Puts the cursor in a search field each time [request] grows. Its old text is
 * selected, so typing starts a new search.
 */
@Composable
fun FocusSearch(requester: FocusRequester, state: TextFieldState, request: Int) {
    LaunchedEffect(request) {
        if (request > 0) {
            requester.requestFocus()
            state.edit { selectAll() }
        }
    }
}

/**
 * The state of a field whose text a state holder wants to know. The field owns
 * the text from [initial] on and [onChange] only reports it: writing it back
 * could overwrite what was typed since. A new [key] starts over.
 */
@Composable
fun rememberReportingFieldState(initial: String, key: Any? = Unit, onChange: (String) -> Unit): TextFieldState {
    val state = rememberSaveable(key, saver = TextFieldState.Saver) { TextFieldState(initial) }
    val report by rememberUpdatedState(onChange)
    LaunchedEffect(state) {
        snapshotFlow { state.text.toString() }.drop(1).collect { report(it) }
    }
    return state
}

/**
 * The height of a control with text: [base] at normal size, more when the font
 * is large enough to be cut off by it.
 */
@Composable
fun scaledHeight(base: Dp): Dp = with(LocalDensity.current) { maxOf(base, 12.sp.toDp() * 2.2f) }
