package io.elftrace.app.ui.screens

/** "1 block" / "8 blocks": the count always agrees with the noun it labels. */
internal fun plural(count: Int, singular: String, plural: String = singular + "s"): String =
    plural(count.toLong(), singular, plural)

/** Long-typed counts (byte totals, Hermes bundle statistics). */
internal fun plural(count: Long, singular: String, plural: String = singular + "s"): String =
    "${"%,d".format(count)} ${pluralNoun(count, singular, plural)}"

/** The noun alone, for counts already formatted elsewhere (e.g. "18.9k"). */
internal fun pluralNoun(count: Long, singular: String, plural: String = singular + "s"): String =
    if (count == 1L) singular else plural
