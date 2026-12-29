package io.elftrace.app.ui.theme

// Written by `tools/make_logos.py`.

/** A shape with its colour at the top and at the bottom; a [stroke] of 0 means filled. */
internal class PicturePart(val data: String, val top: Long, val bottom: Long, val stroke: Float = 0f)

/** The phantom of the start screen, back to front, in the pixels of the picture it was traced from. */
internal val PhantomFigure = listOf(
    PicturePart(
        "M190,332 C168,314 152,284 141,246 Q135,232 122,237 L102,279 L107,291 L119,268 C102,318 " +
            "74,392 40,459 C58,441 82,430 103,428 C114,446 116,488 107,525 C124,501 146,486 170,481 " +
            "L196,400 Z M332,312 C360,292 378,252 381,199 Q384,177 401,180 L438,219 L434,229 L411,212 " +
            "C442,250 476,298 498,342 C480,335 462,336 451,343 C446,364 456,396 467,419 C441,400 " +
            "414,398 397,418 L380,452 C378,484 396,510 391,539 C378,505 362,484 338,472 Z",
        0xFF123A6B, 0xFF0B2347
    ),
    PicturePart(
        "M123,248 C120,320 112,380 103,428 M126,248 C142,320 152,400 146,484 M399,190 C424,240 " +
            "440,290 451,343 M394,192 C402,270 406,350 397,418",
        0xFF3E8DB8, 0xFF245F8C, 3.0f
    ),
    PicturePart(
        "M187,342 C176,344 171,352 169,364 L156,466 C154,480 160,487 170,487 C181,488 186,482 " +
            "188,472 L200,380 Z M244,536 L249,598 C250,610 258,615 267,615 C278,614 284,607 284,597 " +
            "L279,530 Z M290,528 L292,562 C293,573 300,578 309,577 C319,576 325,570 325,560 L323,516 Z",
        0xFF1B4F82, 0xFF0F2F5A
    ),
    PicturePart(
        "M189,328 L334,315 C340,370 344,440 346,500 L341,503 L339,513 C330,511 325,515 322,524 " +
            "C313,517 303,519 297,533 C286,549 268,549 254,543 C240,537 228,541 221,549 C214,535 " +
            "206,527 196,523 L198,545 L172,545 C174,470 182,400 189,328 Z",
        0xFF061226, 0xFF0D2B52
    ),
    PicturePart(
        "M214,345 C208,400 204,450 203,505 M243,345 C240,410 238,460 238,520 M273,342 C276,400 " +
            "280,460 281,525 M302,338 C308,390 314,440 316,505",
        0xFF143B66, 0xFF245F96, 3.0f
    ),
    PicturePart(
        "M354,319 C342,321 337,330 339,342 L363,444 C366,458 374,463 385,461 C396,459 401,450 " +
            "399,438 L374,336 C371,324 364,318 354,319 Z",
        0xFF205A90, 0xFF0F2F5A
    ),
    PicturePart(
        "M341,337 C341,326 347,319 355,319 C365,318 371,325 374,336 L399,438",
        0xFF6FC4E6, 0xFF2F789F, 2.4f
    ),
    PicturePart(
        "M195,218 L213,248 M310,205 L296,239",
        0xFF4FA3CC, 0xFF1F639A, 8.5f
    ),
    PicturePart(
        "M180,321 C178,270 208,235 254,232 C302,229 336,262 339,307 Z",
        0xFF1F639A, 0xFF0A1D3B
    ),
    PicturePart(
        "M181,316 C180,270 209,236 254,233 C301,230 334,260 338,303",
        0xFF8ADDF5, 0xFF2F789F, 3.0f
    ),
    PicturePart(
        "M187,325 L335,312",
        0xFF2F789F, 0xFF2F789F, 9.0f
    )
)

/** The middle of each eye, in the same pixels. */
internal val PhantomEyes = floatArrayOf(215f, 283f, 292f, 275f)

/** The mountains behind it, on 360 by 280. */
internal val PhantomScenery = listOf(
    PicturePart(
        "M0,196 L34,146 L58,174 L96,136 L150,202 L186,222 L230,280 L0,280 Z",
        0xFF2B6E9A, 0xFF1B527F
    ),
    PicturePart(
        "M130,280 L204,210 L262,146 L290,172 L330,124 L360,146 L360,280 Z",
        0xFF5AA5CB, 0xFF2F789F
    ),
    PicturePart(
        "M262,146 L278,161 L268,172 L250,162 Z M330,124 L350,139 L338,154 L318,139 Z M96,136 " +
            "L108,156 L94,162 L84,149 Z",
        0xFFD3ECF8, 0xFFD3ECF8
    ),
    PicturePart(
        "M0,206 L70,220 L150,242 L240,254 L360,276 L360,280 L0,280 Z",
        0xFFA9D4EA, 0xFFA9D4EA
    )
)

/** The page's own colour, rising to the slope. */
internal const val PHANTOM_GROUND =
    "M0,226 L90,241 L190,261 L280,268 L360,280 L0,280 Z"
