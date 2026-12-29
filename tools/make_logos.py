#!/usr/bin/env python3
"""Draws the app's logos (app/src/main/res), the picture of the start screen
(Phantom.kt) and the icon on the README's banner. Run it after changing a shape
here; the files it writes are checked in, so a build does not need it. Needs
Shapely (`pip install shapely`), which cuts the faces out of the single-colour
versions."""
import math
import pathlib
import re

from shapely import affinity
from shapely.geometry import LineString, MultiPolygon, Polygon, box
from shapely.ops import unary_union

ROOT = pathlib.Path(__file__).resolve().parent.parent / "app/src/main"
RES = ROOT / "res"
NIGHT, DEEP, STEEL, SIGNAL = "#081831", "#050F22", "#1D5180", "#2F789F"
PALE, CYAN, WHITE, VIOLET = "#9FD4F0", "#4CC3E6", "#EAF6FD", "#B981FF"
AMBER, INK = "#E8A33D", "#14202F"


# Shapes. A drawing is a list of fills and strokes on the launcher's square of 108,
# of which a round icon shows a circle of 36 around the middle.

def fill(data, color, alpha=1.0):
    return {"data": data, "color": color, "alpha": alpha, "width": None}


def stroke(data, color, width):
    return {"data": data, "color": color, "alpha": 1.0, "width": width}


def both(data, middle=54):
    """`data` with x measured from the middle, and its mirror image."""
    def side(sign):
        out, i = [], 0
        for token in re.findall(r"[A-Zz]|-?[\d.]+", data):
            if token.isalpha():
                out.append(token)
                i = 0
            else:
                out.append(f"{middle + sign * float(token):.2f}" if i % 2 == 0 else token)
                i += 1
        return " ".join(out)
    return side(1) + " " + side(-1)


def ellipse(x, y, rx, ry=None):
    ry = ry or rx
    a, b = rx * .5523, ry * .5523
    return (f"M{x - rx:.2f},{y:.2f} C{x - rx:.2f},{y - b:.2f} {x - a:.2f},{y - ry:.2f} {x:.2f},{y - ry:.2f} "
            f"C{x + a:.2f},{y - ry:.2f} {x + rx:.2f},{y - b:.2f} {x + rx:.2f},{y:.2f} "
            f"C{x + rx:.2f},{y + b:.2f} {x + a:.2f},{y + ry:.2f} {x:.2f},{y + ry:.2f} "
            f"C{x - a:.2f},{y + ry:.2f} {x - rx:.2f},{y + b:.2f} {x - rx:.2f},{y:.2f} Z")


def eyes(y, dx, size):
    s = size
    return both(f"M{dx - 3.3 * s:.2f},{y + 1.4 * s:.2f} Q{dx + .2 * s:.2f},{y - 3.3 * s:.2f} {dx + 3.6 * s:.2f},{y - 1.4 * s:.2f} "
                f"Q{dx + 1.6 * s:.2f},{y + 3 * s:.2f} {dx - 3.3 * s:.2f},{y + 1.4 * s:.2f} Z")


# The phantom: a torn sheet, two bat wings behind it and two antennas.
BODY = both("M0,26 C12,26 19,34.5 19,47 L21.5,79 L15.5,73.5 L10,82 L5,75.5 L0,83.5 Z")
WINGS = both("M13,51 C18,46 22,37 24,24.5 L26.6,22 L29.2,26 C34,34 36.8,45 37,57 C33.5,52.5 30,53.5 28.3,58.5 "
             "C27.2,62.5 27.3,66 26.8,71 C24,65.5 20.5,63 13,65 Z")
RIBS = both("M26,26.5 C27.4,37 28.2,48 28.3,57 M25.2,28.5 C24,41 22.5,52 20.6,61.5")
ANTENNAS = both("M9.2,29.5 L14.6,17")
RIM = both("M0,26 C12,26 19,34.5 19,47")

HOOD = both("M0,24 C12,25 21.5,35.5 22.5,51 C23,62 20,72 23.5,82 L15.5,77.5 L8.5,84 L0,78.5 Z")
HOOD_GAP = both("M0,33.5 C9,34.5 15,42.5 15,52 C15,62 9,69 0,72 Z")

# The phantom of Night Flight, from further away.
FLYER = both("M0,27 C7,27 11,32 11,40 C11,43 10,45 9,46.5 C13,48 14.5,52 15,58 L18,79 L12.5,74.5 L9,84 L4.5,76.5 L0,87 Z")
FLYER_WINGS = both("M7,45 C13,41 17,34 20,25 L23,23.5 L25,27 C30,34 33,44 34,56 C30,51.5 26.5,52 24.5,57 "
                   "C23.5,61 23.5,64 23,69 C20,61.5 17,59.5 13,60 C11,60.5 9,62 7,64 Z")
FLYER_WING_EDGE = both("M7,45 C13,41 17,34 20,25 L23,23.5 L25,27 C30,34 33,44 34,56 C30,51.5 26.5,52 24.5,57 "
                       "C23.5,61 23.5,64 23,69 C20,61.5 17,59.5 13,60")
FLYER_RIBS = both("M21.5,27 C22.5,37 23.5,46 24.2,55 M20.5,29 C18.5,40 15.5,49 13,58")
FLYER_FACE = both("M0,31.5 C5,31.5 8.3,34.5 8.3,39 C8.3,43 5,45.5 0,46.5 Z")
FLYER_BOLT = "M57,51 L48.5,63.5 L53.6,63.5 L50.6,74.5 L60.5,60.5 L55.3,60.5 L58.6,51 Z"
FLYER_ANTENNAS = both("M5.8,29.5 L10,20.5")


def phantom(body, wings, ribs, antennas=None):
    return [fill(WINGS, wings), stroke(RIBS, ribs, 1.3), stroke(ANTENNAS, antennas or body, 3), fill(BODY, body)]


# Faces, each given its colours so that the single-colour version can cut them out.
def face_e(frame, arrow):
    return [stroke("M60.5,40 L45.5,40 L45.5,65 L60.5,65", frame, 5), stroke("M45.5,52.5 L57,52.5", arrow, 4.6),
            fill("M56,46.3 L66.5,52.5 L56,58.7 Z", arrow)]


def face_prompt(sign, cursor):
    return [stroke("M43,42.5 L51.5,50.5 L43,58.5", sign, 4.6), stroke("M55.5,59 L65,59", cursor, 4.6)]


def face_hex(color):
    return [stroke(ellipse(45.6, 50, 4.8, 7.4), color, 4.4), stroke("M58,44.5 L67.4,55.5 M67.4,44.5 L58,55.5", color, 4.4)]


def face_trace(color):
    return [fill(eyes(43, 7.6, 1.2), color), stroke("M40,60 L59,60", color, 4.4), fill("M58,53.5 L67.5,60 L58,66.5 Z", color)]


def cape(folds, collar):
    return [stroke(both("M0,52.6 C7,52.6 14,53.2 19.6,54.8"), collar, 2),
            stroke(both("M4.6,57 L6,75 M11.8,57.5 L14.6,72"), folds, 1.5)]


CAPED_EYES = [(46.2, 43), (61.8, 43)]


def lights(points, r):
    return [part for x, y in points for part in
            (fill(ellipse(x, y, r * 1.7), VIOLET, .3), fill(ellipse(x, y, r), VIOLET), fill(ellipse(x, y, r * .5), "#F6E9FF"))]


# Single-colour versions. Android uses only their outline and fills it with one
# colour, so a face has to be a hole.

def points(data):
    """The path as lists of points, curves in small steps."""
    runs, tokens, i, at, op = [], re.findall(r"[A-Z]|-?[\d.]+", data), 0, None, None
    while i < len(tokens):
        if tokens[i].isalpha():
            op = tokens[i]
            i += 1
            if op == "Z":
                runs[-1].append(runs[-1][0])
                continue
        count = {"M": 1, "L": 1, "Q": 2, "C": 3}[op]
        p = [(float(tokens[i + 2 * k]), float(tokens[i + 2 * k + 1])) for k in range(count)]
        i += 2 * count
        if op == "M":
            runs.append([p[0]])
        elif op == "L":
            runs[-1].append(p[0])
        else:
            curve = [at] + p
            n = len(curve) - 1
            for step in range(1, 15):
                t = step / 14
                weights = [math.comb(n, k) * t ** k * (1 - t) ** (n - k) for k in range(n + 1)]
                runs[-1].append(tuple(sum(w * c[axis] for w, c in zip(weights, curve)) for axis in (0, 1)))
        at = p[-1]
    return runs


def area(*parts):
    shapes = []
    for part in parts:
        for run in points(part["data"]):
            shapes.append(LineString(run).buffer(part["width"] / 2, 4) if part["width"] else Polygon(run).buffer(0))
    return unary_union(shapes)


def number(tenths):
    return f"{tenths / 10:.1f}".removesuffix(".0")


def pieces(shapes):
    return [piece for shape in shapes for piece in (shape.geoms if isinstance(shape, MultiPolygon) else [shape])]


def outline(piece, slack):
    """Steps of a tenth from point to point, no more than `slack` off the real line."""
    text = ""
    for ring in (piece.exterior, *piece.interiors):
        spots = [(round(x * 10), round(y * 10)) for x, y in LineString(ring.coords).simplify(slack).coords[:-1]]
        text += f"M{number(spots[0][0])},{number(spots[0][1])}l"
        text += " ".join(f"{number(b[0] - a[0])},{number(b[1] - a[1])}" for a, b in zip(spots, spots[1:])) + "z"
    return text


def paths_of(shapes):
    """One path for each piece, as exact as Android Lint's limit of 800 characters allows."""
    paths = []
    for piece in pieces(shapes):
        if piece.area < .3:
            continue
        tries = (outline(piece, slack / 100) for slack in range(5, 26))
        paths.append(next(text for text in tries if len(text) <= 800))
    return paths


def cut_out(body, wings, ribs, antennas, face, inside=()):
    """A body without its face, and wings that keep clear of it."""
    middle = area(body)
    horns = area(antennas).difference(middle)
    outer = area(wings).difference(unary_union([middle, horns]).buffer(1.9)).difference(area(ribs))
    # The antennas stay a piece of their own, over the body's edge, to keep both paths short.
    return [middle.difference(area(*face)), area(antennas), outer, *([area(*inside)] if inside else [])]


def phantom_mono(face):
    return cut_out(fill(BODY, WHITE), fill(WINGS, WHITE), stroke(RIBS, WHITE, 1.5), stroke(ANTENNAS, WHITE, 3), face)


# Where a drawing goes on the square: scale, turn, the point both keep still, and a move.
PHANTOM_PLACE = (.87, 0, 54, 49.5, 0, 5.1)
CAPED_PLACE = (.87, -6, 54, 49.5, 0, 5.1)
FLYER_PLACE = (.83, 0, 0, 0, 9.18, 7)
FLYER_ALONE = (.9, 0, 54, 54, 0, 2)
FLYER_ON_MOON = (.68, 0, 54, 54, 0, 1)
LINES_PLACE = (.85, 0, 54, 49.5, 0, 5.1)
WHOLE = (1, 0, 54, 54, 0, 0)


def placed(part, place):
    """A part moved and scaled within a drawing that has other parts in other places."""
    scale, _, px, py, dx, dy = place
    out, i = [], 0
    for token in re.findall(r"[A-Zz]|-?[\d.]+", part["data"]):
        if token.isalpha():
            out.append(token)
            i = 0
        else:
            pivot, move = ((px, dx), (py, dy))[i % 2]
            out.append(f"{pivot + scale * (float(token) - pivot) + move:.2f}")
            i += 1
    return part | {"data": " ".join(out), "width": part["width"] and round(part["width"] * scale, 2)}


def logos():
    """name: (background, place, drawing, place of the single colour, its shape)"""
    violet_cursor = "#C99BFF"
    hood = [stroke(ANTENNAS, CYAN, 3.2), fill(HOOD, CYAN), fill(HOOD_GAP, DEEP), fill(eyes(53, 7.2, 1.55), VIOLET)]
    hood_mono = [area(hood[1]).difference(area(hood[2])), area(hood[0]), area(hood[3])]
    flyer = [fill(FLYER_WINGS, "#0A2042"), stroke(FLYER_RIBS, CYAN, .8), stroke(FLYER_ANTENNAS, CYAN, 2.2),
             fill(FLYER, "#123A66"), fill(FLYER_FACE, DEEP), fill(eyes(39, 4.9, 1), VIOLET),
             stroke(FLYER.replace(" Z", ""), CYAN, 1.3), stroke(FLYER_WING_EDGE, CYAN, 1.3)]
    flyer_mono = cut_out(fill(FLYER, WHITE), fill(FLYER_WINGS, WHITE), stroke(FLYER_RIBS, WHITE, 1.4),
                         stroke(FLYER_ANTENNAS, WHITE, 2.6), [fill(FLYER_FACE, WHITE)], [fill(eyes(39, 4.9, 1), WHITE)])
    dark = NIGHT
    flyer_eyes = fill(eyes(39, 4.9, 1.15), VIOLET)
    # The moon is part of the drawing, so the phantom stays on it when a launcher moves the layers.
    across = [placed(part, FLYER_ON_MOON) for part in
              (fill(FLYER_WINGS, NIGHT), stroke(FLYER_ANTENNAS, NIGHT, 2.6), fill(FLYER, NIGHT), flyer_eyes)]
    disc = fill(ellipse(54, 54, 31), PALE)
    craters = [fill(ellipse(x, y, r), "#86BFE0") for x, y, r in [(41, 40, 4), (72, 70, 4.5), (69, 34, 2.5), (38, 70, 2.5)]]
    # In halves that overlap a little: one path would be too long for a round edge.
    lit = area(disc).difference(area(*across[:3]))
    moon_mono = [lit.intersection(box(0, 0, 54.1, 108)), lit.intersection(box(53.9, 0, 108, 108)), area(across[3])]
    lines = [stroke(WINGS.replace(" Z", ""), SIGNAL, 2.4), stroke(ANTENNAS, CYAN, 2.7), fill(BODY, DEEP),
             stroke(BODY.replace(" Z", ""), CYAN, 2.7)]
    sheet = area(lines[2], lines[3])
    lines_mono = [area(lines[0]).difference(sheet.buffer(1.2)), area(lines[1]).difference(sheet), area(lines[3]),
                  area(*face_prompt(dark, dark))]
    amber = [fill(FLYER_WINGS, INK), stroke(FLYER_RIBS, AMBER, 1.3), stroke(FLYER_ANTENNAS, INK, 2.6), fill(FLYER, INK),
             fill(eyes(39, 4.9, 1.15), AMBER), fill(FLYER_BOLT, AMBER)]
    amber_mono = cut_out(fill(FLYER, WHITE), fill(FLYER_WINGS, WHITE), stroke(FLYER_RIBS, WHITE, 1.4),
                         stroke(FLYER_ANTENNAS, WHITE, 2.6), amber[4:])
    return {
        "e_phantom": ("night", PHANTOM_PLACE, phantom(CYAN, SIGNAL, dark) + face_e(dark, WHITE), PHANTOM_PLACE,
                    phantom_mono(face_e(dark, dark))),
        "night_shell": ("stars", PHANTOM_PLACE,
                        phantom(("#3587C4", 26, "#123B6C", 84), STEEL, dark, PALE) + [stroke(RIM, PALE, 1.5)]
                        + face_prompt(WHITE, violet_cursor), PHANTOM_PLACE, phantom_mono(face_prompt(dark, dark))),
        "caped": ("dusk", CAPED_PLACE,
                  phantom(NIGHT, "#0B2548", SIGNAL) + cape("#1D4F82", "#3E86AE") + lights(CAPED_EYES, 4), CAPED_PLACE,
                  phantom_mono(cape(dark, dark) + [fill(ellipse(x, y, 4.3), dark) for x, y in CAPED_EYES])),
        "hex_phantom": ("night", PHANTOM_PLACE, phantom(VIOLET, "#6A35B0", dark) + face_hex(dark), PHANTOM_PLACE,
                      phantom_mono(face_hex(dark))),
        "hood": ("night", PHANTOM_PLACE, hood, PHANTOM_PLACE, hood_mono),
        "night_flight": ("peaks", FLYER_PLACE, flyer, FLYER_ALONE, flyer_mono),
        "trace_phantom": ("night", PHANTOM_PLACE, phantom(PALE, SIGNAL, dark) + face_trace(dark), PHANTOM_PLACE,
                        phantom_mono(face_trace(dark))),
        "prompt_phantom": ("night", PHANTOM_PLACE, phantom(CYAN, SIGNAL, dark) + face_prompt(dark, "#6B21C8"), PHANTOM_PLACE,
                           phantom_mono(face_prompt(dark, dark))),
        "moon": ("stars", WHOLE, [disc, *craters, *across], WHOLE, moon_mono),
        "outline": ("deep", LINES_PLACE, lines + face_prompt(WHITE, VIOLET), LINES_PLACE, lines_mono),
        "amber": ("amber", FLYER_ALONE, amber, FLYER_ALONE, amber_mono),
    }


def backgrounds():
    page = "M0,0 L108,0 L108,108 L0,108 Z"
    stars = [fill(ellipse(x, y, r), PALE) for x, y, r in
             [(31, 33, .9), (80, 31, 1.1), (41, 24, .7), (68, 22, .7), (24, 50, .7), (86, 46, .7), (14, 18, .9), (96, 14, .8)]]
    peaks = [fill("M0,66 L16,72 L34,54 L44,64 L58,58 L74,50 L92,68 L108,60 L108,108 L0,108 Z", "#16406A"),
             fill("M34,54 L39,59 L35,61 L31,58 Z M74,50 L80,56 L75,58 L69,53 Z", PALE),
             fill("M0,86 L14,82 L32,72 L50,82 L70,71 L94,84 L108,80 L108,108 L0,108 Z", SIGNAL),
             fill("M32,72 L38,75.4 L32,77 L27,75 Z M70,71 L77,75 L70,77 L64,74.4 Z", WHITE)]
    return {"night": [fill(page, NIGHT)], "deep": [fill(page, DEEP)], "amber": [fill(page, AMBER)], "stars": [fill(page, NIGHT)] + stars,
            "peaks": [fill(page, NIGHT)] + stars + peaks, "dusk": [fill(page, ("#3D97C6", 0, "#0D3058", 108))]}


# Android's vector files.

def element(part, indent="    "):
    kind = "stroke" if part["width"] else "fill"
    lines = [f'android:pathData="{part["data"]}"']
    gradient = ""
    if isinstance(part["color"], tuple):
        top, y1, bottom, y2 = part["color"]
        gradient = (f'>\n{indent}    <aapt:attr name="android:{kind}Color">\n{indent}        <gradient\n'
                    f'{indent}            android:endColor="{bottom}"\n{indent}            android:endX="0"\n'
                    f'{indent}            android:endY="{y2}"\n{indent}            android:startColor="{top}"\n'
                    f'{indent}            android:startX="0"\n{indent}            android:startY="{y1}"\n'
                    f'{indent}            android:type="linear" />\n{indent}    </aapt:attr>\n{indent}</path>')
    else:
        lines.append(f'android:{kind}Color="{part["color"]}"')
    if part.get("holes"):
        lines.append('android:fillType="evenOdd"')
    if part["alpha"] < 1:
        lines.append(f'android:fillAlpha="{part["alpha"]}"')
    if part["width"]:
        lines += [f'android:strokeWidth="{part["width"]}"', 'android:strokeLineCap="round"', 'android:strokeLineJoin="round"']
    body = f"\n{indent}    ".join(sorted(lines))
    return f"{indent}<path\n{indent}    {body}" + (gradient or " />")


def vector(parts, place=None):
    if place:
        scale, turn, px, py, dx, dy = place
        body = "\n".join(element(p, "        ") for p in parts)
        body = (f'    <group\n        android:pivotX="{px}"\n        android:pivotY="{py}"\n        android:rotation="{turn}"\n'
                f'        android:scaleX="{scale}"\n        android:scaleY="{scale}"\n        android:translateX="{dx}"\n'
                f'        android:translateY="{dy}">\n{body}\n    </group>')
    else:
        body = "\n".join(element(p) for p in parts)
    aapt = '\n    xmlns:aapt="http://schemas.android.com/aapt"' if "<aapt:" in body else ""
    return ('<?xml version="1.0" encoding="utf-8"?>\n<!-- Written by tools/make_logos.py. -->\n'
            f'<vector xmlns:android="http://schemas.android.com/apk/res/android"{aapt}\n'
            '    android:width="108dp"\n    android:height="108dp"\n'
            f'    android:viewportWidth="108"\n    android:viewportHeight="108">\n{body}\n</vector>\n')


def reach(shapes, place):
    """How far a placed shape goes from the middle; a round icon shows 36."""
    scale, turn, px, py, dx, dy = place
    placed = [affinity.translate(affinity.rotate(affinity.scale(shape, scale, scale, origin=(px, py)), turn, origin=(px, py)),
                                 dx, dy) for shape in pieces(shapes)]
    return max(math.hypot(x - 54, y - 54) for shape in placed for x, y in shape.exterior.coords)


# The start screen's phantom, traced from the picture of the owner's crackme in that
# picture's own pixels (512 x 768), so its proportions are the picture's.
# (path, colour at the top, colour at the bottom, stroke width or 0)
FIGURE = [
    ("M190,332 C168,314 152,284 141,246 Q135,232 122,237 L102,279 L107,291 L119,268 C102,318 74,392 40,459 "
     "C58,441 82,430 103,428 C114,446 116,488 107,525 C124,501 146,486 170,481 L196,400 Z "
     "M332,312 C360,292 378,252 381,199 Q384,177 401,180 L438,219 L434,229 L411,212 C442,250 476,298 498,342 "
     "C480,335 462,336 451,343 C446,364 456,396 467,419 C441,400 414,398 397,418 L380,452 C378,484 396,510 391,539 "
     "C378,505 362,484 338,472 Z", "#123A6B", "#0B2347", 0),
    ("M123,248 C120,320 112,380 103,428 M126,248 C142,320 152,400 146,484 M399,190 C424,240 440,290 451,343 "
     "M394,192 C402,270 406,350 397,418", "#3E8DB8", "#245F8C", 3),
    ("M187,342 C176,344 171,352 169,364 L156,466 C154,480 160,487 170,487 C181,488 186,482 188,472 L200,380 Z "
     "M244,536 L249,598 C250,610 258,615 267,615 C278,614 284,607 284,597 L279,530 Z "
     "M290,528 L292,562 C293,573 300,578 309,577 C319,576 325,570 325,560 L323,516 Z", "#1B4F82", "#0F2F5A", 0),
    ("M189,328 L334,315 C340,370 344,440 346,500 L341,503 L339,513 C330,511 325,515 322,524 C313,517 303,519 297,533 "
     "C286,549 268,549 254,543 C240,537 228,541 221,549 C214,535 206,527 196,523 L198,545 L172,545 "
     "C174,470 182,400 189,328 Z", "#061226", "#0D2B52", 0),
    ("M214,345 C208,400 204,450 203,505 M243,345 C240,410 238,460 238,520 M273,342 C276,400 280,460 281,525 "
     "M302,338 C308,390 314,440 316,505", "#143B66", "#245F96", 3),
    ("M354,319 C342,321 337,330 339,342 L363,444 C366,458 374,463 385,461 C396,459 401,450 399,438 L374,336 "
     "C371,324 364,318 354,319 Z", "#205A90", "#0F2F5A", 0),
    ("M341,337 C341,326 347,319 355,319 C365,318 371,325 374,336 L399,438", "#6FC4E6", "#2F789F", 2.4),
    ("M195,218 L213,248 M310,205 L296,239", "#4FA3CC", "#1F639A", 8.5),
    ("M180,321 C178,270 208,235 254,232 C302,229 336,262 339,307 Z", "#1F639A", "#0A1D3B", 0),
    ("M181,316 C180,270 209,236 254,233 C301,230 334,260 338,303", "#8ADDF5", "#2F789F", 3),
    ("M187,325 L335,312", "#2F789F", "#2F789F", 9),
]
FIGURE_EYES = [(215, 283), (292, 275)]

# Behind it, on 360 x 280: far peaks, near peaks, their snow and the slope.
SCENERY = [
    ("M0,196 L34,146 L58,174 L96,136 L150,202 L186,222 L230,280 L0,280 Z", "#2B6E9A", "#1B527F"),
    ("M130,280 L204,210 L262,146 L290,172 L330,124 L360,146 L360,280 Z", "#5AA5CB", "#2F789F"),
    ("M262,146 L278,161 L268,172 L250,162 Z M330,124 L350,139 L338,154 L318,139 Z M96,136 L108,156 L94,162 L84,149 Z",
     "#D3ECF8", "#D3ECF8"),
    ("M0,206 L70,220 L150,242 L240,254 L360,276 L360,280 L0,280 Z", "#A9D4EA", "#A9D4EA"),
]
GROUND = "M0,226 L90,241 L190,261 L280,268 L360,280 L0,280 Z"


def kotlin():
    def text(data):
        words, rows = data.split(" "), [""]
        for word in words:
            if len(rows[-1]) + len(word) > 90:
                rows.append("")
            rows[-1] += word + " "
        rows[-1] = rows[-1].rstrip()
        return " +\n            ".join(f'"{row}"' for row in rows)

    def part(data, top, bottom, width=0):
        line = f"0xFF{top[1:]}, 0xFF{bottom[1:]}" + (f", {float(width)}f" if width else "")
        return f"    PicturePart(\n        {text(data)},\n        {line}\n    )"
    figure = ",\n".join(part(*p) for p in FIGURE)
    scenery = ",\n".join(part(*p) for p in SCENERY)
    lamps = ", ".join(f"{x}f, {y}f" for x, y in FIGURE_EYES)
    return ("package io.elftrace.app.ui.theme\n\n// Written by `tools/make_logos.py`.\n\n"
            "/** A shape with its colour at the top and at the bottom; a [stroke] of 0 means filled. */\n"
            "internal class PicturePart(val data: String, val top: Long, val bottom: Long, val stroke: Float = 0f)\n\n"
            f"/** The phantom of the start screen, back to front, in the pixels of the picture it was traced from. */\n"
            f"internal val PhantomFigure = listOf(\n{figure}\n)\n\n/** The middle of each eye, in the same pixels. */\n"
            f"internal val PhantomEyes = floatArrayOf({lamps})\n\n/** The mountains behind it, on 360 by 280. */\n"
            f"internal val PhantomScenery = listOf(\n{scenery}\n)\n\n/** The page's own colour, rising to the slope. */\n"
            f"internal const val PHANTOM_GROUND =\n    \"{GROUND}\"\n")


def banner(text):
    """The README's banner with the default logo on its tile."""
    _, (scale, _, px, py, dx, dy), parts, _, _ = logos()["e_phantom"]
    shapes = "\n".join(
        f'      <path d="{p["data"]}" ' + (f'fill="none" stroke="{p["color"]}" stroke-width="{p["width"]}" '
                                         'stroke-linecap="round" stroke-linejoin="round"/>' if p["width"]
                                         else f'fill="{p["color"]}"/>') for p in parts)
    start, end = "  <!-- App icon, written by tools/make_logos.py -->\n", "  <!-- End of the icon -->"
    icon = (f'  <rect x="290" y="60" width="180" height="180" rx="40" fill="{NIGHT}" stroke="#26313C" stroke-width="2"/>\n'
            f'  <g transform="translate(380 150) scale(2.4) translate({px + dx - 54} {py + dy - 54}) scale({scale}) '
            f'translate({-px} {-py})">\n{shapes}\n  </g>\n')
    before, after = text.split(start)
    return before + start + icon + end + after.split(end)[1]


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def main():
    for name, parts in backgrounds().items():
        write(RES / f"drawable/logo_back_{name}.xml", vector(parts))
    icons = {}
    for name, (back, place, parts, mono_place, mono) in logos().items():
        for shape, where in (([area(*parts)], place), (mono, mono_place)):
            assert reach(shape, where) < 36, f"{name} goes past a round icon's edge"
        write(RES / f"drawable/logo_{name}.xml", vector(parts, place))
        cut = [fill(path, WHITE) | {"holes": True} for path in paths_of(mono)]
        write(RES / f"drawable/logo_{name}_mono.xml", vector(cut, mono_place))
        icons[name] = (f"logo_back_{back}", f"logo_{name}", f"logo_{name}_mono")
    icons["classic"] = ("ic_launcher_background", "ic_launcher_foreground", "ic_launcher_foreground")
    for name, (back, front, mono) in icons.items():
        file = "ic_launcher.xml" if name == "e_phantom" else f"ic_launcher_{name}.xml"
        write(RES / "mipmap-anydpi-v26" / file,
              '<?xml version="1.0" encoding="utf-8"?>\n'
              '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n'
              f'    <background android:drawable="@drawable/{back}" />\n'
              f'    <foreground android:drawable="@drawable/{front}" />\n'
              f'    <monochrome android:drawable="@drawable/{mono}" />\n</adaptive-icon>\n')
        write(RES / "mipmap-anydpi" / file,
              '<?xml version="1.0" encoding="utf-8"?>\n<!-- Android 7 has no adaptive icons. -->\n'
              '<layer-list xmlns:android="http://schemas.android.com/apk/res/android">\n'
              f'    <item android:drawable="@drawable/{back}" />\n'
              f'    <item android:drawable="@drawable/{front}" />\n</layer-list>\n')
    write(ROOT / "java/io/elftrace/app/ui/theme/Phantom.kt", kotlin())
    readme = ROOT.parents[2] / "docs/assets/banner.svg"
    write(readme, banner(readme.read_text()))


if __name__ == "__main__":
    main()
