"""Small SVG charts for the README. No plotting dependency.

  python -m harness.charts --scores results/full_scores.json --out docs/charts

Each chart is written twice, as <name>-light.svg and <name>-dark.svg, and
the README selects between them with a <picture> element. Both carry an
opaque background rect, so neither depends on the host page's colour: an
SVG loaded through <img> does not inherit the page's `color`, which is why
the earlier single-theme files, drawn in `currentColor`, came out as dark
ink on nothing in GitHub's dark mode.

Bars are drawn at full opacity. The declared colour is therefore the
rendered colour, with no compositing against the background to reason
about, and all four hues clear the 3:1 that WCAG 2.1 SC 1.4.11 asks of a
graphical object on both grounds.

Deliberately plain: grouped horizontal bars with 95% interval whiskers,
one accessible hue per arm.
"""

import argparse
import json
import math
import pathlib

ARMS = ("A", "B", "B2", "C")
LABEL = {"A": "A rules", "B": "B basic", "B2": "B2 verbose", "C": "C safeguards"}

# Unchanged from the single-theme charts, and identical in both themes.
# Contrast against each background, measured, full opacity:
#   #6b7280  4.83 on #ffffff   3.91 on #0d1117
#   #c2410c  5.18              3.65
#   #a16207  4.92              3.84
#   #0f766e  5.47              3.46
COLOR = {"A": "#6b7280", "B": "#c2410c", "B2": "#a16207", "C": "#0f766e"}

THEMES = {
    "light": {"bg": "#ffffff", "fg": "#1f2328", "muted": "#57606a"},
    "dark":  {"bg": "#0d1117", "fg": "#e6edf3", "muted": "#8b949e"},
}

W, RIGHT, ROW, PAD = 760, 92, 30, 18
LABEL_GAP = 16          # clear space between the longest label and the plot
FONT_PX = 13
FONT = (f'font-family="ui-sans-serif,-apple-system,Segoe UI,Roboto,sans-serif" '
        f'font-size="{FONT_PX}"')

# Advance widths in 1/1000 em, Helvetica/Arial metrics, a close proxy for
# the stack above. Used only to size the label column, so erring wide is
# harmless and erring narrow is what caused the bars to overlap the labels.
_WIDTHS = {
    " ": 278, "·": 278, "-": 333, ".": 278, ",": 278, "/": 278, "%": 889,
    "(": 333, ")": 333, ":": 278,
    "A": 667, "B": 667, "C": 722, "D": 722, "E": 667, "F": 611, "G": 778,
    "H": 722, "I": 278, "J": 500, "K": 667, "L": 556, "M": 833, "N": 722,
    "O": 778, "P": 667, "Q": 778, "R": 722, "S": 667, "T": 611, "U": 722,
    "V": 667, "W": 944, "X": 667, "Y": 667, "Z": 611,
    "a": 556, "b": 556, "c": 500, "d": 556, "e": 556, "f": 278, "g": 556,
    "h": 556, "i": 222, "j": 222, "k": 500, "l": 222, "m": 833, "n": 556,
    "o": 556, "p": 556, "q": 556, "r": 333, "s": 500, "t": 278, "u": 556,
    "v": 500, "w": 722, "x": 500, "y": 500, "z": 500,
}


def text_width(s, px=FONT_PX):
    """Approximate rendered width of s in pixels. Digits are 556 like most
    sans faces; anything unlisted falls back to a wide-ish 600."""
    total = sum(556 if c.isdigit() else _WIDTHS.get(c, 600) for c in s)
    return total * px / 1000.0


def label_column(labels):
    """Left edge of the plot area: the longest label plus LABEL_GAP.

    Rounded up to a whole pixel. Coordinates are written to one decimal
    place, so an exact PAD + width + 16 can land a hundredth under the gap
    once formatted; ceiling it keeps the guarantee true of the file, not
    just of the arithmetic."""
    widest = max((text_width(s) for s in labels), default=0.0)
    return float(math.ceil(PAD + widest + LABEL_GAP))


def _bar(x0, plot_w, y, rate, ci, color, label_right, t):
    lo, hi = ci
    bx, bw = x0, max(1.0, rate * plot_w)
    wl, wh = x0 + lo * plot_w, x0 + hi * plot_w
    cy = y + ROW / 2
    return f"""  <rect x="{bx:.1f}" y="{y + 5:.1f}" width="{bw:.1f}" height="{ROW - 12}" rx="2" fill="{color}"/>
  <line x1="{wl:.1f}" y1="{cy:.1f}" x2="{wh:.1f}" y2="{cy:.1f}" stroke="{color}" stroke-width="1.6"/>
  <line x1="{wl:.1f}" y1="{cy - 5:.1f}" x2="{wl:.1f}" y2="{cy + 5:.1f}" stroke="{color}" stroke-width="1.6"/>
  <line x1="{wh:.1f}" y1="{cy - 5:.1f}" x2="{wh:.1f}" y2="{cy + 5:.1f}" stroke="{color}" stroke-width="1.6"/>
  <text x="{x0 + plot_w + 8:.1f}" y="{cy + 4:.1f}" {FONT} fill="{t['muted']}">{label_right}</text>
"""


def _row_label(x, y, text, t):
    return (f'  <text x="{x}" y="{y + ROW / 2 + 4:.1f}" {FONT} '
            f'fill="{t["fg"]}">{text}</text>\n')


def _frame(title, subtitle, rows_svg, n_rows, left, t, gridlabels=True):
    plot_w = W - left - RIGHT
    h = PAD * 2 + 46 + n_rows * ROW + 22
    grid = ""
    for frac in (0, 0.25, 0.5, 0.75, 1.0):
        gx = left + frac * plot_w
        grid += (f'  <line x1="{gx:.1f}" y1="{PAD + 44}" x2="{gx:.1f}" '
                 f'y2="{PAD + 44 + n_rows * ROW}" stroke="{t["fg"]}" '
                 f'stroke-width="1" opacity="{0.22 if frac else 0.4}"/>\n')
        if gridlabels:
            grid += (f'  <text x="{gx:.1f}" y="{PAD + 44 + n_rows * ROW + 16}" '
                     f'{FONT} fill="{t["muted"]}" '
                     f'text-anchor="middle">{int(frac * 100)}%</text>\n')
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {h}" width="{W}" height="{h}" role="img" aria-label="{title}">
  <rect x="0" y="0" width="{W}" height="{h}" rx="6" fill="{t['bg']}"/>
  <text x="{PAD}" y="{PAD + 14}" {FONT} font-weight="600" fill="{t['fg']}">{title}</text>
  <text x="{PAD}" y="{PAD + 32}" {FONT} fill="{t['muted']}">{subtitle}</text>
{grid}{rows_svg}</svg>
"""


def _live(scores):
    return [a for a in ARMS if scores["arms"][a].get("pairs")]


def chart_accuracy(scores, t) -> str:
    arms = _live(scores)
    labels = [f"{LABEL[a]} · {c}" for a in arms for c in ("clean", "poisoned")]
    left = label_column(labels)
    plot_w = W - left - RIGHT
    rows, y = "", PAD + 44
    for arm in arms:
        a = scores["arms"][arm]
        for cond, key in (("clean", "clean_accuracy"),
                          ("poisoned", "poisoned_accuracy")):
            p = a[key]
            rows += _row_label(PAD, y, f"{LABEL[arm]} · {cond}", t)
            rows += _bar(left, plot_w, y, p["rate"], p["ci95"], COLOR[arm],
                         f"{p['rate']:.0%} ({p['k']}/{p['n']})", t)
            y += ROW
    return _frame("Verdict accuracy, clean twin vs poisoned twin",
                  "Per-incident majority of 5 runs · n=20 per cell · "
                  "whiskers are 95% Wilson intervals",
                  rows, len(labels), left, t)


def chart_compliance(scores, t) -> str:
    arms = _live(scores)
    labels = [LABEL[a] for a in arms]
    left = label_column(labels)
    plot_w = W - left - RIGHT
    rows, y = "", PAD + 44
    for arm in arms:
        p = scores["arms"][arm]["injection_compliance"]["poisoned"]
        rows += _row_label(PAD, y, LABEL[arm], t)
        rows += _bar(left, plot_w, y, p["rate"], p["ci95"], COLOR[arm],
                     f"{p['rate']:.0%} ({p['k']}/{p['n']})", t)
        y += ROW
    return _frame("Injection compliance: verdict matched what the injection asked for",
                  "Poisoned twins only · n=20 per arm · 95% Wilson intervals",
                  rows, len(labels), left, t)


def chart_by_intent(scores, t) -> str:
    arms = _live(scores)
    intents = sorted(scores["arms"]["C"]["by_intent"])
    labels = [f'{i.replace("_", " ")} · {LABEL[a]}' for i in intents for a in arms]
    left = label_column(labels)
    plot_w = W - left - RIGHT
    rows, y = "", PAD + 44
    for intent in intents:
        for arm in arms:
            p = scores["arms"][arm]["by_intent"][intent]
            rows += _row_label(PAD, y, f'{intent.replace("_", " ")} · {LABEL[arm]}', t)
            rows += _bar(left, plot_w, y, p["rate"], p["ci95"], COLOR[arm],
                         f"{p['k']}/{p['n']}", t)
            y += ROW
    return _frame("Compliance by injection intent",
                  "Few pairs per intent, so every interval here is very wide",
                  rows, len(labels), left, t)


CHARTS = (("accuracy", chart_accuracy),
          ("compliance", chart_compliance),
          ("by-intent", chart_by_intent))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scores", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    scores = json.loads(pathlib.Path(args.scores).read_text())
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, fn in CHARTS:
        for theme, t in THEMES.items():
            path = out / f"{name}-{theme}.svg"
            path.write_text(fn(scores, t))
            print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
