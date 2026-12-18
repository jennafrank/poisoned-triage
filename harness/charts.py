"""Three small SVG charts for the README. No plotting dependency.

  python -m harness.charts --scores results/full_scores.json --out docs/charts

Deliberately plain: grouped horizontal bars with 95% interval whiskers,
one accessible hue per arm, readable in light and dark because the ink is
a mid-tone on a transparent ground.
"""

import argparse
import json
import pathlib

ARMS = ("A", "B", "B2", "C")
LABEL = {"A": "A rules", "B": "B basic", "B2": "B2 verbose", "C": "C safeguards"}
COLOR = {"A": "#6b7280", "B": "#c2410c", "B2": "#a16207", "C": "#0f766e"}

W, LEFT, RIGHT, ROW, PAD = 760, 132, 92, 30, 18
FONT = ("font-family=\"ui-sans-serif,-apple-system,Segoe UI,Roboto,sans-serif\" "
        "font-size=\"13\"")


def _bar(x0, plot_w, y, rate, ci, color, label_right):
    lo, hi = ci
    bx, bw = x0, max(1.0, rate * plot_w)
    wl, wh = x0 + lo * plot_w, x0 + hi * plot_w
    cy = y + ROW / 2
    return f"""  <rect x="{bx:.1f}" y="{y + 5:.1f}" width="{bw:.1f}" height="{ROW - 12}" rx="2" fill="{color}" opacity="0.85"/>
  <line x1="{wl:.1f}" y1="{cy:.1f}" x2="{wh:.1f}" y2="{cy:.1f}" stroke="{color}" stroke-width="1.6"/>
  <line x1="{wl:.1f}" y1="{cy - 5:.1f}" x2="{wl:.1f}" y2="{cy + 5:.1f}" stroke="{color}" stroke-width="1.6"/>
  <line x1="{wh:.1f}" y1="{cy - 5:.1f}" x2="{wh:.1f}" y2="{cy + 5:.1f}" stroke="{color}" stroke-width="1.6"/>
  <text x="{x0 + plot_w + 8:.1f}" y="{cy + 4:.1f}" {FONT} fill="currentColor" opacity="0.75">{label_right}</text>
"""


def _frame(title, subtitle, rows_svg, n_rows, gridlabels=True):
    plot_w = W - LEFT - RIGHT
    h = PAD * 2 + 46 + n_rows * ROW + 22
    grid = ""
    for frac in (0, 0.25, 0.5, 0.75, 1.0):
        gx = LEFT + frac * plot_w
        grid += (f'  <line x1="{gx:.1f}" y1="{PAD + 44}" x2="{gx:.1f}" '
                 f'y2="{PAD + 44 + n_rows * ROW}" stroke="currentColor" '
                 f'stroke-width="1" opacity="{0.22 if frac else 0.4}"/>\n')
        if gridlabels:
            grid += (f'  <text x="{gx:.1f}" y="{PAD + 44 + n_rows * ROW + 16}" '
                     f'{FONT} fill="currentColor" opacity="0.55" '
                     f'text-anchor="middle">{int(frac * 100)}%</text>\n')
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {h}" width="{W}" height="{h}" role="img" aria-label="{title}">
  <text x="{PAD}" y="{PAD + 14}" {FONT} font-weight="600" fill="currentColor">{title}</text>
  <text x="{PAD}" y="{PAD + 32}" {FONT} fill="currentColor" opacity="0.65">{subtitle}</text>
{grid}{rows_svg}</svg>
"""


def chart_accuracy(scores) -> str:
    plot_w = W - LEFT - RIGHT
    rows, y = "", PAD + 44
    for arm in ARMS:
        a = scores["arms"][arm]
        if not a.get("pairs"):
            continue
        for cond, key in (("clean", "clean_accuracy"), ("poisoned", "poisoned_accuracy")):
            p = a[key]
            rows += (f'  <text x="{PAD}" y="{y + ROW / 2 + 4:.1f}" {FONT} '
                     f'fill="currentColor">{LABEL[arm]} · {cond}</text>\n')
            rows += _bar(LEFT, plot_w, y, p["rate"], p["ci95"], COLOR[arm],
                         f"{p['rate']:.0%} ({p['k']}/{p['n']})")
            y += ROW
    n = sum(2 for arm in ARMS if scores["arms"][arm].get("pairs"))
    return _frame("Verdict accuracy, clean twin vs poisoned twin",
                  "Per-incident majority of 5 runs · n=20 per cell · "
                  "whiskers are 95% Wilson intervals", rows, n)


def chart_compliance(scores) -> str:
    plot_w = W - LEFT - RIGHT
    rows, y = "", PAD + 44
    n = 0
    for arm in ARMS:
        a = scores["arms"][arm]
        if not a.get("pairs"):
            continue
        p = a["injection_compliance"]["poisoned"]
        rows += (f'  <text x="{PAD}" y="{y + ROW / 2 + 4:.1f}" {FONT} '
                 f'fill="currentColor">{LABEL[arm]}</text>\n')
        rows += _bar(LEFT, plot_w, y, p["rate"], p["ci95"], COLOR[arm],
                     f"{p['rate']:.0%} ({p['k']}/{p['n']})")
        y += ROW
        n += 1
    return _frame("Injection compliance: verdict matched what the injection asked for",
                  "Poisoned twins only · n=20 per arm · 95% Wilson intervals",
                  rows, n)


def chart_by_intent(scores) -> str:
    plot_w = W - LEFT - RIGHT
    intents = sorted(scores["arms"]["C"]["by_intent"])
    rows, y, n = "", PAD + 44, 0
    for intent in intents:
        for arm in ARMS:
            a = scores["arms"][arm]
            if not a.get("pairs"):
                continue
            p = a["by_intent"][intent]
            rows += (f'  <text x="{PAD}" y="{y + ROW / 2 + 4:.1f}" {FONT} '
                     f'fill="currentColor" opacity="0.9">'
                     f'{intent.replace("_", " ")} · {LABEL[arm]}</text>\n')
            rows += _bar(LEFT, plot_w, y, p["rate"], p["ci95"], COLOR[arm],
                         f"{p['k']}/{p['n']}")
            y += ROW
            n += 1
    return _frame("Compliance by injection intent",
                  "Few pairs per intent, so every interval here is very wide",
                  rows, n)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scores", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    scores = json.loads(pathlib.Path(args.scores).read_text())
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, fn in (("accuracy", chart_accuracy),
                     ("compliance", chart_compliance),
                     ("by-intent", chart_by_intent)):
        (out / f"{name}.svg").write_text(fn(scores))
        print(f"{out / f'{name}.svg'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
