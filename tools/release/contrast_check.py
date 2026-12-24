#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Token contrast check of the source UI stylesheet (26 §8, §13.1; A11Y-005, and the focus
colour contrast part of A11Y-009).

Computes WCAG 2.x contrast ratios for the declared token pairs, light and dark. The pair
table is written by hand: the tool does not work out which element is drawn on which. It
does not render and does not check forced-colors mode (system colours). Read-only.

A11Y-009 is only partly covered: a `:focus` rule that removes the outline or makes it thinner
than 3px is a warning, not an error, and "never obscured" is not checked at all.

Usage: python3 tools/release/contrast_check.py [--css FILE]
Exit codes: 0 pass, 1 a pair fails or a colour escapes the check, 2 could not check.
"""
import argparse
import pathlib
import sys

from toolpath import ROOT, guarded, read
from css_tokens import parse, themes

CSS = "crates/candor-source-ui/static/source.css"
TEXT, BODY_TARGET, NON_TEXT = 4.5, 7.0, 3.0
# (foreground token, background token, minimum, what it is)
PAIRS = tuple(
    [(f"--{f}", f"--{b}", TEXT, "text") for f in ("fg", "muted", "accent") for b in ("bg", "box", "warn-bg")]
    + [("--err", "--bg", TEXT, "error text"), ("--err", "--box", TEXT, "error text"),
       ("--bg", "--fg", TEXT, "primary button text"),
       ("--line", "--bg", NON_TEXT, "input and block border"), ("--line", "--box", NON_TEXT, "box border"),
       ("--fg", "--bg", NON_TEXT, "mode banner and button border"),
       ("--warn-line", "--bg", NON_TEXT, "warning border"),
       ("--warn-line", "--warn-bg", NON_TEXT, "warning border"),
       ("--focus", "--bg", NON_TEXT, "focus outline"), ("--focus", "--box", NON_TEXT, "focus outline"),
       ("--focus", "--warn-bg", NON_TEXT, "focus outline"),
       ("--focus", "--fg", NON_TEXT, "focus outline against the primary button")])


def luminance(colour):
    """WCAG relative luminance of #rgb or #rrggbb."""
    h = colour.lstrip("#")
    h = "".join(c * 2 for c in h) if len(h) == 3 else h
    linear = [v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4
              for v in (int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def ratio(a, b):
    high, low = sorted((luminance(a), luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def focus_warnings(css):
    """A11Y-009: `:focus` rules whose outline is removed or thinner than 3px."""
    out = []
    for _, selector, declarations in parse(css):
        if ":focus" not in selector:
            continue
        for name, value in declarations:
            if name.lower() not in ("outline", "outline-width", "outline-style"):
                continue
            words = value.lower().split()
            thin = any(w.endswith("px") and w[:-2].replace(".", "", 1).isdigit() and float(w[:-2]) < 3
                       for w in words)
            if thin or {"none", "0", "thin"} & set(words):
                out.append(f"A11Y-009: {selector} removes or thins the focus outline ({name}:{value})")
    return out


def check(css, pairs=PAIRS):
    """(results, errors, warnings); results are (theme, fg, bg, ratio, minimum, use)."""
    resolved, used, errors = themes(css)
    results, warnings = [], focus_warnings(css)
    paired = {t for p in pairs for t in p[:2]}
    errors += [f"token {t} is used but is in no contrast pair" for t in sorted(used - paired)]
    for theme, tokens in resolved.items():
        for fg, bg, minimum, use in pairs:
            if fg not in tokens or bg not in tokens:
                errors.append(f"{theme}: pair {fg} on {bg} has an undefined token")
                continue
            value = ratio(tokens[fg], tokens[bg])
            results.append((theme, fg, bg, value, minimum, use))
            if value < minimum:  # no rounding up: 4.499 fails 4.5
                errors.append(f"{theme}: {fg} {tokens[fg]} on {bg} {tokens[bg]} = {value:.3f}:1, "
                              f"needs {minimum}:1 ({use})")
            elif use == "text" and fg in ("--fg", "--muted") and value < BODY_TARGET:
                warnings.append(f"{theme}: {fg} on {bg} = {value:.2f}:1, below the {BODY_TARGET}:1 body target")
    return results, errors, warnings


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--css", type=pathlib.Path, default=ROOT / CSS)
    args = ap.parse_args(argv)

    def run():
        results, errors, warnings = check(read(args.css))
        for theme, fg, bg, value, minimum, use in results:
            print(f"{theme:<5} {fg:<11} on {bg:<10} {value:6.2f}:1  min {minimum}  {use}")
        for w in warnings:
            print(f"WARN {w}")
        for e in errors:
            print(f"ERROR {e}")
        print(f"{len(results)} pairs, {len(errors)} errors")
        return 1 if errors else 0

    return guarded(run)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
