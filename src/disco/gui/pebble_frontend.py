#!/usr/bin/env python3
"""Teach the bundled frontend the "pebble" schedule strategy.

The bundle in dist/ is built from github.com/firedancer-io/firedancer-frontend,
which only knows the strategies perf, balanced and auction and drops the
schedule_strategy message for any other value.  This script edits the minified
bundle in place: it accepts "pebble" and gives it an icon and a tooltip next to
the version in the navigation bar.

Browsers cache /assets/ files forever, so each changed file, and each file that
refers to it, gets a new name, which depends on the edits.

Run it once on an unmodified dist/, after an upstream frontend update:

  python3 src/disco/gui/pebble_frontend.py && make frontend-generated
"""

import hashlib
import pathlib
import re
import sys

DIST = pathlib.Path(__file__).resolve().parent / "dist"


def ellipse(cx, cy, rx, ry):
    return f"M{cx - rx:g} {cy:g}a{rx:g} {ry:g} 0 1 0 {2 * rx:g} 0a{rx:g} {ry:g} 0 1 0 {-2 * rx:g} 0Z"


# Three stacked pebbles, on the 14x14 grid of the auction icon
ICON = ellipse(7, 11.25, 5.75, 2) + ellipse(6.5, 7, 4, 1.75) + ellipse(7.25, 3, 2.5, 1.5)

# The minifier renames identifiers in every build, so the patterns capture them
ENUM       = (r'\["perf","balanced","auction"\]', r'["perf","balanced","auction","pebble"]')
IF_AUCTION = r'if\((?P<s>\w+)===(?P<e>[\w$]+)\.auction\)return'
IF_PEBBLE  = r'\g<0>;if(\g<s>===\g<e>.pebble)return'

# (file name prefix, pattern, replacement): each pattern matches exactly once
EDITS = [
    # The values the message schemas accept, on the page and in its worker
    ("index", *ENUM),
    ("wsWorker", *ENUM),
    # The icon
    ("index", IF_AUCTION + r' (?P<jsx>[\w$]+\.jsx)\([\w$]+,\{\.\.\.(?P<p>\w+)\}\)',
     IF_PEBBLE + r' \g<jsx>("svg",{viewBox:"0 0 14 14",fill:"currentColor",'
     r'xmlns:"http://www.w3.org/2000/svg",...\g<p>,children:\g<jsx>("path",{d:"' + ICON + r'"})})'),
    # Its tooltip
    ("index", IF_AUCTION + '"Transaction scheduler strategy: auction"',
     IF_PEBBLE + '"Transaction scheduler strategy: pebble"'),
]


def main():
    text = {p.name: p.read_bytes().decode() for p in sorted((DIST / "assets").glob("*.js"))}

    changed = set()
    for prefix, pattern, replacement in EDITS:
        hits = [n for n in text if n.startswith(prefix + "-") and re.search(pattern, text[n])]
        if len(hits) != 1 or len(re.findall(pattern, text[hits[0]])) != 1:
            sys.exit(f"expected one match in one {prefix}-*.js, found {hits}: {pattern}")
        text[hits[0]] = re.sub(pattern, replacement, text[hits[0]])
        changed.add(hits[0])

    while more := {n for n in text if n not in changed and any(c in text[n] for c in changed)}:
        changed |= more

    digest = hashlib.sha256("".join(text[n] for n in sorted(changed)).encode()).hexdigest()[:8]
    renames = {n: f"{n[:-len('.js')]}-pebble-{digest}.js" for n in changed}
    index = DIST / "index.html"

    def rename_refs(s):
        for old, new in renames.items():
            s = s.replace(old, new)
        return s

    for old, new in renames.items():
        (DIST / "assets" / old).unlink()
        (DIST / "assets" / new).write_bytes(rename_refs(text[old]).encode())
        print(f"{old} -> {new}")
    index.write_bytes(rename_refs(index.read_bytes().decode()).encode())


if __name__ == "__main__":
    main()
