#!/usr/bin/env python3
"""Records a command in a terminal and draws it as an animated SVG, such as the one at the top of the README.

    docs/make-demo.py --out demo.svg --save demo.json -- sploitscout 10.10.10.3
    docs/make-demo.py --out demo.svg --load demo.json --rows 60     another look, without another scan

The command is typed, its live progress line moves for a few seconds, then the result appears and stays. The
picture works as an <img> on GitHub: no scripts and no fonts to download. Where animation is not supported or
not wanted (prefers-reduced-motion) it shows the finished screen. docs/demo.sh runs this for the README.
"""

import argparse
import bisect
import codecs
import collections
import html
import json
import os
import pty
import random
import re
import shlex
import sys
import time
import unicodedata
from itertools import accumulate, groupby
from pathlib import Path

# Sizes in pixels. The letters of most monospace fonts are 0.6 times as wide as the font size.
FONT_SIZE, CELL_WIDTH, CELL_HEIGHT, BASELINE = 15, 9, 19, 14
PADDING, TITLE_BAR = 20, 44
FONTS = 'ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"DejaVu Sans Mono","Liberation Mono",monospace'

# Times in milliseconds.
BEFORE_TYPING, KEY, AFTER_TYPING = 900, (45, 110), 450
LIVE, FRAME = 4000, 100  # how long the live line moves at most, and how long each of its frames stays
NEXT_LINE = 25  # between two lines of the result

BACKGROUND, TEXT, DIM = "#0d1117", "#dce3ea", 0.55  # dim text keeps this much of its color
COLORS = {30: BACKGROUND, 31: "#ff7b72", 32: "#7ee787", 33: "#e3b341", 34: "#79c0ff", 35: "#d2a8ff", 36: "#56d4dd"}
COLORS[97] = "#ffffff"
BACKS = {41: "#da3633", 43: "#e3b341", 47: "#b1bac4"}
Style = collections.namedtuple("Style", "color back bold dim")
PLAIN = Style(TEXT, None, False, False)
PROMPT = "$ "


def record(command, columns):
    """Run a command in a terminal of its own. Returns what it printed as (milliseconds, text) pairs."""
    started, decoder, events = time.monotonic(), codecs.getincrementaldecoder("utf-8")("replace"), []

    def listen(terminal):
        data = os.read(terminal, 65536)
        events.append((round((time.monotonic() - started) * 1000), decoder.decode(data)))
        return data  # goes to our own screen

    setup = f'stty cols {columns} rows 50; exec env -u NO_COLOR TERM=xterm-256color "$@"'
    status = os.waitstatus_to_exitcode(pty.spawn(["sh", "-c", setup, "sh", *command], listen))
    if status != 0:
        sys.exit(f"The command failed with status {status}, so nothing was drawn.")
    return events


def cells(text, style=PLAIN):
    return [(char, style) for char in text]


def restyle(style, codes):
    """Apply the numbers of a color code, such as "1;36"."""
    for code in (int(code or 0) for code in codes.split(";")):
        if code == 0:
            style = PLAIN
        elif code in COLORS:
            style = style._replace(color=COLORS[code])
        elif code in BACKS:
            style = style._replace(back=BACKS[code])
        else:
            style = style._replace(bold=style.bold or code == 1, dim=style.dim or code == 2)
    return style


def replay(events, columns):
    """Do what a terminal does with this output. A line is a list of (character, style) cells.

    Returns the finished lines, and what the live line showed before it was erased as (milliseconds, row, line).
    """
    text, ends = "".join(text for _, text in events), list(accumulate(len(text) for _, text in events))
    lines, column, style, erased = [[]], 0, PLAIN, []
    for token in re.finditer(r"\x1b\[([\d;?]*)([A-Za-z])|[^\x1b]", text):  # an escape code or one character
        char, codes, action = token.group(0, 1, 2)
        if action == "m":
            style = restyle(style, codes)
        elif action == "K":
            if lines[-1]:
                erased.append((events[bisect.bisect(ends, token.start())][0], len(lines) - 1, lines[-1]))
            lines[-1] = []
        elif char == "\r":
            column = 0
        elif char == "\n":
            lines.append([])
        elif char.isprintable() and not action:
            width = 2 if unicodedata.east_asian_width(char) in "WF" else 1
            if column + width > columns:
                lines.append([])
                column = 0
            lines[-1] += cells(" " * (column - len(lines[-1])))
            lines[-1][column : column + width] = cells((char + "\0")[:width], style)
            column += width
    return lines, erased


def cut(lines, rows):
    """At most `rows` lines, ending below a paragraph. A single line does not count as one: it may be a heading."""
    if not rows or len(lines) <= rows:
        return lines
    text = [any(char.strip() for char, _ in line) for line in lines]
    ends = [i for i in range(2, rows - 1) if text[i - 2] and text[i - 1] and not text[i]]
    end = ends[-1] if ends else max(rows - 2, 1)
    more = sum(text[end:-1])  # without the prompt at the very end
    return lines[:end] + [[], cells(f"  … {more} more lines", PLAIN._replace(dim=True))]


def sample(erased):
    """The live line in a few seconds: real frames, picked at even distances, as (row, line, milliseconds)."""
    times = [ms for ms, _, _ in erased]
    real = times[-1] - times[0] if times else 0
    count = min(LIVE, real) // FRAME
    picks = [bisect.bisect_left(times, times[0] + real * (i + 0.5) / count) for i in range(count)]
    return [(*erased[pick][1:], FRAME * len(list(same))) for pick, same in groupby(picks)]


def storyboard(lines, erased):
    """Everything that is ever on the screen, as (start, milliseconds, row, line). Zero milliseconds: it stays."""
    cursor = cells(" ", PLAIN._replace(back=BACKS[47]))
    typed = [lines[0][:n] + cursor for n in range(len(PROMPT), len(lines[0]) + 1)]
    rhythm = random.Random(1)  # uneven like a person, but the same every time
    pauses = [BEFORE_TYPING, *(rhythm.randint(*KEY) for _ in typed[2:]), AFTER_TYPING]
    moving = [(0, line, ms) for line, ms in zip(typed, pauses)]
    moving += [frame for frame in sample(erased) if frame[0] < len(lines)]
    scenes, clock, shown = [], 0, 0
    for row, line, ms in [*moving, (len(lines), [], 0)]:
        for above in range(shown, row):  # the terminal has moved on, so these lines are finished
            scenes.append((clock, 0, above, lines[above]))
            clock += NEXT_LINE
        shown = max(shown, row)
        scenes.append((clock, ms, row, line))
        clock += ms
    return scenes


def strokes(char, x, count):
    """The thickness and path of `count` equal block or line characters.

    These are drawn, not written, so that they join up in every font.
    """
    end, top, bottom = x + count * CELL_WIDTH, -BASELINE, CELL_HEIGHT - BASELINE
    middle, center = (top + bottom) / 2, x + CELL_WIDTH / 2
    if char in "─━█":
        # A block reaches a little into the lines around it, or a hairline would show between them.
        return {"─": 1, "━": 3, "█": CELL_HEIGHT + 1.5}[char], f"M{x} {middle}H{end}"
    left, right, high, low = center - 1.5, center + 1.5, middle - 1.5, middle + 1.5
    return 1, {
        "═": f"M{x} {high}H{end}M{x} {low}H{end}",
        "║": f"M{left} {top}V{bottom}M{right} {top}V{bottom}",
        "╔": f"M{end} {high}H{left}V{bottom}M{end} {low}H{right}V{bottom}",
        "╗": f"M{x} {high}H{right}V{bottom}M{x} {low}H{left}V{bottom}",
        "╚": f"M{left} {top}V{low}H{end}M{right} {top}V{high}H{end}",
        "╝": f"M{right} {top}V{low}H{x}M{left} {top}V{high}H{x}",
    }[char]


def draw(line, names):
    """One line of the screen as SVG. Its first letter starts at 0,0."""
    out, column = [], 0
    for (char, style), run in groupby(line, lambda cell: (cell[0] if cell[0] in "─━█═║╔╗╚╝" else "", cell[1])):
        text = "".join(char for char, _ in run)
        x, count, name = column * CELL_WIDTH, len(text), names[style]
        column += count
        if style.back:
            size = f'width="{count * CELL_WIDTH}" height="{CELL_HEIGHT}"'
            out.append(f'<rect x="{x}" y="{-BASELINE}" {size} fill="{style.back}"/>')
        if char:
            step = count if char in "─━█═" else 1  # these join into one long line
            for i in range(0, count, step):
                thickness, path = strokes(char, x + i * CELL_WIDTH, step)
                out.append(f'<path class="{name}" stroke-width="{thickness}" d="{path}"/>')
            continue
        # Words with one space between them stay together. A wide character, marked by the \0 after it, does not.
        for words in re.finditer(r"\S\0|\S(?: ?\S(?!\0))*", text):
            place = f'x="{x + words.start() * CELL_WIDTH}" textLength="{len(words[0]) * CELL_WIDTH}"'
            letters = html.escape(words[0].strip("\0"), quote=False)
            out.append(f'<text class="{name}" {place} lengthAdjust="spacingAndGlyphs">{letters}</text>')
    return "".join(out)


def css(style):
    color = style.color
    if style.dim:  # mixed with the background
        mix = zip(bytes.fromhex(color[1:]), bytes.fromhex(BACKGROUND[1:]))
        color = "#" + bytes(round(a * DIM + b * (1 - DIM)) for a, b in mix).hex()
    return f"color:{color}" + ";font-weight:700" * style.bold


def picture(title, columns, rows, scenes):
    """The whole SVG. Finished lines are visible and only wait for their turn, frames of the live line are hidden
    and only show up for a moment. So without animation there is still a finished screen."""
    names = {style: f"s{i}" for i, style in enumerate(dict.fromkeys(s for *_, line in scenes for _, s in line))}
    rules = "\n".join(f".{name}{{{css(style)}}}" for style, name in names.items())
    body = []
    for start, ms, row, line in scenes:
        if content := draw(line, names):
            kind, length = ("live", f";animation-duration:{ms}ms") if ms else ("line", "")
            when = f'style="animation-delay:{start}ms{length}"'
            where = f'transform="translate({PADDING} {TITLE_BAR + row * CELL_HEIGHT + BASELINE})"'
            body.append(f'<g class="{kind}" {when} {where}>{content}</g>')
    width, height = columns * CELL_WIDTH + 2 * PADDING, rows * CELL_HEIGHT + TITLE_BAR + PADDING
    dots = "".join(f'<circle cx="{x}" cy="22" r="6" fill="#484f58"/>' for x in (24, 44, 64))
    title, body = html.escape(title), "\n".join(body)
    return f"""\
<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img">
<title>{title}</title>
<style>
text{{font:{FONT_SIZE}px {FONTS};font-variant-ligatures:none;fill:currentColor}}
path{{fill:none;stroke:currentColor}}
{rules}
.live{{opacity:0}}
@media (prefers-reduced-motion:no-preference){{
.line{{animation:wait 1ms backwards}}
.live{{animation:show 1ms}}
}}
@keyframes wait{{0%,to{{opacity:0}}}}
@keyframes show{{0%,to{{opacity:1}}}}
</style>
<rect x=".5" y=".5" width="{width - 1}" height="{height - 1}" rx="10" fill="{BACKGROUND}" stroke="#30363d"/>
{dots}
<text x="{width / 2}" y="27" text-anchor="middle" color="#8b949e">{title}</text>
{body}
</svg>
"""


def main():
    parser = argparse.ArgumentParser(
        description="Record a command in a terminal and draw it as an animated SVG.",
        usage="%(prog)s --out FILE [options] -- COMMAND",
    )
    parser.add_argument("--out", metavar="FILE", type=Path, required=True, help="the SVG to write")
    parser.add_argument("--columns", metavar="N", type=int, default=100, help="width of the terminal (default: 100)")
    parser.add_argument("--rows", metavar="N", type=int, help="cut the finished screen after at most N lines")
    parser.add_argument("--title", metavar="TEXT", default="sploitscout", help="what the window says at the top")
    parser.add_argument("--save", metavar="FILE", type=Path, help="also keep the recording")
    parser.add_argument("--load", metavar="FILE", type=Path, help="draw a kept recording instead of running a command")
    parser.add_argument("command", nargs="*", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if bool(args.command) == bool(args.load):
        parser.error("give either a command after -- or a recording with --load")
    if args.load:
        command, columns, events = json.loads(args.load.read_text())
    else:
        command, columns = shlex.join([os.path.basename(args.command[0]), *args.command[1:]]), args.columns
        events = record(args.command, columns)
    if args.save:
        args.save.write_text(json.dumps([command, columns, events]))
    lines, erased = replay([(0, f"{PROMPT}{command}\r\n"), *events, (0, f"{PROMPT}\x1b[47m ")], columns)
    lines = cut(lines, args.rows)
    scenes = storyboard(lines, erased)
    svg = picture(args.title, columns, len(lines), scenes)
    args.out.write_text(svg, encoding="utf-8")
    print(f"{args.out}: {columns} x {len(lines)}, {scenes[-1][0] / 1000:.1f} s, {len(svg.encode()) / 1000:.0f} kB")


if __name__ == "__main__":
    main()
