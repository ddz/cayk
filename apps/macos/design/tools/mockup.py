#!/usr/bin/env python3
"""Renders mockups of Cayk's windows as SVG files.

A spec file (`current/views.py`, or a proposal's `views.py`) builds each window from the
elements below and lists them in a `views` dictionary, name to `Window`. Running

    python3 design/tools/mockup.py design/current/views.py

writes one `<name>.svg` beside the spec for every entry. The SVGs need no fonts or scripts, follow
the viewer's light or dark appearance, and are meant to be embedded with `<img>`.

The elements mirror the SwiftUI the app uses, so a spec reads like the view it depicts: a
`Window` holds a `VStack` of `GroupBox`es, each holding `Text`, `HStack`s of text and `Button`s,
`Field`s, a `Grid` of status rows, and so on. The menu bar panel is built from `Row`s, which
can be drawn with the pointer over them. Widths and paddings match the app's.
Text wraps with Helvetica's metrics as a stand-in for SF Pro, which is a little wider at small
sizes, so lines are a touch conservative rather than overflowing.
"""

from __future__ import annotations

import html
import runpy
import sys
from pathlib import Path
from typing import List, Optional, Sequence, Union

# Helvetica widths per 1000 em, from the AFM files, for the printable ASCII range.
_REGULAR = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
    222, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
]
_BOLD = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
    975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
    333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
    611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
]
# SF Pro Text sets wider than Helvetica at these sizes.
_SF_FACTOR = 1.05
_MONO_FACTOR = 0.62

# SwiftUI's text styles on macOS: size and weight.
STYLES = {
    "body": (13, "regular"),
    "headline": (13, "semibold"),
    "callout": (12, "regular"),
    "caption": (11, "regular"),
    "title": (13, "semibold"),
}


def text_width(text: str, size: float, weight: str = "regular", mono: bool = False) -> float:
    if mono:
        return len(text) * size * _MONO_FACTOR
    table = _BOLD if weight in ("semibold", "bold") else _REGULAR
    units = 0
    for char in text:
        code = ord(char)
        if char == " ":
            code = 32
        units += table[code - 32] if 32 <= code < 127 else 556
    return units / 1000 * size * _SF_FACTOR


def wrap(text: str, size: float, width: float, weight: str = "regular", mono: bool = False) -> List[str]:
    """Breaks `text` into lines no wider than `width`, splitting a long word by character."""
    lines: List[str] = []
    for paragraph in text.split("\n"):
        # Keep a line's indent, as in a config block, and wrap the rest.
        indent = paragraph[:len(paragraph) - len(paragraph.lstrip(" "))]
        current = indent
        for word in paragraph.lstrip(" ").split(" "):
            while text_width(word, size, weight, mono) > width:
                # A path or command with no spaces: fill the line character by character.
                room = width - (text_width(current + " ", size, weight, mono) if current else 0)
                cut = len(word)
                while cut > 1 and text_width(word[:cut], size, weight, mono) > room:
                    cut -= 1
                if cut <= 1 and current:
                    lines.append(current)
                    current = ""
                    continue
                lines.append((current + " " if current else "") + word[:cut])
                current = ""
                word = word[cut:]
            trial = current + word if current == indent else current + " " + word
            if current == indent or text_width(trial, size, weight, mono) <= width:
                current = trial
            else:
                lines.append(current)
                current = word
        lines.append(current)
    return lines


def esc(text: str) -> str:
    return html.escape(text, quote=False)


def fmt(value: float) -> str:
    return f"{value:.1f}".rstrip("0").rstrip(".")


class Element:
    """Something laid out in a column: it reports its height for a width, then draws itself."""

    def intrinsic_width(self) -> Optional[float]:
        """The width it asks for in an `HStack`, or None to take what is left."""
        return None

    def measure(self, width: float) -> float:
        raise NotImplementedError

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        raise NotImplementedError


class Text(Element):
    """A run of text in one of SwiftUI's styles. It wraps unless `fit` is set, in which case it
    takes exactly its own width in an `HStack`, as a label does."""

    def __init__(self, text: str, style: str = "body", color: str = "text",
                 mono: bool = False, fit: bool = False, weight: Optional[str] = None,
                 anchor: str = "start"):
        self.text = text
        self.size, self.weight = STYLES[style]
        if weight:
            self.weight = weight
        self.color = color
        self.mono = mono
        self.fit = fit
        self.anchor = anchor
        self.line_height = round(self.size * 1.3)

    def intrinsic_width(self) -> Optional[float]:
        if not self.fit:
            return None
        return max(text_width(line, self.size, self.weight, self.mono) for line in self.text.split("\n"))

    def lines(self, width: float) -> List[str]:
        if self.fit:
            return self.text.split("\n")
        return wrap(self.text, self.size, width, self.weight, self.mono)

    def measure(self, width: float) -> float:
        return len(self.lines(width)) * self.line_height

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        classes = ["m" if self.mono else "f", self.color]
        if self.weight in ("semibold", "bold"):
            classes.append("b")
        anchor_x = x if self.anchor == "start" else x + width / 2 if self.anchor == "middle" else x + width
        baseline = y + (self.line_height - self.size) / 2 + self.size * 0.78
        # One line, with nothing between the spans: Firefox applies CSS white-space to SVG text,
        # so whitespace between elements would render. Indents become non-breaking spaces for the
        # same reason.
        spans = []
        for index, line in enumerate(self.lines(width)):
            dy = "" if index == 0 else f' dy="{self.line_height}"'
            indent = len(line) - len(line.lstrip(" "))
            shown = " " * indent + line[indent:]
            spans.append(f'<tspan x="{fmt(anchor_x)}"{dy}>{esc(shown) or " "}</tspan>')
        out.append(f'<text class="{" ".join(classes)}" font-size="{fmt(self.size)}" '
                   f'text-anchor="{self.anchor}" x="{fmt(anchor_x)}" y="{fmt(baseline)}">'
                   + "".join(spans) + "</text>")


class Spacer(Element):
    def measure(self, width: float) -> float:
        return 0

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        pass


class VStack(Element):
    def __init__(self, children: Sequence[Element], spacing: float = 14):
        self.children = list(children)
        self.spacing = spacing

    def intrinsic_width(self) -> Optional[float]:
        widths = [child.intrinsic_width() for child in self.children]
        if any(width is None for width in widths):
            return None
        return max(widths) if widths else 0

    def measure(self, width: float) -> float:
        heights = [child.measure(width) for child in self.children]
        return sum(heights) + self.spacing * max(0, len(heights) - 1)

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        for child in self.children:
            child.render(out, x, y, width)
            y += child.measure(width) + self.spacing


class HStack(Element):
    """Children with a fixed width keep it; the rest share what remains. A `Spacer` takes the
    slack only when nothing else is flexible, since wrapping text is left aligned anyway."""

    def __init__(self, children: Sequence[Element], spacing: float = 8, align: str = "top"):
        self.children = list(children)
        self.spacing = spacing
        self.align = align

    def _widths(self, width: float) -> List[float]:
        fixed = [child.intrinsic_width() for child in self.children]
        gaps = self.spacing * max(0, len(self.children) - 1)
        remaining = width - gaps - sum(w for w in fixed if w is not None)
        flexible = [i for i, child in enumerate(self.children)
                    if fixed[i] is None and not isinstance(child, Spacer)]
        spacers = [i for i, child in enumerate(self.children) if isinstance(child, Spacer)]
        widths = [w or 0 for w in fixed]
        if flexible:
            for i in flexible:
                widths[i] = max(0, remaining / len(flexible))
        elif spacers:
            for i in spacers:
                widths[i] = max(0, remaining / len(spacers))
        return widths

    def intrinsic_width(self) -> Optional[float]:
        widths = [child.intrinsic_width() for child in self.children]
        if any(w is None for w in widths):
            return None
        return sum(widths) + self.spacing * max(0, len(widths) - 1)

    def measure(self, width: float) -> float:
        widths = self._widths(width)
        return max((child.measure(w) for child, w in zip(self.children, widths)), default=0)

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        widths = self._widths(width)
        height = self.measure(width)
        for child, w in zip(self.children, widths):
            child_height = child.measure(w)
            offset = (height - child_height) / 2 if self.align == "center" else 0
            child.render(out, x, y + offset, w)
            x += w + self.spacing


class Button(Element):
    """A push button. `bordered` is SwiftUI's `.bordered`, `prominent` its `.borderedProminent`
    and `plain` its `.borderless`, which draws the title in the accent colour."""

    def __init__(self, title: str, style: str = "bordered", size: str = "regular",
                 disabled: bool = False, min_width: float = 0, busy: bool = False):
        self.title = title
        self.style = style
        self.size = size
        self.disabled = disabled
        self.min_width = min_width
        self.busy = busy
        self.font = 13 if size == "regular" else 11
        self.height = 20 if size == "regular" else 16
        self.pad = 10 if size == "regular" else 7

    def intrinsic_width(self) -> Optional[float]:
        if self.style == "plain":
            return text_width(self.title, self.font)
        return max(self.min_width, text_width(self.title, self.font) + 2 * self.pad)

    def measure(self, width: float) -> float:
        return self.height

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        w = self.intrinsic_width()
        out.append(f'<g class="btn{" dis" if self.disabled else ""}">')
        if self.style == "bordered":
            out.append(f'<rect class="push" x="{fmt(x)}" y="{fmt(y)}" width="{fmt(w)}" '
                       f'height="{self.height}" rx="5"/>')
        elif self.style == "prominent":
            out.append(f'<rect class="prom" x="{fmt(x)}" y="{fmt(y)}" width="{fmt(w)}" '
                       f'height="{self.height}" rx="5"/>')
        if self.busy:
            Spinner(12).render(out, x + w / 2 - 6, y + self.height / 2 - 6, 12)
        else:
            color = "w" if self.style == "prominent" else "a" if self.style == "plain" else "text"
            label = Text(self.title, "body" if self.size == "regular" else "caption", color,
                         fit=True, anchor="middle")
            label.render(out, x, y + (self.height - label.line_height) / 2, w)
        out.append("</g>")


class Field(Element):
    """A text or secure field. `value` is what has been typed, shown as dots when `secure`."""

    def __init__(self, placeholder: str, value: str = "", secure: bool = True,
                 mono: bool = False, width: Optional[float] = None):
        self.placeholder = placeholder
        self.value = value
        self.secure = secure
        self.mono = mono
        self.width = width
        self.height = 22

    def intrinsic_width(self) -> Optional[float]:
        return self.width

    def measure(self, width: float) -> float:
        return self.height

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        out.append(f'<rect class="field" x="{fmt(x)}" y="{fmt(y)}" width="{fmt(width)}" '
                   f'height="{self.height}" rx="5"/>')
        if self.value:
            shown = "•" * len(self.value) if self.secure else self.value
            label = Text(shown, "body", "text", mono=self.mono and not self.secure, fit=True)
        else:
            label = Text(self.placeholder, "body", "tertiary", fit=True)
        label.render(out, x + 7, y + (self.height - label.line_height) / 2, width - 14)


class Popup(Element):
    """A labelled pop-up button, as `Picker` draws on macOS."""

    def __init__(self, label: str, value: str):
        self.label = label
        self.value = value
        self.height = 20

    def _parts(self):
        label_w = text_width(self.label, 13)
        popup_w = text_width(self.value, 13) + 10 + 24
        return label_w, popup_w

    def intrinsic_width(self) -> Optional[float]:
        label_w, popup_w = self._parts()
        return label_w + 8 + popup_w

    def measure(self, width: float) -> float:
        return self.height

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        label_w, popup_w = self._parts()
        Text(self.label, fit=True).render(out, x, y + 1.5, label_w)
        px = x + label_w + 8
        out.append(f'<rect class="push" x="{fmt(px)}" y="{fmt(y)}" width="{fmt(popup_w)}" '
                   f'height="{self.height}" rx="5"/>')
        Text(self.value, fit=True).render(out, px + 8, y + 1.5, popup_w)
        # The accent-coloured chevron box at the right end.
        bx = px + popup_w - 18
        out.append(f'<rect class="prom" x="{fmt(bx)}" y="{fmt(y + 2)}" width="16" height="16" rx="4"/>')
        cx, cy = bx + 8, y + 10
        out.append(f'<path class="onaccent" d="M{fmt(cx - 3)} {fmt(cy - 1.5)} l3 -3 l3 3 '
                   f'M{fmt(cx - 3)} {fmt(cy + 1.5)} l3 3 l3 -3"/>')


class Checkbox(Element):
    def __init__(self, label: str, checked: bool = True):
        self.label = label
        self.checked = checked
        self.height = 17

    def intrinsic_width(self) -> Optional[float]:
        return 14 + 6 + text_width(self.label, 13)

    def measure(self, width: float) -> float:
        return self.height

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        box_y = y + 1.5
        if self.checked:
            out.append(f'<rect class="prom" x="{fmt(x)}" y="{fmt(box_y)}" width="14" height="14" rx="3.5"/>')
            out.append(f'<path class="onaccent" d="M{fmt(x + 3.5)} {fmt(box_y + 7)} l2.8 2.8 l4.5 -5.6"/>')
        else:
            out.append(f'<rect class="field" x="{fmt(x)}" y="{fmt(box_y)}" width="14" height="14" rx="3.5"/>')
        Text(self.label, fit=True).render(out, x + 20, y, width - 20)


class Divider(Element):
    def measure(self, width: float) -> float:
        return 1

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        out.append(f'<line class="rule" x1="{fmt(x)}" y1="{fmt(y + 0.5)}" x2="{fmt(x + width)}" y2="{fmt(y + 0.5)}"/>')


class GroupBox(Element):
    """SwiftUI's `GroupBox`: an optional bold label above a rounded, tinted box."""

    def __init__(self, title: Optional[str], child: Element, padding: float = 10):
        self.title = title
        self.child = child
        self.padding = padding
        self.label = Text(title, "headline") if title else None
        self.gap = 5

    def measure(self, width: float) -> float:
        inner = self.child.measure(width - 2 * self.padding) + 2 * self.padding
        if self.label:
            inner += self.label.measure(width) + self.gap
        return inner

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        if self.label:
            self.label.render(out, x, y, width)
            y += self.label.measure(width) + self.gap
        inner_h = self.child.measure(width - 2 * self.padding)
        out.append(f'<rect class="group" x="{fmt(x)}" y="{fmt(y)}" width="{fmt(width)}" '
                   f'height="{fmt(inner_h + 2 * self.padding)}" rx="6"/>')
        self.child.render(out, x + self.padding, y + self.padding, width - 2 * self.padding)


class Grid(Element):
    """Two columns of label and value, as the Status groups use. A value may be a string or an
    `Element`; strings are body text, and a `(string, color)` pair colours it."""

    def __init__(self, rows: Sequence, spacing: float = 12, row_spacing: float = 4):
        self.rows = []
        for label, value in rows:
            if isinstance(value, str):
                value = Text(value)
            elif isinstance(value, tuple):
                value = Text(value[0], color=value[1])
            self.rows.append((Text(label, color="secondary", fit=True), value))
        self.spacing = spacing
        self.row_spacing = row_spacing

    def _label_width(self) -> float:
        return max(label.intrinsic_width() for label, _ in self.rows)

    def measure(self, width: float) -> float:
        value_w = width - self._label_width() - self.spacing
        heights = [max(label.measure(width), value.measure(value_w)) for label, value in self.rows]
        return sum(heights) + self.row_spacing * (len(heights) - 1)

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        label_w = self._label_width()
        value_w = width - label_w - self.spacing
        for label, value in self.rows:
            label.render(out, x, y, label_w)
            value.render(out, x + label_w + self.spacing, y, value_w)
            y += max(label.measure(width), value.measure(value_w)) + self.row_spacing


class Icon(Element):
    """A few SF Symbols the views use, drawn as strokes: `lock`, `lock.open`, `circle.dashed`,
    `exclamationmark.triangle`, `chevron.right`, `chevron.down`, `terminal`, and `touch`, a
    YubiKey's contact with a fingertip's ripple around it."""

    def __init__(self, name: str, color: str = "secondary", size: float = 16):
        self.name = name
        self.color = color
        self.size = size

    def intrinsic_width(self) -> Optional[float]:
        return self.size if self.name != "chevron.right" else 7

    def measure(self, width: float) -> float:
        return self.size

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        s = self.size / 16
        out.append(f'<g class="icon {self.color}" transform="translate({fmt(x)} {fmt(y)}) scale({fmt(s)})">')
        if self.name == "lock":
            out.append('<rect x="3.5" y="7.5" width="9" height="6.5" rx="1.5"/>'
                       '<path d="M5.5 7.5V5.5a2.5 2.5 0 0 1 5 0v2"/>')
        elif self.name == "lock.open":
            out.append('<rect x="3.5" y="7.5" width="9" height="6.5" rx="1.5"/>'
                       '<path d="M5.5 7.5V5a2.5 2.5 0 0 1 4.9 -0.6"/>')
        elif self.name == "circle.dashed":
            out.append('<circle cx="8" cy="8" r="5.5" stroke-dasharray="2.3 2.2"/>')
        elif self.name == "exclamationmark.triangle":
            out.append('<path d="M8 2.5 L14 13 H2 Z" stroke-linejoin="round"/>'
                       '<path d="M8 6.2v3.3M8 11.2v.4"/>')
        elif self.name == "chevron.right":
            out.append('<path d="M2 3.5 L6 7.5 L2 11.5"/>')
        elif self.name == "chevron.down":
            out.append('<path d="M4 6 L8 10 L12 6"/>')
        elif self.name == "terminal":
            out.append('<rect x="1.5" y="2.5" width="13" height="11" rx="2.5"/>'
                       '<path d="M4.5 6 L6.8 8 L4.5 10 M8.5 10.2 H11.5" stroke-linejoin="round"/>')
        elif self.name == "touch":
            out.append('<circle cx="8" cy="8" r="2.6"/>'
                       '<path d="M3.6 10.6 A5.1 5.1 0 0 1 12.4 5.4 M12.9 8 A4.9 4.9 0 0 1 8 12.9" opacity=".7"/>'
                       '<path d="M1.3 9.2 A6.9 6.9 0 0 1 9.2 1.3 M14.7 6.8 A6.9 6.9 0 0 1 11.4 14" opacity=".4"/>')
        out.append("</g>")


class Spinner(Element):
    """An indeterminate progress indicator."""

    def __init__(self, size: float = 16):
        self.size = size

    def intrinsic_width(self) -> Optional[float]:
        return self.size

    def measure(self, width: float) -> float:
        return self.size

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        cx, cy, r = x + self.size / 2, y + self.size / 2, self.size / 2 - 1.5
        out.append(f'<g class="spin" transform="translate({fmt(cx)} {fmt(cy)})">')
        for i in range(8):
            out.append(f'<line x1="0" y1="{fmt(-r)}" x2="0" y2="{fmt(-r * 0.55)}" '
                       f'transform="rotate({i * 45})" opacity="{fmt(0.2 + 0.8 * i / 7)}"/>')
        out.append("</g>")


class Pre(Element):
    """Monospaced lines on a quaternary background, as the config preview shows its block."""

    def __init__(self, text: str, padding: float = 8):
        self.text = Text(text, "callout", mono=True)
        self.padding = padding

    def measure(self, width: float) -> float:
        return self.text.measure(width - 2 * self.padding) + 2 * self.padding

    def render(self, out: List[str], x: float, y: float, width: float) -> None:
        out.append(f'<rect class="pre" x="{fmt(x)}" y="{fmt(y)}" width="{fmt(width)}" '
                   f'height="{fmt(self.measure(width))}" rx="6"/>')
        self.text.render(out, x + self.padding, y + self.padding, width - 2 * self.padding)


# Shorthands for the rows the views repeat.

# The menu bar panel's rows, which highlight under the pointer.

EDGE = 6    # The panel's padding: a highlight stops this far from the panel's edge.
INSET = 8   # A row's own padding, so text sits 14 points in, where it is today.


class Inset(Element):
    """What is not a row, set in to line up with the rows' text."""

    def __init__(self, child, by=INSET):
        self.child, self.by = child, by

    def measure(self, width):
        return self.child.measure(width - 2 * self.by)

    def render(self, out, x, y, width):
        self.child.render(out, x + self.by, y, width - 2 * self.by)


class Pointer(Element):
    """The mouse pointer, drawn over whatever is hovered."""

    @staticmethod
    def draw(out, x, y):
        out.append(f'<path transform="translate({fmt(x)} {fmt(y)})" d="M0 0 V15 L4 11.2 L6.6 17 L9 16 L6.4 10.4 H11.6 Z" '
                   'fill="#000" stroke="#fff" stroke-width="1.2" stroke-linejoin="round"/>')


class Row(Element):
    """A clickable row. Under the pointer it has a rounded fill of the text colour at 10%."""

    def __init__(self, child, hovered=False, pad_y=6, pointer=0.45):
        self.child, self.hovered, self.pad_y, self.pointer = child, hovered, pad_y, pointer

    def measure(self, width):
        return self.child.measure(width - 2 * INSET) + 2 * self.pad_y

    def render(self, out, x, y, width):
        height = self.measure(width)
        if self.hovered:
            out.append(f'<rect x="{fmt(x)}" y="{fmt(y)}" width="{fmt(width)}" height="{fmt(height)}" rx="7" '
                       'style="fill:var(--text);opacity:.11"/>')
        self.child.render(out, x + INSET, y + self.pad_y, width - 2 * INSET)
        if self.hovered:
            Pointer.draw(out, x + width * self.pointer, y + height / 2)


class Dim(Element):
    """Its child at the opacity of a disabled menu item."""

    def __init__(self, child):
        self.child = child

    def intrinsic_width(self):
        return self.child.intrinsic_width()

    def measure(self, width):
        return self.child.measure(width)

    def render(self, out, x, y, width):
        out.append('<g class="dis">')
        self.child.render(out, x, y, width)
        out.append("</g>")


class Glyph(Element):
    """The circle at the head of a row, as Control Center's rows have: filled with the accent
    colour while the YubiKey is connected, grey otherwise. It holds a YubiKey, a warning sign, or a
    spinner while a request is out."""

    SIZE = 26

    def __init__(self, state="off", symbol="key"):
        self.state, self.symbol = state, symbol

    def intrinsic_width(self):
        return self.SIZE

    def measure(self, width):
        return self.SIZE

    def render(self, out, x, y, width):
        r = self.SIZE / 2
        fill = "fill:var(--accent)" if self.state == "on" else "fill:var(--text);opacity:.12"
        out.append(f'<circle cx="{fmt(x + r)}" cy="{fmt(y + r)}" r="{r}" style="{fill}"/>')
        if self.symbol == "spinner":
            Spinner(16).render(out, x + 5, y + 5, 16)
        elif self.symbol == "warning":
            Icon("exclamationmark.triangle", "orange", 15).render(out, x + 5.5, y + 4.5, 15)
        else:
            stroke = "var(--on-accent)" if self.state == "on" else "var(--text)"
            # A YubiKey seen from above: the body, its touch contact, and the keyring hole.
            out.append(f'<g transform="translate({fmt(x + 5)} {fmt(y + 5)})" fill="none" stroke-width="1.3" '
                       f'style="stroke:{stroke}">'
                       '<rect x="4.5" y="1.5" width="7" height="13" rx="2"/>'
                       '<circle cx="8" cy="9" r="1.9"/><path d="M7 4.2h2" stroke-linecap="round"/></g>')


class Quiet(Element):
    """A text button inside a row, such as Manage…, in the body size: secondary text, and under the pointer a
    capsule of its own, so it is plain which of the two a click reaches."""

    def __init__(self, title, hovered=False, color="secondary"):
        self.title, self.hovered, self.color = title, hovered, color
        self.label = Text(title, "body", "text" if hovered else color, fit=True)

    def intrinsic_width(self):
        return text_width(self.title, 13) + 16

    def measure(self, width):
        return 22

    def render(self, out, x, y, width):
        if self.hovered:
            out.append(f'<rect x="{fmt(x)}" y="{fmt(y)}" width="{fmt(width)}" height="22" rx="11" '
                       'style="fill:var(--text);opacity:.13"/>')
        self.label.render(out, x + 8, y + (22 - self.label.line_height) / 2, width - 16)
        if self.hovered:
            Pointer.draw(out, x + width * 0.55, y + 12)


def Caption(text: str, color: str = "secondary") -> Text:
    return Text(text, "caption", color)


def Secondary(text: str) -> Text:
    return Text(text, "body", "secondary")


def ActionRow(text: str, button: Element) -> HStack:
    """A caption saying what the button does, with the button at the right."""
    return HStack([Caption(text), Spacer(), button], spacing=12)


def CommandRow(command: str, title: str = "Copy") -> HStack:
    """A command or path to copy, shown in full."""
    return HStack([Text(command, "callout", mono=True), Spacer(), Button(title, min_width=80)])


def DoneRow(title: str = "Done") -> HStack:
    return HStack([Spacer(), Button(title, "prominent")])


class Window:
    """A window, sheet or the menu bar panel, holding one element. `kind` is `window` for one
    with a title bar, `sheet` for a sheet on another window, and `panel` for the menu bar panel."""

    MARGIN = 24
    TITLEBAR = 28

    def __init__(self, child: Element, width: float, title: Optional[str] = None,
                 kind: str = "window", padding: float = 20):
        self.child = child
        self.width = width
        self.title = title
        self.kind = kind
        self.padding = padding

    def svg(self) -> str:
        m = self.MARGIN
        titlebar = self.TITLEBAR if self.kind == "window" else 0
        content_w = self.width - 2 * self.padding
        content_h = self.child.measure(content_w)
        height = titlebar + content_h + 2 * self.padding
        total_w, total_h = self.width + 2 * m, height + 2 * m
        out: List[str] = []
        out.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{fmt(total_w)}" height="{fmt(total_h)}" '
                   f'viewBox="0 0 {fmt(total_w)} {fmt(total_h)}" font-family="{FONT_FAMILY}">')
        out.append(STYLE)
        out.append('<defs><filter id="shadow" x="-10%" y="-10%" width="120%" height="130%">'
                   '<feDropShadow dx="0" dy="8" stdDeviation="10" flood-color="#000" flood-opacity=".28"/>'
                   '</filter></defs>')
        rx = 10
        out.append(f'<rect class="window" filter="url(#shadow)" x="{m}" y="{m}" width="{fmt(self.width)}" '
                   f'height="{fmt(height)}" rx="{rx}"/>')
        if titlebar:
            out.append(f'<clipPath id="tb"><rect x="{m}" y="{m}" width="{fmt(self.width)}" height="{titlebar}"/></clipPath>')
            out.append(f'<rect class="titlebar" clip-path="url(#tb)" x="{m}" y="{m}" width="{fmt(self.width)}" '
                       f'height="{fmt(titlebar + rx)}" rx="{rx}"/>')
            out.append(f'<line class="rule" x1="{m}" y1="{m + titlebar + 0.5}" x2="{fmt(m + self.width)}" y2="{m + titlebar + 0.5}"/>')
            for i, color in enumerate(("#ff5f57", "#febc2e", "#28c840")):
                out.append(f'<circle cx="{m + 20 + i * 20}" cy="{m + titlebar / 2}" r="6" fill="{color}" '
                           f'stroke="#000" stroke-opacity=".12"/>')
            if self.title:
                label = Text(self.title, "title", "text", fit=True, anchor="middle")
                label.render(out, m, m + (titlebar - label.line_height) / 2, self.width)
        out.append(f'<rect class="frame" x="{m + 0.5}" y="{m + 0.5}" width="{fmt(self.width - 1)}" '
                   f'height="{fmt(height - 1)}" rx="{rx - 0.5}"/>')
        self.child.render(out, m + self.padding, m + titlebar + self.padding, content_w)
        out.append("</svg>")
        return "\n".join(out)


FONT_FAMILY = ("-apple-system, BlinkMacSystemFont, 'SF Pro Text', system-ui, "
               "'Helvetica Neue', Helvetica, Arial, sans-serif")

STYLE = """<style>
:root {
  --text: rgba(0,0,0,.85); --secondary: rgba(0,0,0,.5); --tertiary: rgba(0,0,0,.26);
  --window: #ececec; --titlebar: #e3e3e3; --group: rgba(0,0,0,.045); --group-line: rgba(0,0,0,.08);
  --rule: rgba(0,0,0,.1); --frame: rgba(0,0,0,.18);
  --push: #ffffff; --push-line: rgba(0,0,0,.14); --field: #ffffff; --field-line: rgba(0,0,0,.2);
  --pre: rgba(0,0,0,.06); --accent: #007aff; --on-accent: #ffffff;
  --red: #d70015; --orange: #c93400;
}
@media (prefers-color-scheme: dark) {
  :root {
    --text: rgba(255,255,255,.85); --secondary: rgba(255,255,255,.55); --tertiary: rgba(255,255,255,.26);
    --window: #2e2e2e; --titlebar: #383838; --group: rgba(255,255,255,.05); --group-line: rgba(255,255,255,.08);
    --rule: rgba(255,255,255,.12); --frame: rgba(255,255,255,.14);
    --push: #656565; --push-line: rgba(255,255,255,.1); --field: #1f1f1f; --field-line: rgba(255,255,255,.18);
    --pre: rgba(255,255,255,.07); --accent: #0a84ff; --on-accent: #ffffff;
    --red: #ff453a; --orange: #ff9f0a;
  }
}
.f { font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Text', system-ui, 'Helvetica Neue', Helvetica, Arial, sans-serif; }
.m { font-family: ui-monospace, 'SF Mono', Menlo, monospace; }
.b { font-weight: 600; }
.text { fill: var(--text); } .secondary { fill: var(--secondary); } .tertiary { fill: var(--tertiary); }
.red { fill: var(--red); } .orange { fill: var(--orange); } .a { fill: var(--accent); } .w { fill: var(--on-accent); }
.window { fill: var(--window); }
.titlebar { fill: var(--titlebar); }
.frame { fill: none; stroke: var(--frame); }
.group { fill: var(--group); stroke: var(--group-line); }
.rule { stroke: var(--rule); }
.push { fill: var(--push); stroke: var(--push-line); }
.prom { fill: var(--accent); }
.field { fill: var(--field); stroke: var(--field-line); }
.pre { fill: var(--pre); }
.onaccent { fill: none; stroke: var(--on-accent); stroke-width: 1.6; stroke-linecap: round; stroke-linejoin: round; }
.icon { fill: none; stroke-width: 1.3; stroke-linecap: round; }
.icon.secondary { stroke: var(--secondary); } .icon.tertiary { stroke: var(--tertiary); }
.icon.orange { stroke: var(--orange); } .icon.text { stroke: var(--text); } .icon.a { stroke: var(--accent); }
.spin line { stroke: var(--secondary); stroke-width: 1.8; stroke-linecap: round; }
.dis { opacity: .45; }
</style>"""


def render_spec(spec_path: Path) -> List[Path]:
    """Runs a spec file and writes its `views` beside it."""
    namespace = runpy.run_path(str(spec_path), run_name="spec")
    views = namespace.get("views")
    if not isinstance(views, dict):
        sys.exit(f"{spec_path}: expected a `views` dictionary of name to Window")
    written = []
    for name, window in views.items():
        target = spec_path.parent / f"{name}.svg"
        target.write_text(window.svg() + "\n")
        written.append(target)
    return written


def main(argv: Sequence[str]) -> None:
    if not argv:
        sys.exit(__doc__)
    for arg in argv:
        for target in render_spec(Path(arg)):
            print(target)


if __name__ == "__main__":
    main(sys.argv[1:])
