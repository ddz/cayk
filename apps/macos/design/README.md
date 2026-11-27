# Cayk macOS design

Mockups of the menu bar app, one image per view, and pages that put them
in order.

```
design/
  index.html        The current design: every view, with what each state means.
  current/          One SVG per view and state, and views.py, the spec they are rendered from.
  proposals/        One folder per proposed iteration, laid out like current/.
  tools/mockup.py   Renders a spec's views to SVG.
```

`index.html` describes the app as built, so it changes when the app
does. Open it in a browser; the images follow the system's light or dark
appearance. Claude's built-in browser turns a local file into a snapshot
that cannot load the images, so there it is served instead: the `design`
entry in the repository's `.claude/launch.json` runs `python3 -m
http.server` on this directory, and `preview_start` with that name opens
it.

## Rendering

The images are generated, never drawn by hand. A spec file builds each
window from elements that mirror the SwiftUI the app uses (`Window`,
`VStack`, `GroupBox`, `Text`, `Button`, `Field`, `Grid` and so on, all
in `tools/mockup.py`), with the app's own strings, widths and paddings,
and lists them in a `views` dictionary of file name to `Window`. From
`macos/`:

```bash
python3 design/tools/mockup.py design/current/views.py
```

This writes `current/<name>.svg` for every entry. Commit the SVGs with
the spec, so the pages work without running anything. `/usr/bin/python3`
is enough; there are no dependencies.

## Changing a view

When a view changes in `Cayk/`, change its entry in `current/views.py`
to match, using the same strings, re-render, and adjust its caption in
`index.html`. The first image of a view is its common state; further
states are named `<view>-<state>` and included when they change the
layout or the copy, not for every value a label can take.

## Proposing an iteration

A proposal is a folder of its own, `proposals/<YYYY-MM-DD>-<slug>/`,
with:

- `index.html`, which says what changes and why, shows the proposed
  views, and may show the current image beside each for comparison
  (`../../current/<name>.svg`).
- `views.py` for the views it changes, rendered the same way:
  `python3 design/tools/mockup.py design/proposals/<folder>/views.py`.
- The SVGs that spec writes. Views the proposal leaves alone are not
  copied.

When a proposal is built, its views move into `current/views.py`,
`index.html` is updated, and the proposal folder is deleted. Git keeps
it.
