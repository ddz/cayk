"""The views Cayk has today, one `Window` per image, built from the same strings and layout as the
SwiftUI in `../../Cayk/`. Render with `python3 design/tools/mockup.py design/current/views.py`.

Each entry's key is the image's file name. The first entry for a view is its common state; the
others, named `<view>-<state>`, show the states that change its layout or copy.
"""

from mockup import (EDGE, INSET, ActionRow, Button, Caption, Checkbox, CommandRow, Dim, Divider,
                    DoneRow, Element, Field, Glyph, Grid, GroupBox, HStack, Icon, Inset, Popup, Pre,
                    Quiet, Row, Secondary, Spacer, Spinner, Text, VStack, Window)

MODULE_PATH = "/Users/dino/Applications/Cayk.app/Contents/MacOS/cayk-pkcs11.dylib"
INSTALLED_PATH = "/usr/local/lib/cayk-pkcs11.dylib"
SOCKET_PATH = "/private/tmp/com.apple.launchd.k3FqX9mLzR/Listeners"

views = {}


# Panel: the MenuBarExtra window, 320 points wide. A row per YubiKey, in two groups, and a footer
# of menu rows. Everything that can be clicked highlights under the pointer.


def heading(title):
    return Inset(Text(title, "caption", "secondary", weight="semibold"))


def key(name, status, state="off", symbol="key", hover=None, dimmed=False, status_color="secondary",
        error=None, clickable=True):
    """One YubiKey. `hover` is None, "row" or "manage"."""
    label = VStack([Text(name, "headline", fit=True), Text(status, "caption", status_color, fit=True)], spacing=1)
    head = [Glyph(state, symbol), label]
    if dimmed:
        head = [Dim(element) for element in head]
    main = HStack([*head, Spacer(), Quiet("Manage…", hovered=hover == "manage")], spacing=8, align="center")
    rows = [Row(main, hovered=hover == "row" and clickable)]
    if error:
        rows.append(Inset(Text(error, color="red"), INSET + Glyph.SIZE + 8))
    return VStack(rows, spacing=0)


def group(title, *rows):
    return VStack([heading(title), *rows], spacing=3)


def item(title, shortcut, hovered=False):
    return Row(HStack([Text(title, fit=True), Spacer(), Text(shortcut, color="tertiary", fit=True)]),
               hovered=hovered, pad_y=4, pointer=0.3)


def panel(*groups, hover=None):
    body = list(groups)
    body += [Inset(Divider()),
             VStack([item("Settings…", "⌘,", hover == "settings"), item("Quit Cayk", "⌘Q", hover == "quit")], spacing=0)]
    return Window(Inset(VStack(body, spacing=8), 0), 320, kind="panel", padding=EDGE)


def no_token_card(reachable=True):
    return Inset(GroupBox(None, VStack([
        Text("No YubiKey plugged in", "headline"),
        Secondary("Plug in a YubiKey to pair it or take ownership of it." if reachable
                  else "Can't reach Cayk's background service. See Settings."),
    ], spacing=2)))


WARNING = Icon("exclamationmark.triangle", "orange")


def usual(hover=None):
    return [
        group("My YubiKeys",
              key("YubiKey 5C Nano", "Owned · Connected", "on", hover="row" if hover == "connected" else None),
              key("YubiKey 5 NFC", "Paired · Not connected", hover=hover if hover in ("row", "manage") else None)),
        group("Other YubiKeys", key("YubiKey 5C", "Not paired", hover="row" if hover == "pair" else None)),
    ]


views["panel"] = panel(*usual())
views["panel-hover-row"] = panel(*usual("row"))
views["panel-hover-manage"] = panel(*usual("manage"))
views["panel-hover-footer"] = panel(*usual(), hover="settings")

# What has no verb has no row highlight: an unplugged YubiKey is dimmed, as a disabled menu item
# is, and only its Manage…, which is not dimmed, answers the pointer.
views["panel-disconnected"] = panel(
    group("My YubiKeys",
          key("YubiKey 5C Nano", "Paired · Not connected", error="Touch ID was canceled."),
          key("YubiKey 5C", "Paired · Not plugged in", dimmed=True)),
    group("Other YubiKeys", key("YubiKey", "Can't be paired", symbol="warning")),
)
views["panel-lost-pin"] = panel(
    group("My YubiKeys",
          key("YubiKey 5C Nano", "Owned · Needs recovery", symbol="warning", status_color="orange", hover="manage"),
          key("YubiKey 5C", "Ownership lost", symbol="warning", status_color="orange")),
)
views["panel-busy"] = panel(
    group("My YubiKeys", key("YubiKey 5C Nano", "Paired · Not connected", symbol="spinner")),
)


views["panel-empty"] = panel(no_token_card())
views["panel-unreachable"] = panel(no_token_card(reachable=False))


# Touch prompt: the panel that floats above every window while a YubiKey holds a signature until
# it is touched. 380 points wide, 440 with details shown. It never becomes the key window.

class Indent(Element):
    """Fixed-width space at the start of a row, for a level of the process tree."""

    def __init__(self, width):
        self.width = width

    def intrinsic_width(self):
        return self.width

    def measure(self, width):
        return 0

    def render(self, out, x, y, width):
        pass


# A process as the prompt names it: its name, where it is on disk, and who signed it.

class Process:
    def __init__(self, name, pid, path, signer, identifier=None, trusted=True):
        self.name = name
        self.pid = pid
        self.path = path
        self.signer = signer
        self.identifier = identifier
        self.trusted = trusted

    @property
    def signer_color(self):
        return "secondary" if self.trusted else "orange"


LAUNCHD = Process("launchd", 1, "/sbin/launchd", "Apple", "com.apple.xpc.launchd")
TERMINAL = Process("Terminal", 3448, "/System/Applications/Utilities/Terminal.app", "Apple", "com.apple.Terminal")
ZSH = Process("zsh", 3461, "/bin/zsh", "Apple", "com.apple.zsh")
GIT = Process("git", 48207, "/usr/bin/git", "Apple", "com.apple.git")
SSH = Process("ssh", 48213, "/usr/bin/ssh", "Apple", "com.apple.ssh")
SYNC = Process("sync-tool", 48190, "/Users/dino/Downloads/sync-tool", "Not signed", trusted=False)

USUAL = [LAUNCHD, TERMINAL, ZSH, GIT, SSH]
SUSPECT = [LAUNCHD, TERMINAL, ZSH, SYNC, SSH]


def header(name="YubiKey 5C Nano"):
    return HStack([
        Icon("touch", "a", 34),
        VStack([Text("Touch your YubiKey to sign", "headline"),
                Text(f"{name} is waiting. Touching it approves this one signature.", color="secondary")],
               spacing=2),
    ], spacing=12, align="center")


def requester(chain):
    """The summary: the program that asked, its signature, and the chain that started it."""
    peer = chain[-1]
    ancestors = " › ".join(process.name for process in chain[1:-1])
    rows = [
        HStack([Icon("terminal", "text", 20),
                VStack([Text(peer.name, "headline", fit=True),
                        Text(peer.path, "caption", "secondary", mono=True, fit=True)], spacing=1),
                Spacer(),
                Text(f"Signed by {peer.signer}" if peer.trusted else peer.signer, "caption",
                     peer.signer_color, fit=True)], spacing=8, align="center"),
        Divider(),
        HStack([Text("Started by", "caption", "secondary", fit=True), Caption(ancestors, "text")], spacing=6),
    ]
    suspects = [process for process in chain[:-1] if not process.trusted]
    if suspects:
        rows.append(HStack([WARNING, Caption(
            f"{suspects[0].name} isn't signed, so Cayk can't tell who made it. If you don't recognize "
            "it, don't touch the YubiKey.", "orange")], spacing=6))
    return GroupBox(None, VStack(rows, spacing=8))


def footer(expanded):
    return HStack([Button("Hide Details" if expanded else "Show Details…", "plain"), Spacer(),
                   Button("Cancel")], align="center")


def tree(chain):
    """The process tree, launchd at the top and the requester last, one level deeper each."""
    rows = []
    for depth, process in enumerate(chain):
        last = process is chain[-1]
        rows.append(HStack([
            Indent(depth * 12),
            VStack([
                HStack([Text(process.name, "body", weight="semibold" if last else "regular", fit=True),
                        Text(str(process.pid), "caption", "secondary", mono=True, fit=True),
                        Spacer(),
                        Text(process.signer if not process.trusted else f"{process.signer} · {process.identifier}",
                             "caption", process.signer_color, fit=True)], spacing=6, align="center"),
                Text(process.path, "caption", "secondary", mono=True),
            ], spacing=0),
        ], spacing=0))
    rows.append(Caption("macOS identifies the requester. The processes above it are as Cayk found them when "
                        "it asked."))
    return VStack(rows, spacing=6)


def details(chain):
    peer = chain[-1]
    return [
        GroupBox("Requested by", Grid([
            ("Program", Text(peer.path, mono=True)),
            ("Signed by", peer.signer),
            ("Identifier", Text(peer.identifier, mono=True)),
            ("Process ID", Text(str(peer.pid), mono=True)),
        ])),
        GroupBox("Process tree", tree(chain)),
        GroupBox("Signature", Grid([
            ("YubiKey", "YubiKey 5C Nano 12345678"),
            ("Key", "9A · Authentication · ECDSA P-256"),
            ("Touch", "Needed for every signature"),
            ("Fingerprint", Text("SHA256:Zk3pV0n8Qe1TtqXo7bJm2uYh5RrW9sLcA4dGfN6iKxE", "caption", mono=True)),
            ("Purpose", "Sign in as git"),
            ("Server key", Text("SHA256:9fT2mB7cJx0LqWv4Hs1KdPzR8eYnU3aGoI6tXy5ZwCk", "caption", mono=True)),
        ])),
    ]


def prompt(chain, expanded=False):
    body = [header(), requester(chain)]
    if expanded:
        body += details(chain)
    body.append(footer(expanded))
    return Window(VStack(body, spacing=12), 440 if expanded else 380, kind="panel", padding=16)


views["touch"] = prompt(USUAL)
views["touch-details"] = prompt(USUAL, expanded=True)
views["touch-unsigned"] = prompt(SUSPECT)

# An unsigned program that speaks to the agent socket itself, with no ssh in between.
views["touch-unsigned-peer"] = Window(VStack([
    header(),
    requester([LAUNCHD, TERMINAL, ZSH, SYNC]),
    HStack([WARNING, Caption(
        "sync-tool isn't signed, so Cayk can't tell who made it. If you don't recognize it, don't touch "
        "the YubiKey.", "orange")], spacing=6),
    footer(False),
], spacing=12), 380, kind="panel", padding=16)


# The notification, as Notification Center draws one. Off unless Settings turns it on.
views["touch-notification"] = Window(HStack([
    Icon("touch", "a", 30),
    VStack([
        HStack([Text("Touch your YubiKey to sign", "headline", fit=True), Spacer(),
                Text("now", "caption", "secondary", fit=True)]),
        Text("ssh, signed by Apple, wants a signature from YubiKey 5C Nano. Started by Terminal › zsh › git."),
    ], spacing=1),
], spacing=10, align="center"), 360, kind="panel", padding=12)


# While a YubiKey waits for a touch: a spinner in the glyph, and the requester under the row with
# Details…, which highlights as Manage… does.

def touch_key(name, status, chain, hover=False):
    peer = chain[-1]
    summary = VStack([
        HStack([Icon("terminal", "text", 12), Text(peer.name, "caption", weight="semibold", fit=True),
                Text(f"Signed by {peer.signer}", "caption", "secondary", fit=True)], spacing=5, align="center"),
        HStack([Text("Started by", "caption", "secondary", fit=True),
                Text(" › ".join(process.name for process in chain[1:-1]), "caption", fit=True)], spacing=4),
    ], spacing=2)
    return VStack([
        key(name, status, symbol="spinner", status_color="a"),
        Inset(HStack([summary, Spacer(), Quiet("Details…", hovered=hover)], align="center"), INSET + Glyph.SIZE + 8),
    ], spacing=0)


views["panel-touch"] = panel(
    group("My YubiKeys",
          touch_key("YubiKey 5C Nano", "Owned · Touch it to sign", USUAL),
          key("YubiKey 5 NFC", "Paired · Not connected")),
)


# Manage window: one YubiKey's status, keys, pairing and ownership. 440 points wide.

def slot(number, name, offered=True):
    row = [Text(number, mono=True, fit=True), Text(name, fit=True), Spacer()]
    if not offered:
        row.append(Text("Not offered to SSH", color="secondary", fit=True))
    return HStack(row)


KEYS_ROW = "Public keys and attestations, which keys SSH is offered, and making or deleting keys."
KEYS_ROW_READ_ONLY = "Public keys and attestations, and which keys SSH is offered."


def manage(name, serial, status, keys, *groups, busy=None, action=None, keys_row=None):
    header = [Text(name, "headline", fit=True), Text(str(serial), color="secondary", fit=True), Spacer()]
    if busy:
        header += [Text(busy, color="secondary", fit=True), Spinner(16)]
    elif action:
        header.append(Button(action))
    body = [HStack(header, align="center"), GroupBox("Status", Grid(status))]
    if keys is not None:
        listed = VStack(keys, spacing=4) if keys else Secondary("None")
        if keys_row:
            listed = VStack([listed, Divider(), ActionRow(keys_row, Button("Manage Keys…"))], spacing=8)
        body.append(GroupBox("Keys", listed))
    body += [*groups, DoneRow()]
    return Window(VStack(body), 440, title="Manage YubiKey")


NOTE = "Firmware 5.7.1 has no secure channel that works without changing the YubiKey, so its PIN crosses USB unencrypted"
FORGET_ROW = ActionRow("Deletes the stored PIN from this Mac. Its keys stop being offered to SSH until "
                       "you pair it again. Nothing on the YubiKey changes.", Button("Forget…"))
PAIR_ROW = ActionRow("Enter its PIV PIN once. Cayk stores the PIN protected by Touch ID, and Touch ID "
                     "stands in for it from then on. Nothing on the YubiKey changes.", Button("Pair…"))
OWN_ROW = ActionRow("Erases the YubiKey's PIV applet and Security Domain, then Cayk sets its PIN, PUK, "
                    "management key and SSH key and looks after them. Its keys then work only through "
                    "Cayk on this Mac.", Button("Take Ownership…"))
ERASE_ROW = ActionRow("Erases the YubiKey's PIV applet and Security Domain, and deletes everything this "
                      "Mac keeps for it.", Button("Forget and Erase…"))
PAIRING = GroupBox("Pairing", PAIR_ROW)
OWNERSHIP = GroupBox("Ownership", OWN_ROW)
OWNED_STATUS = [("Pairing", "Owned by this Mac"), ("Connection", "Connected"), ("Secure channel", "SCP03"),
                ("Recovery", "This Mac's password"), ("Attestation", "Verified by Yubico")]

views["manage"] = manage(
    "YubiKey 5 NFC", 12345678,
    [("Pairing", "Paired"), ("Connection", "Connected"), ("Secure channel", "SCP11b"),
     ("Attestation", "Verified by Yubico")],
    [slot("9A", "Authentication"), slot("82", "PIV Slot 82", offered=False)],
    GroupBox("Pairing", FORGET_ROW), OWNERSHIP,
    action="Disconnect", keys_row=KEYS_ROW_READ_ONLY,
)
views["manage-no-channel"] = manage(
    "YubiKey 5C Nano", 32128117,
    [("Pairing", "Paired"), ("Connection", "Not connected"),
     ("Secure channel", (f"None. {NOTE} each time it connects.", "orange")),
     ("Attestation", "Verified by Yubico")],
    [slot("9A", "Authentication")],
    GroupBox("Pairing", FORGET_ROW), OWNERSHIP,
    action="Connect", keys_row=KEYS_ROW_READ_ONLY,
)
REPAIR_ROWS = VStack([
    ActionRow("Erases the YubiKey and sets it up again with a new PIN and a new SSH key.",
              Button("Erase and Take Ownership…")),
    Divider(),
    ERASE_ROW,
], spacing=8)

views["manage-owned"] = manage(
    "YubiKey 5C Nano", 12345678, OWNED_STATUS, [slot("9A", "Authentication")],
    GroupBox("Recovery", ActionRow(
        "If this Mac's fingerprints change, the stored PIN is lost, and Cayk sets a new one with the PUK "
        "it keeps, after Touch ID or this Mac's password.", Button("Turn Off…"))),
    GroupBox("Ownership", ERASE_ROW),
    action="Disconnect", keys_row=KEYS_ROW,
)
views["manage-needs-recovery"] = manage(
    "YubiKey 5C Nano", 12345678,
    [("Pairing", "Owned by this Mac"),
     ("Connection", ("Can't connect. This Mac's fingerprints changed, so the stored PIN was lost.", "orange")),
     ("Secure channel", "SCP03"), ("Recovery", "This Mac's password"), ("Attestation", "Verified by Yubico")],
    [slot("9A", "Authentication")],
    GroupBox("Recovery", ActionRow(
        "Sets a new random PIN with the PUK Cayk keeps, after Touch ID or this Mac's password. The "
        "YubiKey's keys are kept.", Button("Recover…"))),
    GroupBox("Ownership", ERASE_ROW),
    keys_row=KEYS_ROW_READ_ONLY,
)
views["manage-ownership-lost"] = manage(
    "YubiKey 5C", 12345678,
    [("Pairing", ("Ownership lost. This Mac's fingerprints changed, so the stored PIN was lost, and "
                  "recovery is off for this YubiKey.", "orange")),
     ("Connection", "Not connected"), ("Secure channel", "SCP03"), ("Recovery", "None"),
     ("Attestation", "Verified by Yubico")],
    [slot("9A", "Authentication")],
    GroupBox("Ownership", REPAIR_ROWS),
    keys_row=KEYS_ROW_READ_ONLY,
)
views["manage-owned-busy"] = manage(
    "YubiKey", 11223344,
    [("Pairing", "Not paired"),
     ("Attestation", ("This YubiKey has no key generated on it, so there's nothing to attest and "
                      "it can't be paired.", "orange"))],
    None,
    GroupBox("Pairing", Caption("A YubiKey that can't be verified can't be paired. Taking ownership erases "
                                "it and sets it up.")),
    OWNERSHIP,
    busy="Taking ownership…",
)
views["manage-owned-unverified"] = manage(
    "YubiKey", 12345678,
    [("Pairing", "Owned by this Mac"), ("Connection", "Not connected"), ("Secure channel", "SCP03"),
     ("Recovery", "This Mac's password"),
     ("Attestation", ("This YubiKey no longer has the secure channel keys Cayk gave it, so its Security "
                      "Domain was reset elsewhere. Erase it and take ownership again.", "orange"))],
    None,
    GroupBox("Ownership", REPAIR_ROWS),
)
views["manage-unknown"] = manage(
    "YubiKey 5C", 11223344,
    [("Pairing", "Not paired"), ("Attestation", "Verified by Yubico")],
    [slot("9A", "Authentication")],
    PAIRING, OWNERSHIP,
)
views["manage-unverified"] = manage(
    "YubiKey", 11223344,
    [("Pairing", "Not paired"),
     ("Attestation", ("This YubiKey has no key generated on it, so there's nothing to attest and "
                      "it can't be paired.", "orange"))],
    None,
    GroupBox("Pairing", Caption("A YubiKey that can't be verified can't be paired. Taking ownership erases "
                                "it and sets it up.")),
    OWNERSHIP,
)
views["manage-unplugged"] = Window(VStack([
    HStack([Text("YubiKey 5C", "headline", fit=True), Text("12345678", color="secondary", fit=True), Spacer()]),
    GroupBox("Status", Grid([("Pairing", "Paired"), ("Connection", "Not plugged in")])),
    GroupBox("Pairing", FORGET_ROW),
    DoneRow(),
]), 440, title="Manage YubiKey")
views["manage-owned-unplugged"] = Window(VStack([
    HStack([Text("YubiKey 5C Nano", "headline", fit=True), Text("12345678", color="secondary", fit=True), Spacer()]),
    GroupBox("Status", Grid([("Pairing", "Owned by this Mac"), ("Connection", "Not plugged in"),
                             ("Secure channel", "SCP03"), ("Recovery", "This Mac's password")])),
    GroupBox("Ownership", ActionRow(
        "Deletes everything this Mac keeps for it. It can't be erased while it isn't plugged in, so it is "
        "left unusable until someone erases it.", Button("Forget…"))),
    DoneRow(),
]), 440, title="Manage YubiKey")


# Sheets on the Manage window.

def pair(field, error=None, busy=False, no_channel=False):
    body = [
        Text("Pair YubiKey 11223344", "headline"),
        Secondary("Enter its PIV PIN once. Cayk stores the PIN protected by Touch ID, and Touch ID stands "
                  "in for it from then on. Nothing on the YubiKey changes."),
    ]
    if no_channel:
        body.append(HStack([Icon("exclamationmark.triangle", "orange"),
                            Caption(f"{NOTE} now and each time it connects. Taking ownership encrypts it.")],
                           spacing=6))
    body.append(field)
    if error:
        body.append(Text(error, color="red"))
    body.append(HStack([Spacer(), Button("Cancel"),
                        Button("Pair", "prominent", disabled=not field.value and not busy, busy=busy)]))
    return Window(VStack(body, spacing=10), 380, kind="sheet")


views["pair"] = pair(Field("PIV PIN", value="123456"))
views["pair-no-channel"] = pair(Field("PIV PIN"), no_channel=True)
views["pair-error"] = pair(Field("PIV PIN"), error="Wrong PIN. 2 attempts remain before this YubiKey locks.")

views["forget"] = Window(VStack([
    Text("Forget YubiKey 12345678?", "headline"),
    Secondary("Its stored PIN is deleted from this Mac and its keys stop being offered to SSH until you pair "
              "it again. Nothing on the YubiKey changes."),
    HStack([Spacer(), Button("Forget"), Button("Cancel", "prominent")]),
], spacing=10), 380, kind="sheet")

def confirm(title, text, *extra, buttons, width=400):
    return Window(VStack([Text(title, "headline"), Secondary(text), *extra,
                          HStack([Spacer(), *buttons])], spacing=10), width, kind="sheet")


def take_ownership(recoverable):
    note = ("If this Mac's fingerprints change, the stored PIN is lost, and the PUK Cayk keeps can set a "
            "new one."
            if recoverable else
            "Cayk discards the PUK. If this Mac's fingerprints change, the YubiKey must be erased, and "
            "its SSH key with it. Recovery can't be turned on later without erasing the YubiKey.")
    return confirm(
        "Erase YubiKey 11223344 and take ownership?",
        "Every key and certificate in its PIV applet is deleted, and its Security Domain is reset, which "
        "ends its pairing with other computers. Cayk then sets a random PIN, PUK and management key, "
        "which it keeps on this Mac and never shows, and creates an SSH key in slot 9A. From then on its "
        "PIV keys work only through Cayk on this Mac. Other applets, such as FIDO and OATH, are "
        "untouched. This cannot be undone.",
        VStack([Checkbox("Allow recovery with this Mac's password", checked=recoverable),
                Caption(note, "secondary" if recoverable else "orange")], spacing=3),
        buttons=[Button("Erase and Take Ownership"), Button("Cancel", "prominent")], width=440)


views["take-ownership"] = take_ownership(True)
views["take-ownership-no-recovery"] = take_ownership(False)

views["forget-erase"] = confirm(
    "Forget and erase YubiKey 12345678?",
    "Every key and certificate in its PIV applet is deleted, including the SSH key in slot 9A, and its "
    "Security Domain is reset. The PIN, PUK and management key return to their factory values, and "
    "Cayk deletes everything it keeps for the YubiKey. This cannot be undone.",
    buttons=[Button("Forget and Erase"), Button("Cancel", "prominent")])
views["forget-unerased"] = confirm(
    "Forget YubiKey 12345678 without erasing it?",
    "It isn't plugged in, so it can't be erased. Cayk deletes the PIN, PUK and keys it keeps for it, "
    "and nothing will be able to use or manage its PIV applet until someone erases it, by taking "
    "ownership of it again or with ykman. This cannot be undone.",
    buttons=[Button("Forget"), Button("Cancel", "prominent")])


views["recover"] = confirm(
    "Set a new PIN for YubiKey 12345678?",
    "This Mac's fingerprints changed, so the stored PIN was lost. Cayk uses the PUK it keeps to set a "
    "new random PIN and stores it under the current fingerprints. The YubiKey's keys are kept. Confirm "
    "with Touch ID or this Mac's password.",
    buttons=[Button("Cancel"), Button("Recover", "prominent")])
views["recovery-off"] = confirm(
    "Turn off recovery for YubiKey 12345678?",
    "Cayk deletes the PUK it keeps. If this Mac's fingerprints change afterwards, the YubiKey must be "
    "erased, and its SSH key with it. Recovery can't be turned back on without erasing the YubiKey.",
    buttons=[Button("Turn Off Recovery"), Button("Cancel", "prominent")])


# Keys window: one YubiKey's keys, opened by Manage Keys… in the Manage window. The slots at the
# left, the selected slot at the right. 660 points wide, and its sheets 420.

SERIAL = 12345678
PUBLIC_KEY = ("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBKq3vT0xJm9c"
              "…Hq2Yw= Authentication 9A (YubiKey 12345678)")
FINGERPRINT = "SHA256:Zk4uJq0mWn1r8sVbT3yLx2hC9dPf6aGe5oNiQ7tUwXc"


class Fixed(Element):
    """A child held to a width, as `.frame(width:)` holds a column."""

    def __init__(self, child, width):
        self.child = child
        self.width = width

    def intrinsic_width(self):
        return self.width

    def measure(self, width):
        return self.child.measure(self.width)

    def render(self, out, x, y, width):
        self.child.render(out, x, y, self.width)


class SlotRow(Element):
    """A row of the slot list: the slot's name over its number and what it holds. The selected
    row is filled with the accent colour, as a `List` selection is."""

    HEIGHT = 36

    def __init__(self, number, name, detail, selected=False, empty=False):
        self.number = number
        self.name = name
        self.detail = detail
        self.selected = selected
        self.empty = empty

    def measure(self, width):
        return self.HEIGHT

    def render(self, out, x, y, width):
        if self.selected:
            out.append(f'<rect class="prom" x="{x}" y="{y}" width="{width}" height="{self.HEIGHT}" rx="5"/>')
        name_color = "w" if self.selected else "secondary" if self.empty else "text"
        detail_color = "w" if self.selected else "secondary"
        Text(self.name, color=name_color, fit=True).render(out, x + 8, y + 3, width - 16)
        Text(f"{self.number} · {self.detail}", "caption", detail_color, fit=True).render(out, x + 8, y + 19, width - 16)


def slot_list(rows, footer=None):
    items = [GroupBox(None, VStack(rows, spacing=2), padding=4)]
    if footer:
        items.append(footer)
    return Fixed(VStack(items, spacing=10), 190)


def keys_window(name, serial, relationship, rows, detail, footer=None):
    header = HStack([Text(name, "headline", fit=True), Text(str(serial), color="secondary", fit=True),
                     Spacer(), Text(relationship, color="secondary", fit=True)], align="center")
    body = HStack([slot_list(rows, footer), VStack(detail, spacing=12)], spacing=16)
    return Window(VStack([header, body, DoneRow()]), 660, title="Keys")


def title(name, number):
    return HStack([Text(name, "headline", fit=True), Text(f"Slot {number}", color="secondary", fit=True), Spacer()])


def ssh_group(offered=True, comment="Authentication 9A (YubiKey 12345678)", key=PUBLIC_KEY):
    return GroupBox("SSH", VStack([
        Checkbox("Offer this key to SSH", checked=offered),
        HStack([Text("Comment", color="secondary", fit=True), Field("", value=comment, secure=False)],
               align="center"),
        Pre(key),
        HStack([Spacer(), Button("Copy Public Key"), Button("Save Public Key…")]),
    ], spacing=8))


ATTESTATION = GroupBox("Certificate request", ActionRow(
    "For an SSH certificate authority: the public key, Yubico's certificate that it was made on "
    "YubiKey 12345678 and can't leave it, and Apple's proof that Cayk made the request. Each "
    "request can be used once.",
    Button("Save Request…")))


OWNED_ROWS = [
    ("9A", "Authentication", "ECDSA P-256"),
    ("9C", "Digital Signature", "Empty"),
    ("9D", "Key Management", "Empty"),
    ("9E", "Card Authentication", "Empty"),
]


def owned_rows(selected):
    return [SlotRow(number, name, detail, selected=number == selected, empty=detail == "Empty")
            for number, name, detail in OWNED_ROWS]


GENERATE = HStack([Button("Generate Key…"), Spacer()])

views["keys"] = keys_window(
    "YubiKey 5C Nano", SERIAL, "Owned by this Mac", owned_rows("9A"),
    [
        title("Authentication", "9A"),
        GroupBox("Key", Grid([
            ("Algorithm", "ECDSA P-256"),
            ("Origin", "Made on this YubiKey. Verified by Yubico."),
            ("Touch ID", "Once, when the YubiKey connects"),
            ("Touch", "For a signature, then not again for 15 seconds"),
            ("Fingerprint", Text(FINGERPRINT, "callout", mono=True)),
        ])),
        ssh_group(),
        ATTESTATION,
        GroupBox("Replace or delete", VStack([
            ActionRow("Makes a new key in this slot and destroys this one. Every server that trusts this "
                      "key needs the new public key.", Button("Replace…")),
            Divider(),
            ActionRow("Destroys this key. It is this YubiKey's only key, and a YubiKey needs one to be "
                      "verified, so it can be replaced but not deleted.", Button("Delete…", disabled=True)),
        ], spacing=8)),
    ],
    footer=GENERATE,
)

views["keys-empty-slot"] = keys_window(
    "YubiKey 5C Nano", SERIAL, "Owned by this Mac", owned_rows("9C"),
    [
        title("Digital Signature", "9C"),
        GroupBox("Key", VStack([
            Secondary("Empty"),
            ActionRow("A key made here asks for Touch ID and a touch for every signature, which suits "
                      "signing commits or a key you rarely use.", Button("Generate Key…")),
        ], spacing=8)),
    ],
    footer=GENERATE,
)

views["keys-paired"] = keys_window(
    "YubiKey 5 NFC", SERIAL, "Paired", [
        SlotRow("9A", "Authentication", "ECDSA P-256"),
        SlotRow("9C", "Digital Signature", "RSA 2048 · Imported", selected=True),
        SlotRow("82", "PIV Slot 82", "Ed25519"),
    ],
    [
        title("Digital Signature", "9C"),
        GroupBox("Key", Grid([
            ("Algorithm", "RSA 2048"),
            ("Origin", ("Imported, so a copy may exist elsewhere. A YubiKey can't attest an imported key.", "orange")),
            ("Touch ID", "For every signature, as the YubiKey reports"),
            ("Touch", "Never, as the YubiKey reports"),
            ("Fingerprint", Text("SHA256:p0Rk2mVx7uYhB4sWc9eJtQ1nLaZf8gDi3oTy6KbNvE5", "callout", mono=True)),
        ])),
        ssh_group(comment="Digital Signature 9C (YubiKey 12345678)",
                  key="ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7pZk2Vn0q8Lw3xT…m4Jd "
                      "Digital Signature 9C (YubiKey 12345678)"),
        Caption("A paired YubiKey is read-only, so Cayk makes and deletes no keys on it. What is set here is "
                "kept on this Mac. Take ownership to have Cayk manage its keys."),
    ],
)


# Sheets on the Keys window.

views["generate-key"] = Window(VStack([
    Text("Generate a key on YubiKey 12345678", "headline"),
    Secondary("The key is made on the YubiKey and can't be copied off it."),
    Popup("Slot", "9C · Digital Signature"),
    Popup("Algorithm", "ECDSA P-256"),
    Popup("Touch ID", "For every signature"),
    Popup("Touch", "For every signature"),
    Caption("These are slot 9C's defaults. A YubiKey fixes them when the key is made, so changing them "
            "later means replacing the key."),
    HStack([Text("Comment", color="secondary", fit=True),
            Field("", value="Digital Signature 9C (YubiKey 12345678)", secure=False)], align="center"),
    Checkbox("Offer this key to SSH"),
    HStack([Spacer(), Button("Cancel"), Button("Generate", "prominent")]),
], spacing=10), 420, kind="sheet")


views["replace-key"] = confirm(
    "Replace the key in slot 9A?",
    "The YubiKey makes a new ECDSA P-256 key in slot 9A with the same Touch ID and touch rules, and the "
    "current key is destroyed. Every server and service that trusts it must be given the new public key before you "
    "can sign in to it again. Confirm with Touch ID. This cannot be undone.",
    buttons=[Button("Replace"), Button("Cancel", "prominent")], width=420)

views["delete-key"] = confirm(
    "Delete the key in slot 9C?",
    "The key and any certificate stored with it are destroyed, and nothing can sign as Digital Signature "
    "9C (YubiKey 12345678) again. The YubiKey's other keys are kept. Confirm with Touch ID. This cannot "
    "be undone.",
    buttons=[Button("Delete"), Button("Cancel", "prominent")], width=420)


# Settings window: the two methods, disconnecting, touching, and the background service. 420 points wide.

def method_row(title, status):
    return HStack([Text(title, fit=True), Spacer(), Text(status, color="secondary", fit=True),
                   Icon("chevron.right", "tertiary", 12)], align="center")


def settings(module_status, service):
    return Window(VStack([
        GroupBox("Use keys with", VStack([
            method_row("SSH agent", "On"), Divider(), method_row("PKCS#11 module", module_status),
        ], spacing=6)),
        GroupBox("Disconnecting", VStack([
            Caption("Touch ID connects a YubiKey, and ssh can then use it without asking again. Once it disconnects, "
                    "the next use asks for Touch ID."),
            VStack([Popup("Disconnect after", "15 minutes"),
                    Caption("This long without ssh using it. Applies to every YubiKey.")], spacing=2),
            Checkbox("Disconnect when sleeping"),
        ], spacing=8)),
        GroupBox("Touching", VStack([
            Caption("A key that needs a touch signs once you touch its YubiKey. Its row in the menu says which "
                    "program is asking. Cayk can also say so where you'll see it."),
            Checkbox("Show a panel on screen"),
            Checkbox("Send a notification", checked=False),
        ], spacing=8)),
        GroupBox("Background service", service),
        DoneRow(),
    ]), 420, title="Cayk Settings")


def service_row(status, detail, button, color="text", warning=False):
    title = [Text(status, color=color, fit=True)]
    if warning:
        title.insert(0, Icon("exclamationmark.triangle", "orange", 14))
    return HStack([
        VStack([HStack(title, spacing=4, align="center"), Caption(detail)], spacing=2),
        Spacer(), button,
    ])


views["settings"] = settings("Update available", service_row(
    "Running", "Starts at login and when ssh connects.", Button("Open Login Items…")))
views["settings-needs-approval"] = settings("Not installed", service_row(
    "Needs approval", "Allow Cayk in Login Items to use your YubiKey.", Button("Open Login Items…"),
    color="orange", warning=True))
views["settings-not-responding"] = settings("Installed", service_row(
    "Not responding", "Cayk's background service isn't responding. Quit and reopen Cayk if this keeps happening.",
    Button("Try again"), color="red"))


# SSH agent window: the socket, and the lines that point ssh at it. 460 points wide.

EXPORT_LINE = "export SSH_AUTH_SOCK=$(launchctl getenv CAYK_AUTH_SOCK)"
CONFIRM_LINE = "SSH_AUTH_SOCK=$(launchctl getenv CAYK_AUTH_SOCK) ssh-add -c -s cayk"


AGENT_LINES = "Host *\n    IdentityAgent $CAYK_AUTH_SOCK"
AGENT_NOTE = ("Add it yourself, with the hosts that should use Cayk's agent in place of the *. The variable, not "
              "the path: launchd puts the socket under a new directory each login. ssh-add still uses "
              "SSH_AUTH_SOCK.")
MODULE_NOTE = "Add it yourself, with the hosts that should use the module in place of the *."


def config_lines(lines):
    """Lines for ~/.ssh/config, to copy. Cayk never writes them."""
    return CommandRow(lines)


views["ssh-agent"] = Window(VStack([
    Secondary("Offers the keys of paired YubiKeys to ssh. Touch ID connects a YubiKey on first use."),
    GroupBox("Status", VStack([
        Text("On. launchd starts Cayk's service when ssh first connects."),
        Divider(),
        VStack([Text("Socket"), CommandRow(SOCKET_PATH)], spacing=2),
    ], spacing=8)),
    GroupBox("In a shell", VStack([
        CommandRow(EXPORT_LINE),
        Caption("Put it in your shell's profile. launchctl getenv also works in shells that started before "
                "Cayk was registered."),
    ], spacing=4)),
    GroupBox("In ~/.ssh/config", VStack([
        config_lines(AGENT_LINES),
        Caption(AGENT_NOTE),
    ], spacing=4)),
    GroupBox("Touch ID on every signature", VStack([
        CommandRow(CONFIRM_LINE),
        Caption("Press Return at \"Enter passphrase for PKCS#11:\". Never type the PIV PIN there. The "
                "constraint lasts until Cayk's service restarts."),
    ], spacing=4)),
    DoneRow(),
]), 460, title="SSH Agent")

views["ssh-agent-no-socket"] = Window(VStack([
    Secondary("Offers the keys of paired YubiKeys to ssh. Touch ID connects a YubiKey on first use."),
    GroupBox("Status", VStack([
        Text("No socket", color="red"),
        Caption("launchd gave Cayk's service no socket, so only the PKCS#11 module serves ssh. Quit and "
                "reopen Cayk."),
    ], spacing=8)),
    DoneRow(),
]), 460, title="SSH Agent")


# PKCS#11 module window: where the module is, and the copy the macOS ssh-agent needs. 460 points wide.

def module(install_row, after_install, config, config_note=None):
    agent_rows = [install_row]
    if after_install:
        agent_rows += [Divider(), after_install]
    config_rows = [config, Caption(MODULE_NOTE)]
    if config_note:
        config_rows.append(Caption(config_note))
    return Window(VStack([
        Secondary("For ssh -I, ssh-keygen -D and the macOS ssh-agent. Each loads the module itself."),
        GroupBox("Module", VStack([
            CommandRow(MODULE_PATH, "Copy path"),
            Caption("A host with IdentitiesOnly also needs -i with the key's public key file."),
        ], spacing=6)),
        GroupBox("macOS ssh-agent", VStack(agent_rows, spacing=8)),
        GroupBox("In ~/.ssh/config", VStack(config_rows, spacing=4)),
        DoneRow(),
    ]), 460, title="PKCS#11 Module")


def install_row(detail, control=None):
    label = VStack([Text("Copy in /usr/local/lib"), Caption(detail)], spacing=2)
    return HStack([label, Spacer(), control]) if control else label


MOVING_NOTE = "Uses the module in the app, so moving Cayk breaks it. Install the copy above for a path that stays put."

views["pkcs11-module"] = module(
    install_row("The macOS ssh-agent only loads providers from here. Installing asks for an administrator's "
                "name and password.", Button("Install…")),
    None,
    config_lines(f"Host *\n    PKCS11Provider {MODULE_PATH}"),
    MOVING_NOTE,
)
views["pkcs11-module-installed"] = module(
    install_row("Installed. The same module as in this Cayk."),
    VStack([
        Text("Then load it into the agent:"),
        CommandRow(f"SSH_AUTH_SOCK=$(launchctl getenv SSH_AUTH_SOCK) ssh-add -s {INSTALLED_PATH}"),
        Caption("Press Return at \"Enter passphrase for PKCS#11:\". Never type the PIV PIN there. The keys "
                "stay loaded until ssh-add -e or the agent restarts."),
    ], spacing=4),
    config_lines(f"Host *\n    PKCS11Provider {INSTALLED_PATH}"),
)
views["pkcs11-module-outdated"] = module(
    install_row("Older than this Cayk. Updating asks for an administrator's name and password.", Button("Update…")),
    VStack([
        Text("Then load it into the agent:"),
        CommandRow(f"SSH_AUTH_SOCK=$(launchctl getenv SSH_AUTH_SOCK) ssh-add -s {INSTALLED_PATH}"),
        Caption("Press Return at \"Enter passphrase for PKCS#11:\". Never type the PIV PIN there. The keys "
                "stay loaded until ssh-add -e or the agent restarts."),
    ], spacing=4),
    config_lines(f"Host *\n    PKCS11Provider {MODULE_PATH}"),
    MOVING_NOTE,
)
