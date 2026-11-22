"""Proposed views for pairing and ownership: Pair, Connect, Disconnect and Forget as macOS Bluetooth
uses them, and a paired (read-only) YubiKey told apart from an owned (Cayk-managed) one.
Render with `python3 design/tools/mockup.py design/proposals/2026-11-14-pair-and-own/views.py`.

Only the views the proposal changes are here. `index.html` beside this file says what changes.
"""

from mockup import (ActionRow, Button, Caption, Checkbox, Divider, DoneRow, Field, Grid, GroupBox,
                    HStack, Icon, Popup, Secondary, Spacer, Text, VStack, Window)

views = {}


# Panel: two groups, as Bluetooth settings has My Devices and Nearby Devices. A card says its
# state in words under the name, and carries the one verb that applies beside Manage….

def heading(title):
    return Text(title, "caption", "secondary", weight="semibold")


def card(name, status, *buttons, glyph=None, dimmed=False, status_color="secondary", error=None):
    label = VStack([Text(name, "headline", "secondary" if dimmed else "text", fit=True),
                    Text(status, "caption", status_color, fit=True)], spacing=1)
    row = ([glyph] if glyph else []) + [label, Spacer()]
    row += [Button(title, size="small") for title in buttons]
    rows = [HStack(row, spacing=6, align="center")]
    if error:
        rows.append(Text(error, color="red"))
    return GroupBox(None, VStack(rows, spacing=6))


def group(title, *cards):
    return VStack([heading(title), *cards], spacing=6)


def panel(*groups):
    body = list(groups)
    body += [Divider(), VStack([Button("Settings…", "plain"), Button("Quit Cayk", "plain")], spacing=8)]
    return Window(VStack(body, spacing=12), 320, kind="panel", padding=14)


WARNING = Icon("exclamationmark.triangle", "orange")

views["panel"] = panel(
    group("My YubiKeys",
          card("YubiKey 5C Nano", "Owned · Connected", "Disconnect", "Manage…"),
          card("YubiKey 5 NFC", "Paired · Not connected", "Connect", "Manage…")),
    group("Other YubiKeys",
          card("YubiKey 5C", "Not paired", "Pair…", "Manage…")),
)
views["panel-attention"] = panel(
    group("My YubiKeys",
          card("YubiKey 5C Nano", "Owned · Needs recovery", "Manage…", glyph=WARNING, status_color="orange"),
          card("YubiKey 5 NFC", "Paired · Not connected", "Connect", "Manage…",
               error="Touch ID was canceled."),
          card("YubiKey 5C", "Paired · Not plugged in", "Manage…", dimmed=True)),
    group("Other YubiKeys",
          card("YubiKey", "Can't be paired", "Manage…", glyph=WARNING)),
)
views["panel-empty"] = panel(GroupBox(None, VStack([
    Text("No YubiKey plugged in", "headline"),
    Secondary("Plug in a YubiKey to pair it or take ownership of it."),
], spacing=2)))


# Manage window. 440 points wide. The Connect or Disconnect button sits in the title row; the
# groups below depend on whether the YubiKey is unknown, paired or owned.

def slot(number, name, offered=True):
    row = [Text(number, mono=True, fit=True), Text(name, fit=True), Spacer()]
    if not offered:
        row.append(Text("Not offered to SSH", color="secondary", fit=True))
    return HStack(row)


def manage(name, serial, status, keys, *groups, action=None):
    header = [Text(name, "headline", fit=True), Text(str(serial), color="secondary", fit=True), Spacer()]
    if action:
        header.append(Button(action))
    body = [HStack(header, align="center"), GroupBox("Status", Grid(status))]
    if keys is not None:
        body.append(GroupBox("Keys", VStack(keys, spacing=4) if keys else Secondary("None")))
    body += [*groups, DoneRow()]
    return Window(VStack(body), 440, title="Manage YubiKey")


PAIR_ROW = ActionRow("Enter its PIV PIN once. Cayk stores the PIN protected by Touch ID, and Touch ID "
                     "stands in for it from then on. Nothing on the YubiKey changes.", Button("Pair…"))
OWN_ROW = ActionRow("Erases the YubiKey's PIV applet and Security Domain, then Cayk sets its PIN, PUK, "
                    "management key and SSH key and looks after them. Its keys then work only through "
                    "Cayk on this Mac.", Button("Take Ownership…"))
FORGET_ROW = ActionRow("Deletes the stored PIN from this Mac. Its keys stop being offered to SSH until "
                       "you pair it again. Nothing on the YubiKey changes.", Button("Forget…"))
ERASE_ROW = ActionRow("Erases the YubiKey's PIV applet and Security Domain, and deletes everything this "
                      "Mac keeps for it.", Button("Forget and Erase…"))

views["manage-unknown"] = manage(
    "YubiKey 5C", 11223344,
    [("Pairing", "Not paired"), ("Attestation", "Verified by Yubico")],
    [slot("9a", "PIV Authentication")],
    GroupBox("Pair", PAIR_ROW),
    GroupBox("Ownership", OWN_ROW),
)
views["manage-unknown-empty"] = manage(
    "YubiKey", 11223344,
    [("Pairing", "Not paired"),
     ("Attestation", ("This YubiKey has no key generated on it, so there's nothing to attest and it "
                      "can't be paired. Take ownership to set it up.", "orange"))],
    None,
    GroupBox("Ownership", OWN_ROW),
)
views["manage-paired"] = manage(
    "YubiKey 5 NFC", 12345678,
    [("Pairing", "Paired"), ("Connection", "Connected"),
     ("Secure channel", "SCP11b"), ("Attestation", "Verified by Yubico")],
    [slot("9a", "PIV Authentication"), slot("82", "PIV Slot 82", offered=False)],
    GroupBox("Pairing", FORGET_ROW),
    GroupBox("Ownership", OWN_ROW),
    action="Disconnect",
)
views["manage-paired-no-channel"] = manage(
    "YubiKey 5C Nano", 32128117,
    [("Pairing", "Paired"), ("Connection", "Not connected"),
     ("Secure channel", ("None. Firmware 5.7.1 has no channel that works without changing the YubiKey, "
                         "so its PIN crosses USB unencrypted.", "orange")),
     ("Attestation", "Verified by Yubico")],
    [slot("9a", "PIV Authentication")],
    GroupBox("Pairing", FORGET_ROW),
    GroupBox("Ownership", OWN_ROW),
    action="Connect",
)
views["manage-owned"] = manage(
    "YubiKey 5C Nano", 12345678,
    [("Pairing", "Owned by this Mac"), ("Connection", "Connected"),
     ("Secure channel", "SCP03"), ("Recovery", "This Mac's password"),
     ("Attestation", "Verified by Yubico")],
    [slot("9a", "PIV Authentication")],
    GroupBox("Recovery", ActionRow(
        "If this Mac's fingerprints change, the stored PIN is lost, and Cayk sets a new one with the PUK "
        "it keeps, after Touch ID or this Mac's password.", Button("Turn Off…"))),
    GroupBox("Ownership", ERASE_ROW),
    action="Disconnect",
)
views["manage-owned-needs-recovery"] = manage(
    "YubiKey 5C Nano", 12345678,
    [("Pairing", "Owned by this Mac"),
     ("Connection", ("Can't connect. This Mac's fingerprints changed, so the stored PIN was lost.", "orange")),
     ("Secure channel", "SCP03"), ("Recovery", "This Mac's password"),
     ("Attestation", "Verified by Yubico")],
    [slot("9a", "PIV Authentication")],
    GroupBox("Recovery", ActionRow(
        "Sets a new random PIN with the PUK Cayk keeps, after Touch ID or this Mac's password. The "
        "YubiKey's keys are kept.", Button("Recover…"))),
    GroupBox("Ownership", ERASE_ROW),
)
views["manage-owned-lost"] = manage(
    "YubiKey 5C Nano", 12345678,
    [("Pairing", ("Ownership lost. This Mac's fingerprints changed, so the stored PIN was lost, and "
                  "recovery is off for this YubiKey.", "orange")),
     ("Secure channel", "SCP03"), ("Recovery", "None"),
     ("Attestation", "Verified by Yubico")],
    [slot("9a", "PIV Authentication")],
    GroupBox("Ownership", VStack([
        ActionRow("Erases the YubiKey and sets it up again with a new PIN and a new SSH key.",
                  Button("Erase and Take Ownership…")),
        Divider(),
        ERASE_ROW,
    ], spacing=8)),
)
views["manage-unplugged"] = Window(VStack([
    HStack([Text("YubiKey 5C", "headline", fit=True), Text("12345678", color="secondary", fit=True), Spacer()]),
    GroupBox("Status", Grid([("Pairing", "Paired"), ("Connection", "Not plugged in")])),
    GroupBox("Pairing", FORGET_ROW),
    DoneRow(),
]), 440, title="Manage YubiKey")


# Sheets on the Manage window.

def sheet(title, text, *extra, buttons, width=400):
    return Window(VStack([Text(title, "headline"), Secondary(text), *extra,
                          HStack([Spacer(), *buttons])], spacing=10), width, kind="sheet")


PAIR_TEXT = ("Enter its PIV PIN once. Cayk stores the PIN protected by Touch ID, and Touch ID stands in "
             "for it from then on. Nothing on the YubiKey changes.")

views["pair"] = sheet(
    "Pair YubiKey 11223344", PAIR_TEXT, Field("PIV PIN", value="123456"),
    buttons=[Button("Cancel"), Button("Pair", "prominent")], width=380)
views["pair-no-channel"] = sheet(
    "Pair YubiKey 32128117", PAIR_TEXT,
    HStack([WARNING, Caption(
        "Firmware 5.7.1 has no secure channel that works without changing the YubiKey, so its PIN "
        "crosses USB unencrypted each time it connects. Taking ownership encrypts it.")], spacing=6),
    Field("PIV PIN"),
    buttons=[Button("Cancel"), Button("Pair", "prominent", disabled=True)], width=380)

views["forget"] = sheet(
    "Forget YubiKey 12345678?",
    "Its stored PIN is deleted from this Mac and its keys stop being offered to SSH until you pair it "
    "again. Nothing on the YubiKey changes.",
    buttons=[Button("Forget"), Button("Cancel", "prominent")], width=380)

OWN_TEXT = ("Every key and certificate in its PIV applet is deleted, and its Security Domain is reset, "
            "which ends its pairing with other computers. Cayk then sets a random PIN, PUK and management "
            "key, which it keeps on this Mac and never shows, and creates an SSH key in slot 9a. From "
            "then on its PIV keys work only through Cayk on this Mac. Other applets, such as FIDO and "
            "OATH, are untouched. This cannot be undone.")


def take_ownership(recoverable):
    note = ("If this Mac's fingerprints change, Cayk sets a new PIN after Touch ID or this Mac's "
            "password. This can be turned off later, but not back on."
            if recoverable else
            "Cayk discards the PUK. If this Mac's fingerprints change, the YubiKey must be erased, and "
            "its SSH key with it. Recovery can't be turned on later without erasing the YubiKey.")
    return sheet(
        "Erase YubiKey 11223344 and take ownership?", OWN_TEXT,
        VStack([Checkbox("Allow recovery with this Mac's password", checked=recoverable),
                Caption(note, "secondary" if recoverable else "orange")],
               spacing=3),
        buttons=[Button("Erase and Take Ownership"), Button("Cancel", "prominent")], width=440)


views["take-ownership"] = take_ownership(True)
views["take-ownership-no-recovery"] = take_ownership(False)

views["forget-erase"] = sheet(
    "Forget and erase YubiKey 12345678?",
    "Every key and certificate in its PIV applet is deleted, including the SSH key in slot 9a, and its "
    "Security Domain is reset. The PIN, PUK and management key return to their factory values, and "
    "Cayk deletes everything it keeps for the YubiKey. This cannot be undone.",
    buttons=[Button("Forget and Erase"), Button("Cancel", "prominent")])
views["forget-owned-unplugged"] = sheet(
    "Forget YubiKey 12345678 without erasing it?",
    "It isn't plugged in, so it can't be erased. Cayk deletes the PIN, PUK and keys it keeps for it, "
    "and nothing will be able to use or manage its PIV applet until someone erases it, by taking "
    "ownership of it again or with ykman. This cannot be undone.",
    buttons=[Button("Forget"), Button("Cancel", "prominent")])

views["recover"] = sheet(
    "Set a new PIN for YubiKey 12345678?",
    "This Mac's fingerprints changed, so the stored PIN was lost. Cayk uses the PUK it keeps to set a "
    "new random PIN and stores it under the current fingerprints. The YubiKey's keys are kept. Confirm "
    "with Touch ID or this Mac's password.",
    buttons=[Button("Cancel"), Button("Recover", "prominent")])
views["recovery-off"] = sheet(
    "Turn off recovery for YubiKey 12345678?",
    "Cayk deletes the PUK it keeps. If this Mac's fingerprints change afterwards, the YubiKey must be "
    "erased, and its SSH key with it. Recovery can't be turned back on without erasing the YubiKey.",
    buttons=[Button("Turn Off Recovery"), Button("Cancel", "prominent")])


# Settings: the Locking group becomes Disconnecting. Nothing else in the window changes.

def method_row(title, status):
    return HStack([Text(title, fit=True), Spacer(), Text(status, color="secondary", fit=True),
                   Icon("chevron.right", "tertiary", 12)], align="center")


views["settings"] = Window(VStack([
    GroupBox("Use keys with", VStack([
        method_row("SSH agent", "On"), Divider(), method_row("PKCS#11 module", "Installed"),
    ], spacing=6)),
    GroupBox("Disconnecting", VStack([
        Caption("Touch ID connects a YubiKey, and ssh can then use it without asking again. Once it "
                "disconnects, the next use asks for Touch ID."),
        VStack([Popup("Disconnect after", "15 minutes"),
                Caption("This long without ssh using it. Applies to every YubiKey.")], spacing=2),
        Checkbox("Disconnect when sleeping"),
    ], spacing=8)),
    GroupBox("Background service", HStack([
        VStack([Text("Running", fit=True), Caption("Starts at login and when ssh connects.")], spacing=2),
        Spacer(), Button("Open Login Items…"),
    ])),
    DoneRow(),
]), 420, title="Cayk Settings")
