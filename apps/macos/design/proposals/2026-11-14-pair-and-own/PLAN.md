# Pair and Own: implementation plan

How to build the proposal in this folder (`index.html` shows the views).
Six phases, each of which builds, passes the package tests and leaves
the app usable. Phases 1 to 5 need no new hardware; phase 6 needs a
YubiKey on firmware 5.7.2 or later, which the development YubiKey
(5.7.1) is not.

**Status:** all six phases are built. Phases 1 to 5 are checked on
hardware, and so is phase 6 since 2026-11-22, on a YubiKey 5 Nano with
firmware 5.7.4. Where they differ from the text below:

- Phase 2 added the `relationship` field with only `unknown` and
  `paired`; the owned cases, the channel and the firmware come with the
  phases that need them.
- Phase 3 shows no disabled Take Ownership… button; the Ownership group
  arrives with phase 4.
- Phase 3 kept `securityDomainClaimed`, `ChannelProvisioner.provision`,
  `PIVSetup` and the setup wire types (`SetupState`, `FirstTimeSetup`,
  `SSHKeyRequest`), unused by the app, for phase 4 to reshape.
  `KeyService` no longer takes the channel or management key stores;
  phase 4 adds them back.
- The "no secure channel" note names no firmware version yet, since the
  status does not carry one.
- Phase 4 brought the PUK store and the recovery checkbox forward from
  phase 5, so that no build makes every owned YubiKey permanently
  non-recoverable. Phase 5 is left with the needs-recovery and
  ownership-lost states, Recover, and Turn Off, which are built.
- Phase 6: the anchors are Yubico's three Security Domain authorities,
  not the root, so that a certificate from the PIV, FIDO or OpenPGP
  authorities is not accepted. Open point 1 was settled as proposed: a
  key whose certificate does not chain is pinned and shown as not
  certified by Yubico. The fake card does not serve the certificate
  bundle; a fake reader answers with its key, and the chain check is
  tested on a chain made with openssl. A YubiKey paired before phase 6
  has no pinned key until it is paired again.
- Phase 5: a stored PUK the YubiKey rejects is deleted after that one
  attempt, as a stored PIN is, which the plan did not say. Recover does
  not read the new PIN back with Touch ID, to avoid a second prompt
  straight after the one for the PUK.
- Phase 4 left `PIVSetup` and its request types as they were;
  `Ownership` drives them with generated values.
- The Take Ownership sheet closes at once and the Manage window shows
  progress and errors, as the Reset sheet used to.

## Decisions this plan rests on

- **Verbs.** Pair, Connect, Disconnect, Forget, as macOS Bluetooth uses
  them. The code takes the same words, so the "menu says adopt, code
  says pair" split in `AGENTS.md` goes away.
- **Paired** is read-only. Pairing writes nothing to the YubiKey: no
  SCP03 key set, no management key rotation. Its sessions run over
  SCP11b where the firmware has it (5.7.2), in the clear below.
- **Owned** starts with a reset of the PIV applet and the Security
  Domain. Cayk then generates the PIN, PUK, management key and SCP03 key
  set, never shows them, and creates the SSH key in 9a.
- **Forget** on an owned YubiKey erases it (both resets). Unplugged, it
  only deletes what the Mac keeps, and the YubiKey stays unusable until
  someone erases it.
- **Recovery** is chosen when taking ownership, on by default.
  Recoverable keeps the PUK under Touch ID or the Mac's password.
  Non-recoverable discards it, and is permanent: recovery can be turned
  off later, never on.
- **No migration.** A YubiKey adopted by the current build is forgotten
  there before upgrading.

## What exists today, and what happens to it

| Today | Where | Becomes |
| --- | --- | --- |
| `PINPairing.pair`: attest, provision SCP03, VERIFY, store PIN, rotate management key | `CaykKit/PINPairing.swift` | Attest, VERIFY, store PIN. No provisioning, no rotation. |
| `ChannelProvisioner` adds and removes Cayk's set, never resets | `CaykKit/SecureChannel.swift` | Used only by ownership, after the Security Domain reset. `remove` goes. |
| `ManagementKeyRotation`, `YkmanProtectedKey` | `CaykKit/ManagementKeyRotation.swift` | Deleted, with their tests. Nothing takes over or hands back a key any more. |
| `PIVSetup`: reset, first-time setup with typed PIN and PUK, SSH key | `CaykKit/PIVSetup.swift` | The engine of Take Ownership, with generated values. `state()` and the typed requests go. |
| "Paired" means a stored PIN and a stored SCP03 set | `KeyService.pairing(serial:)` | A stored record says paired or owned; see below. |
| `unlock` / `lock`, `LockSettings` | `KeyService`, `DaemonProtocol.swift` | `connect` / `disconnect`, `DisconnectSettings`. |
| `setupState`, `resetPIV`, `setUp`, `generateSSHKey` over XPC | `PairingService` | Removed. `takeOwnership`, `recover`, `turnOffRecovery` are added. |
| Setup window, Reset PIV sheet, padlock glyph | `Cayk/SetupView.swift`, `Dialogs.swift`, `PairingView.swift` | Removed. |
| Only plugged-in YubiKeys are listed | `KeyService.statusesNow` | Paired and owned YubiKeys are listed when unplugged too. |

## The new state model

A stored PIN can no longer say what a YubiKey is to this Mac: the PIN
vanishes when the fingerprints change, and that is exactly when an owned
YubiKey must still be known as owned.

**`RelationshipStore`** (new, `CaykKit`), in the Data Protection
keychain through `KeychainSecrets`, no Touch ID, one JSON record per
serial:

```swift
struct Relationship: Codable {
    enum Kind: String, Codable { case paired, owned }
    var kind: Kind
    var name: String?            // "YubiKey 5C Nano", to show it while unplugged
    var securityDomainKey: Data? // paired, phase 6: the pinned SCP11b public key
}
```

**`PUKStore`** (new), one item per recoverable owned serial, with access
control `.userPresence` (Touch ID or the Mac's password) and
`WhenPasscodeSetThisDeviceOnly`. It has `save`, `exists` (never prompts,
as `KeychainPINVault.isPaired` does), `puk(serial:reason:)` and
`delete`.

What `caykd` derives for each serial, from the stores alone:

| Record | PIN item | PUK item | State |
| --- | --- | --- | --- |
| none | any | any | Unknown |
| paired | present | n/a | Paired |
| paired | gone | n/a | Unknown; the record is deleted on sight |
| owned | present | present or not | Owned (recoverable when the PUK item exists) |
| owned | gone | present | Owned, needs recovery |
| owned | gone | gone | Ownership lost |

`YubiKeyStatus` (wire type) replaces `isPaired` and `isUnlocked` with:

```swift
enum Relationship { case unknown, paired, owned(recoverable: Bool), needsRecovery, ownershipLost }
enum Channel { case none, scp11b(verified: Bool), scp03 }
let relationship: Relationship
let isPresent: Bool      // plugged in
let isConnected: Bool
let channel: Channel
let firmware: String?    // for the "no secure channel" note
```

`statuses` returns plugged-in YubiKeys as now, then every record whose
serial is not plugged in, with `isPresent` false and no verification.
`KeyService.pairing(serial:)` returns the session parameters for a
serial: none for unknown, the SCP11b parameters or nil for paired, the
stored SCP03 set for owned. The rule that nothing paired is sent in the
clear becomes: nothing *owned* is.

## Phases

### 1. Rename the verbs

No behaviour changes.

- `Cayk/`: every "adopt" string to "pair", "lock"/"unlock" to
  "disconnect"/"connect"; `AdoptDialog` to `PairDialog`;
  `PairingModel.adopt` to `pair`; the Settings group to Disconnecting;
  `NoTokenCard` to "No YubiKey plugged in".
- `CaykXPC`: `unlock`/`lock` to `connect`/`disconnect`; `LockSettings`
  to `DisconnectSettings` with `disconnectAfterMinutes` and
  `disconnectOnSleep`, keeping the old JSON keys through `CodingKeys` so
  the saved setting carries over.
- `CaykKit`, `CaykDaemon`: the same names through `KeyService` and
  `PairingHandler`; Touch ID reasons say "connect your YubiKey".
  `ssh-add -x` keeps "lock".
- Error text in `PairingModel.describe`. Tests renamed to match.

### 2. Relationship records and the status model

Still the old pairing underneath, so behaviour is unchanged except for
unplugged YubiKeys.

- Add `RelationshipStore` with a keychain and an in-memory
  implementation. `PINPairing` writes a `paired` record on success;
  `unpair` deletes it.
- Add the new `YubiKeyStatus` fields and derive them as in the table.
  Return unplugged records.
- App: `PairingModel.Token.State` follows `Relationship`. The panel gets
  the two groups, the status line under the name, and Connect or
  Disconnect in place of the padlock; the Manage window gets the button
  in its title row and the unplugged view with Forget.
- Tests: the state table, one case per row; unplugged listing;
  forgetting while unplugged.

### 3. Read-only pairing

- `PINPairing.pair` stops calling `ChannelProvisioner` and
  `ManagementKeyRotation`. VERIFY runs in the clear until phase 6.
- `KeyService`: sessions on a paired YubiKey take no channel
  (`pairedKeys`, `unlock`, `attestedStatus` take an optional
  `SCPKeyParams`, not a required SCP03 one). `unpair` for a paired
  YubiKey only deletes the PIN and the record, plugged in or not.
- Delete `ManagementKeyRotation.swift`, `ChannelProvisioner.remove`,
  `securityDomainClaimed` and its handling. Delete the Setup window, the
  Reset PIV sheet, and the four setup calls from `PairingService`,
  `PairingHandler`, `KeyService` and `PairingModel`.
- App: the Pair sheet and the Forget sheet as drawn, the "no secure
  channel" note (every paired YubiKey shows it until phase 6), and the
  Manage window's Pair and Ownership groups with Take Ownership…
  disabled.
- Tests: pairing sends nothing to the Security Domain and never
  authenticates the management key (assert on the fake card's command
  log); the PIN rules (`tooFewRetries`, stale PIN) still hold.
- **Gap:** until phase 4, Cayk cannot set up an empty YubiKey. `ykman`
  can.

### 4. Ownership

- `Ownership` (new, `CaykKit`), run by
  `KeyService.takeOwnership(serial:recoverable:)` as one queued
  operation on a disconnected YubiKey:
  1. Check Touch ID is available, before anything is erased.
  2. `PIVSession.reset()`, then `SecurityDomainSession.reset()` on an
     unauthenticated session. Delete whatever the stores hold for the
     serial.
  3. `ChannelProvisioner.provision`: a fresh SCP03 set, wrapped under
     the factory key. This is the one moment the bus is trusted, as
     today.
  4. Over the channel: random PIN and PUK (8 characters, from
     `SecRandomCopyBytes` with rejection sampling) replace the factory
     ones; a random management key replaces the factory one; the SSH key
     is generated in 9a. Each secret is stored before the YubiKey takes
     it, as `PIVSetup` already does for the management key.
     Non-recoverable: the PUK is set and never stored.
  5. Attest over the channel, read the PIN back with Touch ID, write the
     `owned` record last. A failure at any step deletes what was stored
     and reports the error. Because step 2 erases, running Take
     Ownership again is always the repair.
- `KeyService.unpair` for an owned YubiKey: plugged in, both resets,
  then delete the PIN, PUK, management key, channel set and record.
  Unplugged, only the deletions. The XPC call takes `erase: Bool` so an
  unplug between the sheet and the action fails with `noYubiKey` instead
  of silently skipping the erase.
- Owned sessions run over the stored SCP03 set, as adopted ones do
  today. `channelKeySetMissing` and `channelKeySetRejected` now say
  "erase and take ownership again".
- App: Take Ownership sheet with the recovery checkbox, Forget and
  Erase, the unplugged Forget sheet, the owned Manage window.
- Fake card: model the Security Domain reset YubiKit sends (it blocks
  each key with failed authentications; see
  `SecurityDomainSession.reset`).
  `FakeSecurityDomain.resetSecurityDomain()` already models the result.
- Tests: the full sequence against the fake card, a failure injected at
  each step leaving no record and a retry succeeding, forget with and
  without the YubiKey, non-recoverable storing no PUK.
- `AGENTS.md`: the never-reset rule becomes "only inside Take Ownership
  and Forget and Erase".

### 5. Recovery

- `PUKStore` in the keychain, and in memory for tests. Take Ownership
  saves to it when recoverable.
- `KeyService.recover(serial:)`: over SCP03, refuse when
  `getPukMetadata` shows one retry left; read the PUK (the system asks
  for Touch ID or the password); generate a PIN;
  `unblockPin(with:newPin:)`; then save the PIN and read it back. The
  PIN is saved after the YubiKey takes it, so a failed save leaves a
  YubiKey that Recover can be run on again.
- `KeyService.turnOffRecovery(serial:)`: deletes the PUK item, behind
  the confirmation sheet.
- `StoredPINUnlock`: a rejected stored PIN deletes the PIN item only.
  For an owned YubiKey the record stays, so the state becomes needs
  recovery or ownership lost by the table.
- App: the needs-recovery and ownership-lost Manage windows, the Recover
  sheet, Turn Off….
- Tests: recovery after the PIN item is removed; the last-PUK-retry
  refusal; turn off, then remove the PIN item, gives ownership lost;
  Erase and Take Ownership from there.

### 6. SCP11b for paired YubiKeys

- At pair time on firmware 5.7.2 or later: read the certificate bundle
  for `SCPKeyRef(kid: .scp11b, kvn: 0x01)`, verify it against Yubico's
  Attestation Root 1 with the `SecTrust` code in `KeyAttestation`
  (YubiKit, ykman and yubico-piv-tool all skip this), pin the leaf
  public key in the record, and run VERIFY and every later session with
  `SCP11KeyParams`.
- A pinned key the YubiKey no longer answers to means its Security
  Domain was reset: report it and ask to pair again, never fall back to
  the clear.
- The "no secure channel" note shows only below 5.7.2.
- Fake card: an SCP11b responder (ECDH on P-256, receipt), which is the
  largest test addition.
- Hardware: a YubiKey on 5.7.4 or later, since Yubico-signed Security
  Domain certificates start there.

### Each phase also

- Updates `AGENTS.md` (rules, invariants, the pairing step,
  troubleshooting) for what changed.
- Moves the proposal's views it built into `design/current/views.py`,
  re-renders, and updates `design/index.html`. After phase 6 this folder
  is deleted.

## Checks that need hardware

The package tests cover none of these. Anything that erases runs only on
a spare YubiKey you name.

| Phase | Check |
| --- | --- |
| 3 | Pair, connect, sign and forget on the 5C Nano: done 2026-11-14, with the unplugged listing and an `ssh` login; `ykman sd info` and `ykman piv info` read the same before and after. |
| 4 | Take Ownership on a spare: done 2026-11-14 on YubiKey 5C 27434766, from factory state, with a verified `ssh-keygen -Y sign` signature; Forget and Erase returned `ykman`'s output to the baseline. The dimmed "Owned · Not plugged in" card was confirmed later that day. Starting from a YubiKey with a key and credentials nobody held, after forgetting it unplugged, was also run: ownership was retaken and Forget and Erase returned it to the baseline. |
| 5 | Done 2026-11-14 on YubiKey 5C 27434766 with real fingerprint changes: needs recovery, Recover, Turn Off, ownership lost, and Forget and Erase back to the baseline. A second run confirmed the same key fingerprint before and after Recover, a paired YubiKey becoming not paired, and the prompt offering Touch ID or Use Password…; Recover succeeded with the Mac's password. |
| 6 | Done 2026-11-22 on a 5.7.4 YubiKey 5 Nano (33924476): pairing over SCP11b, the key shown as certified by Yubico, a verified `ssh-keygen -Y sign` signature through the agent, Disconnect, and `ykman` reading the same before and after; then `ykman sd reset` on it while paired, which Cayk reported on Connect without spending a PIN retry, and Forget and Pair, which pinned the new, still certified key. Done 2026-11-14 on the 5.7.1 YubiKey 5C Nano: pairing finds no certificate and carries on without a channel, an older pairing still works, and `ykman` reads the same before and after. |

## Open points

1. **Firmware 5.7.2 and 5.7.3** have SCP11b but no Yubico-signed
   certificate. Proposed: pin the key on first use and show the channel
   as "SCP11b, not verified by Yubico".
2. **Retry counts.** Owned YubiKeys keep the default three PIN and three
   PUK attempts. Cayk only ever sends its own stored values, so raising
   them buys little.
3. **Upgrading without forgetting first** leaves the old build's SCP03
   set and rotated management key on the YubiKey and in the keychain.
   Pairing still works and Take Ownership erases both, so the plan adds
   no cleanup code; say so if it should.
