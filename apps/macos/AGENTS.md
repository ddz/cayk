# Cayk for macOS

Touch ID for YubiKey PIV keys in SSH. A YubiKey is paired once with its
PIN, or erased and owned by Cayk, then Touch ID replaces the PIN on each
use. `caykd` is the only process that talks to YubiKeys. The menu bar
app and a PKCS#11 module for Apple's OpenSSH reach it over XPC, and it
serves the SSH agent protocol on a socket launchd creates.

## Rules

- Never read, enter, log or ask for the user's PIV PIN or an
  administrator's password. The user types these into Cayk or the system
  dialog.
- Treat the PIN retry counter as scarce. Test new VERIFY or PIN prompt
  code on a spare YubiKey, never the user's real key. The same goes for
  anything that changes a YubiKey: reset, PIN or PUK changes, key
  generation.
- Do not restore the system PIN prompt or try a stored PIN at one
  remaining retry (see Invariants).
- Do not re-sandbox the host app without replacing the install path (see
  Invariants).
- Cayk changes a YubiKey in two files only, and an owned or
  about-to-be-owned YubiKey only. `Ownership.swift` takes ownership and
  forgets an owned YubiKey, each of which resets its PIV applet and its
  Security Domain. `KeyManagement.swift` generates, replaces and deletes
  keys on an owned YubiKey. Add no other write: pairing, connecting,
  signing, key settings and forgetting a paired YubiKey are read-only,
  and a paired YubiKey is never written to. A Security Domain reset
  regenerates the SCP11b key, which other hosts may rely on.
- Never erase a YubiKey to check a change: not from the app, not from
  code, not with ykman, and not with `cayk ca init` or `nix run
  ../..#init`, which erases the PIV application. A run on hardware that
  takes ownership, forgets an owned YubiKey, or generates, replaces or
  deletes a key needs a spare the user names for it.
- Ask before killing system daemons. Killing `pivtoken` has made things
  worse here.
- Ask before running `sudo` commands. The development account may not be
  an administrator, so the user may have to run them from an
  administrator account.
- Do not run the app, register `caykd` or exercise a real key to check a
  change that tests cover.

## Commands

Run everything from this directory inside the flake's shell, which
selects `/Applications/Xcode-beta.app`. `xcode-select` may point at the
Command Line Tools, so `xcodebuild` outside the shell can fail.

```bash
nix develop ../..#macos
```

For a single command, use `nix develop ../..#macos --command <command>`.

The shell also has `ykman`, for reading a YubiKey's state before and
after a test on hardware. It cannot reach a YubiKey that is connected,
since `caykd` holds it.

Build:

```bash
xcodebuild -project Cayk.xcodeproj -scheme Cayk -configuration Debug -derivedDataPath build build
```

Test:

```bash
swift test --package-path Packages/CaykKit
```

```bash
swift test --package-path Packages/CaykPKCS11Core
```

```bash
swift test --package-path Packages/CaykXPC
```

```bash
swift test --package-path Packages/CaykAgent
```

`CaykKit` tests drive the real `PIVSession` and `SecurityDomainSession`
against a fake card, so pairing, connecting and signing run through
YubiKit, and assert that pairing leaves the card as it was. The fake's
Security Domain speaks SCP03 (`FakeSecurityDomain.swift`) and resets
itself once its keys are blocked, as a YubiKey's does, so taking
ownership, using an owned YubiKey over its channel and erasing it all
run through the real handshake and secure messaging. `CaykPKCS11Core`
tests drive the C function table with software keys. `CaykXPC` tests
check the wire format and the code signing requirements against the
system's OpenSSH binaries. `CaykAgent` tests drive the agent with
software keys, and serve a socket to the system's `ssh-add`, which
lists, signs, locks, adds the provider with destination constraints and
certificates `ssh-keygen` signed, all through an askpass script. Session
bindings are tested with keys the tests sign with, since they need no
server. None covers entitlements, XPC, the keychain, Touch ID, App
Attest or launchd's socket, so changes there need a manual run on
hardware.

Install, only after a successful build:

```bash
ditto build/Build/Products/Debug/Cayk.app ~/Applications/Cayk.app
```

Cayk registers `caykd` with `SMAppService` every time it starts, which
also submits a changed launchd property list, and launchd starts `caykd`
when a client connects to its XPC services or the agent socket. Quit
Cayk before installing over it, or quit and reopen it afterwards:
replacing the bundle under a running app invalidates its code signature,
`caykd` then refuses it, and the menu says it can't reach the background
service. A running `caykd` keeps its old binary after a reinstall, so
restart it:

```bash
launchctl kickstart -k gui/$(id -u)/org.theta44.cayk.daemon
```

Check that launchd knows the job and which binary it runs:

```bash
launchctl print gui/$(id -u)/org.theta44.cayk.daemon
```

## Layout

| Path | Role |
| --- | --- |
| `Cayk/` | Menu bar app. Registers `caykd`, shows a row per YubiKey and pairs them through it, shows the touch prompt (`TouchModel`, `TouchPromptView`), shows and manages a YubiKey's keys (`KeysView`, `KeyDialogs`), installs the PKCS#11 module. `design/index.html` shows every view as built. |
| `design/` | Mockups of every view as SVG, rendered from `design/current/views.py` by `design/tools/mockup.py`, and `design/index.html`, which shows them. Proposed iterations go in `design/proposals/`; see `design/README.md`. |
| `CaykDaemon/` | `caykd.app`, in `Contents/Library/LoginItems`. XPC listeners and the agent socket; the only target that links YubiKit. `AgentSupport.swift` adapts `KeyService` to the agent. `AppAttest.swift` vouches for a certificate request with App Attest. |
| `LaunchAgents/` | `caykd`'s launchd property list, copied to `Contents/Library/LaunchAgents`. |
| `CaykPKCS11/`, `Packages/CaykPKCS11Core/` | PKCS#11 module, `cayk-pkcs11.dylib`, in `Contents/MacOS`. An XPC client of `caykd`. |
| `Packages/CaykKit/` | `CaykKit`: key service, PIN vault, relationship records, pairing, Security Domain key pinning, ownership, key management, secure channel key store and provisioning, PUK store, attestation, connect logic. `CaykInstall`: dylib installer. |
| `Packages/CaykXPC/` | XPC protocols, wire types, including who asked for a signature that waits for a touch, slot names and default rules (`PIVSlots`), key settings and the SSH encoding of a public key (`Keys.swift`), a certificate request's files and the zip archive of them, code signing requirements and the client. No YubiKit. |
| `Packages/CaykAgent/` | The SSH agent protocol (RFC 9987) and its socket server, over an `AgentBackend`. Foundation, CryptoKit and Security only, plus `CCodeSigning`, a header that declares the kernel's `csops` calls. |
| `Cayk.xcconfig` | Signing and build settings shared by every target, including Enhanced Security. |
| `Cayk.xcodeproj/project.xcworkspace/xcshareddata/WorkspaceSettings.xcsettings` | Makes the Swift packages build arm64e, which no xcconfig can. |
| `Cayk.xcodeproj/project.pbxproj` | Hand-written. Edit it precisely and rebuild; do not rewrite it with broad regexes. |

Each target folder holds its own `Info.plist` and entitlements. Folders
are synchronized groups, so a new file joins its target automatically.
`Info.plist` is excluded from membership so it is not copied as a
resource.

## Machine prerequisites

- Xcode 27 and macOS 27 or later.
- Signing is manual and uses the wildcard profile named in
  `Cayk.xcconfig`, covering `org.theta44.*` on provisioned devices only.
  It must be at `~/Library/Developer/Xcode/UserData/Provisioning
  Profiles/<UUID>.provisionprofile`. `keychain-access-groups` is a
  restricted entitlement, so a build without the profile is killed at
  launch.
- Apple's PIV driver must be off, for every user of the Mac. Otherwise
  it publishes the same keys with the system PIN prompt and competes
  with `caykd` for the card. The user runs this, and the `delete` form
  below it restores the driver:

  ```bash
  sudo defaults write /Library/Preferences/com.apple.security.smartcard DisabledTokens -array com.apple.CryptoTokenKit.pivtoken
  ```

  ```bash
  sudo defaults delete /Library/Preferences/com.apple.security.smartcard DisabledTokens
  ```

  The value is the driver's bundle identifier. A
  `com.apple.pivtoken:<id>` entry names one card's token and leaves the
  driver running for every other YubiKey. The change takes effect only
  after a restart of the Mac: on 2026-11-22 neither replugging the
  YubiKey nor logging out stopped the running `pivtoken` and the user's
  `ctkd`, which outlive a logout, from publishing its key. To check,
  `security list-smartcards` lists no `com.apple.pivtoken` token with a
  YubiKey plugged in.

- Pairing is a user step: open Cayk from the menu bar, click **Manage…**
  on the YubiKey, then **Pair…**, enter the PIN and confirm with Touch
  ID. The menu says forget where the code says unpair. If macOS asks,
  the user allows Cayk in System Settings > General > Login Items.

## Invariants

- **Card access.** Only `caykd` talks to YubiKeys, through YubiKit's
  `USBSmartCardConnection`. `KeyService` runs one operation at a time:
  YubiKit allows one connection per YubiKey, and an operation holds its
  card session while it waits for Touch ID. Do not add YubiKit to the
  app or the PKCS#11 module.
- **Read-only pairing.** Pairing writes nothing to the YubiKey. It
  attests it, verifies the PIN the user typed, stores the PIN under
  Touch ID and writes a relationship record. It does not touch the
  Security Domain or the management key, so a YubiKey whose Security
  Domain another tool holds pairs like any other, and any number of Macs
  can pair the same YubiKey. Forgetting deletes the stored PIN and the
  record, with the YubiKey plugged in or not.
- **Paired sessions.** Pairing reads the certificates the Security
  Domain holds for its SCP11b key (KID 0x13, KVN 0x01), which is a read,
  and pins that key in the record (`SecurityDomainKey`,
  `YubicoSecurityDomainKeyReader`). The PIN is then verified, and every
  later session runs, over an SCP11b channel agreed with the pinned key
  (YubiKit's `SCP11KeyParams`), so the PIN, digests and signatures cross
  USB encrypted and only the device holding that key can complete the
  handshake. The key is the last certificate's. It is marked verified
  when that certificate chains through the ones before it to one of
  Yubico's three Security Domain authorities, pinned in
  `YubicoSecurityDomainCAs.swift`, which reads them from the
  repository's `certs/`; those, not the root, are the anchors, since the
  root also signs the PIV, FIDO and OpenPGP authorities. YubiKit, ykman
  and yubico-piv-tool do not check the chain. A key whose certificate
  does not chain is still pinned, and shown as not certified by Yubico.
  A paired YubiKey that does not complete the handshake with its pinned
  key is reported (`securityDomainKeyChanged`), never used in the clear
  and never sent its PIN: a Security Domain reset makes a new key, and
  forgetting and pairing again pins it. A YubiKey that shows no
  certificate for the key, as firmware before 5.7.2 does not, pairs
  without a channel, and its PIN crosses USB unencrypted when it is
  paired and each time it connects; the Pair sheet and the Manage window
  say so, with the firmware version. One paired before keys were pinned
  stays without a channel until it is paired again. Checked on a YubiKey
  5 Nano (serial 33924476, firmware 5.7.4) on 2026-11-22: its Security
  Domain shows two certificates for the key, `YubiKey SD Attestation`
  and `YubiKey SD Attestation 13:01`; the Pair sheet had no firmware
  note and pairing succeeded; the Manage window's Secure channel row
  read "SCP11b", so the real bundle chains to a pinned authority;
  `ssh-keygen -Y sign` through the agent made a signature that verified,
  after one attempt failed as a missed touch; Disconnect worked; and
  `ykman sd info` and `ykman piv info` read the same before pairing and
  after, with PIN and PUK retries at 3 of 3. Then, with the user naming
  this YubiKey for it, `ykman sd reset` was run on it while paired: the
  agent stopped listing its key, Connect was refused with the pinned-key
  message, PIN and PUK retries stayed at 3 of 3, and `ykman piv info`
  read the same; Forget and Pair pinned the new key, which the Secure
  channel row again showed as "SCP11b", so a reset key still comes with
  a certificate that chains to Yubico, and the agent listed the 9A key
  again. `ykman sd info` reads the same before and after a reset, so it
  cannot show that one happened. Until Connect was clicked the card
  still read "Paired · Not connected", with no warning, which the check
  on each look (see Nothing cached) was added for afterwards. Not
  checked: an `ssh` sign-in to a server, whether Touch ID is asked
  before the refusal, and firmware 5.7.2 and 5.7.3. The path without a
  channel was checked on the YubiKey 5C Nano (serial 32128117, firmware
  5.7.1) on 2026-11-14: a pairing from before keys were pinned still
  works; forgetting and pairing again finds no certificate and pairs
  without a channel, with the firmware note in the Pair sheet and the
  Manage window; and `ykman sd info` and `ykman piv info` read the same
  before and after. The tests run the real YubiKit handshake against a
  fake card written from YubiKit's own code, and the chain check against
  a chain made with openssl.
- **Ownership.** `Ownership.take` erases a YubiKey and sets it up so
  that everything on its PIV applet and Security Domain is Cayk's. In
  order: Touch ID is checked; the PIV applet is reset; the Security
  Domain is reset, which restores the factory key set (KVN 0xFF, the
  public test keys); `ChannelProvisioner` adds a random AES-128 set at
  KVN 0x01, which displaces the factory one; then, over that channel,
  `PIVSetup` sets a random 8-character PIN and PUK and a random
  management key, and generates the SSH key in slot 9A (P-256, PIN once,
  touch cached); the YubiKey is attested over the channel; the PIN is
  read back with Touch ID; and the record is written last. Each secret
  is stored before the YubiKey takes it. Nobody is shown any of them, so
  an owned YubiKey's PIV keys work only through Cayk on this Mac. The
  new set crosses USB wrapped under the factory key-encryption key, so
  the bus is trusted for that one step. A failure after the erase
  deletes everything stored and leaves the YubiKey partly set up; taking
  ownership again is the repair, since it begins by erasing. Neither
  reset needs a credential. Checked on a spare YubiKey 5C (serial
  27434766, firmware 5.7.1) on 2026-11-14: from factory state, taking
  ownership left an imported key set at KVN 0x01, no default PIN, PUK or
  management key, and a P-256 key in 9A (`ykman sd info`, `ykman piv
  info`); `ssh-keygen -Y sign` through the agent made a signature that
  verified; and Forget and Erase returned `ykman`'s output to exactly
  what it was before. The same day, with the phase 6 build, the owned
  spare was unplugged and stayed listed, dimmed, as "Owned · Not plugged
  in" with Manage… alone. It was then forgotten while unplugged, which
  left it with a key set, PIN, PUK and management key nobody held;
  taking ownership of it again erased and set it up, and Forget and
  Erase returned it to `ykman`'s factory output.
- **Owned sessions.** Every session on an owned YubiKey runs over its
  SCP03 channel (YubiKit's `scpKeyParams`), so the PIN, digests and
  signatures cross USB encrypted and MACed, and the card cryptogram in
  each handshake proves the owned YubiKey is answering. Only its serial
  number is read in the clear, to find the key set. An owned YubiKey
  whose handshake fails is reported (`channelKeySetMissing` after its
  Security Domain was reset elsewhere, `channelKeySetRejected` for a set
  under other keys), never retried in the clear, and never sent its PIN;
  **Erase and Take Ownership…** repairs it. The key set
  (`KeychainChannelKeyStore`) and the management key
  (`KeychainManagementKeyStore`) are in the Data Protection keychain
  without Touch ID. One Mac per owned YubiKey.
- **Forgetting an owned YubiKey** erases it: both resets, then
  everything stored is deleted. The app asks for the erase explicitly,
  and `caykd` refuses it with `noYubiKey` when the YubiKey is not
  plugged in, deleting nothing. Forgetting it unplugged is a separate
  confirmation that deletes the secrets and leaves the YubiKey unusable
  until someone erases it. A paired YubiKey is never erased, whatever
  the request says.
- **Recovery.** Taking ownership asks whether to keep recovery. With it,
  the PUK is stored by `KeychainPUKStore` under Touch ID or the Mac's
  password (`.userPresence`), not tied to the enrolled fingerprints, so
  it survives the change that destroys the stored PIN. Without it, the
  PUK is set on the YubiKey and kept nowhere. An owned YubiKey whose
  stored PIN is gone is `needsRecovery` when the PUK is kept and
  `ownershipLost` when it is not; neither connects, and nothing is sent
  to the YubiKey to find that out. **Recover…** reads the PUK, sets a
  new random PIN with it over the channel (`Ownership.recover`), and
  stores the PIN after the YubiKey takes it, so a failure to store
  leaves the YubiKey recoverable. The stored PUK follows the stored
  PIN's rules: it is never tried at one remaining attempt, and one the
  YubiKey rejects is deleted after that single attempt. **Turn Off…**
  deletes the PUK, with the YubiKey plugged in or not, and nothing short
  of erasing the YubiKey turns recovery back on. Ownership lost is
  repaired only by **Erase and Take Ownership…** or **Forget and
  Erase…**. Checked on the spare YubiKey 5C (serial 27434766) on
  2026-11-14 with real changes of fingerprints: needs recovery, Recover
  with the system prompt from sandboxed `caykd`, the key offered again,
  Turn Off, ownership lost after a second change, and Forget and Erase
  back to `ykman`'s factory output. A second run the same day showed the
  same key fingerprint from `ssh-add -l` before the change and after
  Recover, a paired YubiKey returning to Other YubiKeys as not paired,
  and the prompt: "Cayk is trying to set a new PIN on your YubiKey.
  Touch ID or enter your password to continue with Cayk.", with a Use
  Password… button. The Mac's password was used there, not Touch ID, and
  Recover succeeded.
- **Connected and disconnected.** A YubiKey is disconnected until a key
  that needs its PIN is used, or its row is clicked in the menu, or
  **Connect** is clicked in its Manage window. Connecting attests it,
  reads the stored PIN with Touch ID and sends VERIFY, then `caykd`
  keeps the connection open: the YubiKey stays verified, and no other
  app can reach it until it disconnects. Slots with a PIN policy of once
  then sign without Touch ID. Slots whose policy is always read the PIN
  and send VERIFY before every use; slots whose policy is never sign
  without connecting. A YubiKey disconnects after
  `DisconnectSettings.disconnectAfterMinutes` without a signature, when
  the Mac sleeps if `disconnectOnSleep` is set, from **Disconnect** in
  the same places, and before pairing or unpairing. Unplugging it
  forgets it. Disconnecting opens a `ManagementSession`, whose SELECT
  makes the YubiKey forget the PIN, then closes the connection. Every
  other connection is closed the same way, so a YubiKey `caykd` is not
  holding is never left verified. The tests' fake card models this, and
  it was checked on a YubiKey 5 (serial 32128117) on 2026-11-04: after
  disconnecting, signing with 9A returned `6D00` (Management still
  selected) without a SELECT, and `6982` (PIN not verified) after
  selecting PIV.
- **Relationship records.** `KeychainRelationshipStore` keeps one record
  per paired or owned YubiKey, with its kind and product name, in the
  Data Protection keychain without Touch ID. A YubiKey is paired when it
  has a paired record and a stored PIN, and owned when it has an owned
  record, which outlives the stored PIN. The record lets the menu list a
  YubiKey that is not plugged in, under My YubiKeys, where it can still
  be forgotten. A paired record whose stored PIN is gone, as after a
  change of fingerprints, is deleted on sight, and a stored PIN with no
  record is not a pairing. If the record cannot be saved, pairing or
  taking ownership fails and what was stored is deleted again. The tests
  cover this with an in-memory store. The keychain store was checked on
  a YubiKey 5C Nano (serial 32128117) on 2026-11-14: pairing in the
  clear, connecting, an `ssh` login with the key, the card listed while
  unplugged, and forgetting. `ykman sd info` and `ykman piv info` read
  the same before and after a pair, connect and forget.
- **Slot defaults.** A key Cayk generates gets the policies of its slot
  (`PIV.Slot.generationPolicy` in `SlotDefaults.swift`): 9A PIN once and
  touch cached, 9C PIN always and touch always, 9D PIN once and touch
  cached, 9E neither, and a retired slot as 9D. A YubiKey fixes them
  when the key is generated, so one generated earlier keeps what it has:
  an owned YubiKey from before 2026-11-14 has touch always in 9A until
  it is erased and owned again, or its key is replaced. The table is
  `PIVSlots.defaultPolicies` in `CaykXPC`, so the app shows the same
  rules it asks for. 9A is generated when taking ownership; the Keys
  window generates in any empty slot, where the rules can be changed
  before the YubiKey fixes them. A key's SSH comment names its slot and
  number, as `Authentication 9A (YubiKey 32128117)`, unless the user
  gave it another; a retired slot's name is its number already, `PIV
  Slot 82`. Slot numbers are written in upper case, as the NIST PIV
  standards write them.
- **Key settings.** For each key of a paired or owned YubiKey this Mac
  keeps whether SSH is offered it and its SSH comment (`KeySettings`, in
  the relationship record, by slot). Neither reaches the YubiKey, so
  they apply to a paired YubiKey too, and each Mac has its own. A key
  that is not offered is left out of the agent and the PKCS#11 module
  alike and does not sign, connected or not; the settings are read at
  each use, so a change takes effect at once. A comment is trimmed,
  stripped of control characters and cut to 100 characters, and the
  default is kept by keeping nothing. Taking ownership starts them
  afresh, replacing a key keeps its slot's, and deleting a key deletes
  them. The tests cover this with an in-memory store.
- **Key management.** `KeyManagement` generates, replaces and deletes
  keys on an owned YubiKey, from the Keys window (**Manage Keys…** in
  the Manage window). `caykd` refuses it for any other YubiKey before
  Touch ID is asked (`notOwned`), and for an owned one whose stored PIN
  is lost. In order: the YubiKey is disconnected, since the write needs
  a session of its own; Touch ID is asked by reading the stored PIN,
  which is dropped; then, over the SCP03 channel, the management key
  Cayk keeps authenticates and the key is written. What `caykd`
  remembered of the YubiKey is forgotten, so the next status attests it
  anew and the new key shows at once. The YubiKey stays disconnected
  afterwards. Keys are generated on the YubiKey, never imported, so
  every one can be attested: P-256, P-384 and RSA 2048, and RSA 3072 and
  4096 on firmware 5.7. Ed25519 is not generated until SSH can be
  offered it. A slot that holds a key is refused (`slotOccupied`) unless
  the request replaces it, which the app asks only from **Replace…**
  after its own confirmation; replacing makes a key of the same type
  with the same rules. Deleting needs firmware 5.7
  (`unsupportedByFirmware` below it) and is refused for the last
  generated key (`lastGeneratedKey`), since a YubiKey with none has
  nothing to attest and would read as unverified. Replacing and deleting
  also delete the slot's certificate, if it has one. A management key
  the YubiKey rejects means the applet was set up elsewhere since
  ownership was taken, and nothing is written. The tests run all of it
  through YubiKit against the fake card. Checked on the owned spare
  YubiKey 5C (serial 27434766, firmware 5.7.1) on 2026-11-15, from the
  Keys window, with `ykman piv info` and `ssh-add -l` read between
  steps: a P-256 key generated in 9C took that slot's rules, was
  attested and offered at once, and signed through the agent with
  `ssh-keygen -Y sign` after Touch ID and a touch, with the public key
  file the window saved; deleting it left 9A alone and `ykman`'s output
  as it was before; and replacing the 9A key gave a new fingerprint
  under the same comment and rules, which signed. PIN and PUK retries
  stayed at 3 of 3 throughout. Not checked on hardware: a canceled Touch
  ID, rules changed in the Generate sheet, P-384 and RSA, a retired
  slot, Save Request and what its archive holds, Copy Public Key, and
  turning a key's offer off or changing its comment.
- **Exporting.** The Keys window copies or saves a key's public key as
  an `authorized_keys` line, encoded in `CaykXPC` and checked in its
  tests against lines `ssh-keygen` printed. The status sent to the app
  carries each key's type and public key, read from slot metadata when
  the YubiKey is attested.
- **Certificate requests.** **Save Request…** in the Keys window saves
  what an SSH certificate authority needs to certify a key, as a zip
  archive of three files: the `.pub` file `ssh-keygen -s` signs; the
  slot's attestation certificate and the certificate in slot F9 that
  signed it, as PEM; and an App Attest file with `caykd`'s key
  identifier, Apple's attestation of that key and an assertion whose
  client data hash is the SHA-256 of the PEM file as written.
  `docs/user-certificate-request.md` is the format and how a CA verifies
  it; change the two together. `caykd` makes all three from one
  attestation (`KeyService.attestedKey`, then `AppAttestor` in
  `CaykDaemon/AppAttest.swift`), because a YubiKey signs a new
  attestation certificate each time it is asked and the assertion fits
  only the one it was made over. The app only zips them
  (`CertificateRequest.archive`, with `ZipArchive`, which stores the
  files uncompressed). Reading the attestation is a read, allowed for a
  paired YubiKey, and a connected YubiKey stays connected; an imported
  key has no request, nor has a key SSH has no encoding for. `caykd` has
  one App Attest key, made and attested by Apple's servers on the first
  request and kept, by identifier and attestation, in its defaults;
  later requests need no network. A key the system calls invalid is
  replaced once. App Attest ran from a sandboxed launchd agent signed
  with the wildcard development profile, with no entitlement, in a probe
  on 2026-11-15, and attested in Apple's production environment. Checked
  on the YubiKey 5C Nano (serial 32128117, firmware 5.7.1, slot 9A) on
  2026-11-23: Save Request… saved the archive from the installed build,
  a Python verifier, since replaced by `cayk ca verify`, accepted it
  against the pinned Yubico and Apple roots, and `ssh-keygen -s` signed
  its public key. Apple's certificate for the App Attest key lasts three
  days, so a verifier checks it as of its first day. A second request
  for the same slot on 2026-11-24, after a reinstall, had another
  attestation serial, the same App Attest key and attestation, and
  counter 2 after 1. Both verified again on 2026-11-26, after that
  certificate expired. `ca/`, in Go, is a certificate authority that
  makes the same checks (`nix run ../..#verify`) and has `ssh-keygen`
  sign with a YubiKey's slot 9C (`nix run ../..#sign`); the certificates
  both pin are in the repository's `certs/`, which `certs/README.md`
  describes. Not checked: Developer ID signing, and an invalid key being
  replaced.
- **Only known keys.** `caykd` lists and signs with the keys of paired
  and owned YubiKeys only, read from slot metadata. An unknown YubiKey's
  slots are never read for SSH; the menu's status reads its
  attestations, which need no PIN.
- **PIN storage.** `KeychainPINVault` uses the Data Protection keychain,
  in `caykd`'s access group, with `.biometryCurrentSet` and
  `WhenPasscodeSetThisDeviceOnly`. It is the group the extension used,
  so earlier pairings carry over. Items do not sync or migrate. Changing
  enrolled fingerprints destroys them, which unpairs the key.
- **No PIN prompt.** Cayk never asks for a PIN when a key is used. The
  system prompt was dropped because its VERIFY consumed retries for a
  correct PIN. Without a pairing, or while Touch ID is unavailable (lid
  closed), keys cannot be used.
- **Last retry.** A stored PIN is never tried when one attempt or fewer
  remains.
- **Stale PINs.** A stored PIN the card rejects is deleted at once. That
  ends a pairing, and the user pairs again; an owned YubiKey then needs
  recovery. Otherwise a PIN changed elsewhere would burn a retry on
  every use and lock the key.
- **Nothing cached.** `caykd` never keeps the PIN or a Touch ID result.
  The PIN is read with Touch ID only to connect a YubiKey, or for each
  use of a slot whose policy is always. The YubiKey itself holds the
  verification while `caykd` holds it connected. The only thing kept is
  each plugged-in YubiKey's attested status, from connecting, pairing or
  the menu's first look, until it is unplugged: the menu shows it
  instead of attesting the YubiKey on every open. A remembered YubiKey
  that has a channel is asked to open it on each look, one handshake
  with no PIN, so a Security Domain reset elsewhere while it stays
  plugged in shows on its row in the menu at once rather than when it is
  connected; one that no longer opens it is forgotten and read again,
  which reports why. The tests cover this for a paired and an owned
  YubiKey, and the paired case was seen on the YubiKey 5 Nano
  (serial 33924476) on 2026-11-22: after a second `ykman sd reset` the
  card read "Paired · Can't be verified" with the warning, and no
  Connect. The look takes `caykd` about 0.4 seconds per such YubiKey, so
  the app does not disable the menu while it reads them: the cards from
  the last look stay up until the new ones arrive, only an action the
  user asked for disables the controls (`PairingModel.isWorking`), and a
  refresh an action overtook shows nothing. Seen on the same YubiKey
  that day in both states: with its Security Domain reset, where every
  look reads it again, and after Forget and Pair, where each look is one
  handshake; the menu's buttons stayed active on opening in each, and
  after the second pairing the agent listed its 9A key again with PIN
  and PUK retries at 3 of 3. Pairing is read from the vault each time, a
  failed attestation is read again, and connecting attests again before
  the PIN is sent, whatever is remembered. A key generated elsewhere
  while plugged in shows up after a replug; one Cayk generates or
  deletes shows at once, since that forgets what was remembered.
- **XPC.** `caykd` vends two Mach services.
  `org.theta44.cayk.daemon.app` accepts only the app
  (`org.theta44.cayk`, signed by `caykd`'s team) and serves pairing.
  `org.theta44.cayk.daemon.ssh` accepts only Apple's `ssh-apple-pkcs11`,
  `ssh-keygen` and `ssh-pkcs11-helper` and serves listing and signing.
  `ssh` itself is not on the list, since it never loads the module.
  Clients in turn require `caykd` to be signed by their own team.
  Requirements are set on each connection, because
  `setConnectionCodeSigningRequirement` on a listener has crashed here
  before. Every message opens a new connection, so long-lived clients
  survive a daemon restart.
- **SSH agent.** `caykd` serves the agent protocol on the socket launchd
  creates from the `Sockets` entry of its property list, with the path
  in the launchd environment variable `CAYK_AUTH_SOCK`, as Apple's own
  `ssh-agent` is set up. launchd starts `caykd` for the first
  connection, so the socket outlives the daemon. Any process of the same
  user may connect; other users are refused. The keys of paired,
  plugged-in YubiKeys are listed without `ssh-add`, and private keys are
  never accepted. `ssh-add -s cayk` (or any path to the module) attaches
  constraints to every key: `-c` asks Touch ID before each signature,
  `-t` forgets the keys after a lifetime. `ssh-add -e cayk` and `ssh-add
  -D` hide the keys until the provider is added again or `caykd`
  restarts. `ssh-add -x` locks the agent and disconnects every YubiKey.
  Signatures use `rsa-sha2-256` or `-512`; plain `ssh-rsa` is refused.
  The PIN `ssh-add -s` always sends is dropped unread. The agent hashes
  the message and asks `KeyService` to sign the digest, the same path as
  the PKCS#11 module. The Touch ID prompt names the requester: the peer
  process's executable path and code signature, read from the socket's
  audit token (`AgentPeer`), as `/usr/bin/ssh, signed by Apple as
  com.apple.ssh`, an ad hoc identifier, or unsigned; then the user and
  host for a destination-constrained key, and whether the connection was
  bound for forwarding.
- **Touch prompt.** While a slot whose touch policy is always or cached
  holds a signature until the YubiKey is touched, `KeyService` reports
  it to `TouchMonitor`, with who asked (`SigningContext`): the requester
  and each parent up to launchd, with path and code signature, and for
  an SSH sign-in the user, the key's fingerprint and the host key's. The
  requester comes from the socket's audit token; its ancestors come from
  parent process IDs read when it asks (`AgentPeer.ancestors`), so they
  are as found, not proven, and the details say so. The PKCS#11 module's
  caller is described by the process ID of its XPC connection. Each
  process is described by the Security framework, which opens its
  executable for the certificate chain. `caykd`'s sandbox denies that
  for `/usr/libexec`, where `ssh-apple-pkcs11` and `ssh-pkcs11-helper`
  are, and for Homebrew, Nix and most of the home folder, so a process
  Security cannot describe is described by the kernel instead
  (`KernelCodeSignature`): `proc_pidpath` for the path, and `csops` for
  the signing identifier, the team and the kind of signature the system
  found when it let the program run, by audit token where there is one.
  `csops` is in no SDK header, so `CCodeSigning` declares it. The kernel
  has no certificate, so such a signer reads as `Developer ID team
  ABCDE12345`, not by name, and a team is believed only for a kind the
  system checked a certificate for; anything else with a valid signature
  is ad hoc. A process that has exited has no path and reads as not
  identified, which is not the same as not signed. A cached slot's wait
  is reported after 300 ms, and not at all if it has signed by then.
  `caykd` draws nothing. The app asks `touchState(after:)`, which
  answers when the state changes or after 50 seconds, and asks again, so
  nothing shows unless the app is running. It then says so three ways:
  on the YubiKey's card in the menu, always; in a panel above every
  window that never becomes key (on unless Settings turns it off); and
  in a notification (off unless turned on), withdrawn when the wait
  ends. Those two settings are the app's, in its defaults. The touch is
  the approval, so there is no button for it. The prompt says what a
  touch approves from the slot's own policy
  (`PendingTouch.cachesTouch`): one signature, or with a cached policy
  any signature asked of the key in the next 15 seconds, by any program.
  **Cancel** (`cancelTouch`) refuses the requester at once with
  `canceledByUser`, but does not reach the YubiKey: it holds the request
  until it is touched or gives up, later operations queue behind it, and
  a signature made by a late touch is discarded inside `caykd`. Ending
  the card session instead was not tried. A YubiKey gives up waiting
  after about 15 seconds and answers `6982`, the status for a PIN that
  is not verified. One that arrives after the slot has waited 5 seconds
  or more is a missed touch (`touchNotGiven`): the signature fails, and
  the YubiKey stays connected and is not asked for Touch ID again. One
  that arrives at once still means a forgotten PIN, and connects again.
  The panel is borderless, since a hidden title bar still adds its
  height to a window sized by its content, and sits under the middle of
  the menu bar, because notifications and Cayk's menu appear at the
  right. Details… on the card closes the menu. `caykd` reports why the
  last signature failed in `TouchState`, and the app appends it to
  `~/Library/Caches/org.theta44.cayk/signing-failures.log`, since the
  agent tells its client only that it was refused and neither the system
  log nor `caykd`'s container can be read from this account. The tests
  cover the monitor, the wait, Cancel and a missed touch against the
  fake card, and the process tree against a child process. Checked on
  the YubiKey 5C Nano (serial 32128117, slot 9A: PIN once, touch always)
  on 2026-11-14 with `ssh-keygen -Y sign` through the agent: the panel
  with its details and a process tree up to launchd, read by sandboxed
  `caykd`; the card and the menu bar icon; Cancel, after which `ssh-add
  -l` waited 11 seconds for the YubiKey to stop blinking; a missed touch
  at 14 seconds, leaving it connected with no Touch ID prompt; and the
  notification, which was withdrawn after the signature and opened the
  details when clicked. macOS asks for notification permission with a
  notification of its own, which is easy to miss; Settings says so until
  it is answered. The panel's place under the middle of the menu bar was
  seen the same day. A cached slot was timed on the owned spare YubiKey
  5C (serial 27434766, slot 9A: PIN once, touch cached): a signature
  that needed a touch took 3 to 4 seconds, two more straight after
  signed in 0.3 seconds each with no touch and no panel, and one 17
  seconds later needed a touch again. On 2026-11-16 the PKCS#11 path,
  `ssh -I` on the YubiKey 5C Nano, showed the panel and the process tree
  but its requester as not identified, which is what the kernel's
  description fixes: with it the panel named
  `/usr/libexec/ssh-apple-pkcs11`, signed by Apple as
  `com.apple.ssh-apple-pkcs11`, under Ghostty, `login` and `zsh`. The
  same code in a sandboxed probe named an ad hoc signed copy of `sleep`
  and `caykd` by its development team, which the panel has not shown.
  Not checked: an unsigned requester, and an SSH sign-in's user and
  server key.
- **Agent extensions.** The OpenSSH extensions in PROTOCOL.agent follow
  `ssh-agent.c` rule for rule. `session-bind@openssh.com` records the
  host key and session of each hop `ssh` binds a connection to, after
  verifying the host key's signature; a bind is accepted while locked.
  Keys added with `ssh-add -h` carry destination constraints and are
  listed and sign only where the bindings allow, signing nothing but a
  publickey userauth request for the latest bound session. A CA keyspec
  matches a host certificate signed by it that is valid for the hop's
  hostname. `ssh-add -s cayk cert.pub` grafts certificates onto the keys
  they certify, and `-C` offers only the certificates. A certificate is
  verified when parsed, as `sshkey_froms` verifies it, with `ssh-rsa`
  refused for CA signatures. Bound connections may not add or remove the
  provider. Security-key and post-quantum host keys are not understood,
  so a bind with one fails, which hides constrained keys on that
  connection and nothing else.
- **SSH module.** `ssh-keygen` loads it in-process. `ssh` re-executes
  itself as `/usr/libexec/ssh-apple-pkcs11`, which may load third-party
  libraries, and `ssh-agent` loads it in `ssh-pkcs11-helper`. A caller
  missing from `Daemon.sshIdentifiers` shows up in OpenSSH as
  `C_FindObjectsInit failed: 5`. None of these can read `caykd`'s
  keychain items, so it only asks `caykd` over XPC. The caller check
  proves the process is Apple's OpenSSH, not that the module inside it
  is Cayk's. While a YubiKey is connected, any such caller can sign with
  its PIN-once slots without Touch ID, so the disconnect settings bound
  that window.
- **Enhanced Security.** Every executable is built with Xcode's Enhanced
  Security: `ENABLE_ENHANCED_SECURITY` in `Cayk.xcconfig` gives pointer
  authentication (arm64e), stack zero initialization, typed allocators,
  the hardened libc++ and the security warnings, and the
  `com.apple.security.hardened-process` entitlements in
  `caykd.entitlements` and `Cayk.entitlements` turn on the hardened
  heap, read-only dyld state, platform restrictions and hardware memory
  tagging in soft mode, which only an M5 or later enforces. Swift
  packages do not read the xcconfig: the workspace setting
  `iOSPackagesShouldBuildARM64e`, which despite its name covers macOS,
  makes Xcode build them arm64e as well, so a build that fails to
  resolve a package module for arm64e means that file went missing.
  Packages cannot build the `arm64e.x1` slice, so checked pointer
  arithmetic is not enabled. Debug and Release builds are arm64e only.
  Release links warn that the packages' objects lack `class_ro_t`
  pointer signing, which only the project targets get. Verified on
  2026-11-04: `caykd` runs with all of it, over launchd, XPC, the
  keychain, CryptoTokenKit and the agent socket.
- **Host app is unsandboxed.** The administrator dialog is denied
  instantly, with an "incorrect password" error and no dialog, from a
  sandboxed app and from an unsandboxed XPC service embedded in one.
  `caykd` is sandboxed and both use the hardened runtime. This rules out
  the Mac App Store. Release builds should be Developer ID signed and
  notarized. Debug builds also carry `get-task-allow`.
- **Root install.** `DylibInstaller` copies the dylib into a directory
  only root can reach, verifies its signature against the team ID there,
  then moves it into place.

## Attestation

- Pairing attests each generated key offline against pinned authorities,
  whose certificates are files in the repository's `certs/` that CaykKit
  compiles in through the links in `Sources/CaykKit/Pinned` (see
  `certs/README.md`): the root in `YubicoPIVRoot.swift` (Yubico PIV Root
  CA Serial 263751), which signed the certificate in slot F9 on the
  5.7.1 YubiKeys here, and the three in `YubicoPIVAttestationCAs.swift`
  (Yubico PIV Attestation A 1, B 1 and B2 1), which sign it on firmware
  5.7.4; where between the two the change came was not checked. Those,
  not Yubico Attestation Root 1 above them, are the anchors, as for the
  Security Domain. Checked on a YubiKey 5 Nano (serial 33924476,
  firmware 5.7.4) on 2026-11-22: the menu listed it under Other YubiKeys
  by name, not paired, where before it could not be verified. Pairing it
  was not tried. Its certificates are the tests' fixture. The attested
  serial, public key, and PIN and touch policies must match what the
  YubiKey reports. This runs before VERIFY, so a failure costs no
  retries.
- Attestation has no challenge, so a device that copied a certificate
  could replay it. For a paired YubiKey with a pinned Security Domain
  key, and for an owned one, the attestation runs over the channel,
  whose handshake is a live proof of the device.
- Connecting attests the YubiKey again before its PIN is sent, so a
  device that fails attestation is never sent the PIN. Signing with a
  connected YubiKey does not repeat it.
- Imported keys cannot be attested. Cayk shows them as imported, with
  unconfirmed policies.
- The PIN of a YubiKey paired without a channel crosses USB in the clear
  in every VERIFY, as it does for every other PIV tool. With a pinned
  key it crosses encrypted, from the first VERIFY of pairing on. An
  owned YubiKey's PIN never crosses in the clear: it is set and verified
  over SCP03.

## Supported keys

- RSA, P-256 and P-384 only. Ed25519 and X25519 slots are not offered
  yet: the PKCS#11 module only implements ECDSA and RSA signing.
- A slot needs no certificate. Keys come from slot metadata.
- YubiKey 5.3 or later, with at least one key generated on it.
- A YubiKey chaining to any other authority fails verification and
  cannot be paired.

## SSH

Apple's `ssh-keychain.dylib` is not used, because its PKCS#11 interface
only provides RSA keys. Keys must be paired.

List keys:

```bash
ssh-keygen -D ~/Applications/Cayk.app/Contents/MacOS/cayk-pkcs11.dylib
```

Use with `ssh`, which accepts any provider path. It can also be set as
`PKCS11Provider` in `~/.ssh/config`:

```bash
ssh -I ~/Applications/Cayk.app/Contents/MacOS/cayk-pkcs11.dylib host
```

`ssh-agent` only loads providers from `/usr/lib*/` and
`/usr/local/lib*/` after resolving symlinks, so the macOS agent needs a
real copy. The user installs it with **Install…** or **Update…** in the
Cayk menu, which shows the administrator dialog. Then add it:

```bash
SSH_AUTH_SOCK=$(launchctl getenv SSH_AUTH_SOCK) ssh-add -s /usr/local/lib/cayk-pkcs11.dylib
```

`ssh-add -s` always asks `Enter passphrase for PKCS#11:` before it loads
the module. Press Return: the module's `C_Login` discards whatever is
typed, and Touch ID connects the YubiKey on first use. Never type the
PIV PIN there, since it passes through the agent and its helper.

A privately started agent can allow another path, with no administrator:

```bash
ssh-agent -P "$HOME/Applications/Cayk.app/Contents/MacOS/cayk-pkcs11.dylib"
```

### Agent socket

Shells started after `caykd` was registered inherit `CAYK_AUTH_SOCK`
from launchd; older ones ask launchd. Verified on 2026-11-04: launchd
made the socket under `SMAppService`, started `caykd` on the first
connection, and `ssh-add -l` listed the paired YubiKey's key.

```bash
export SSH_AUTH_SOCK=$(launchctl getenv CAYK_AUTH_SOCK)
```

`IdentityAgent $CAYK_AUTH_SOCK` in `~/.ssh/config` names the same
socket; the path itself changes every login, so it is never written
down. The SSH agent window, under **Settings…** > **Use keys with**,
shows the path and these lines to copy, and the module window does the
same for `PKCS11Provider`. Cayk never writes to `~/.ssh/config` or
anywhere under `~/.ssh`: that file may be generated, a symbolic link or
under version control, and where a line belongs in it is the user's
call, since ssh uses the first value it reads. The config writer that
added and removed marked blocks is gone. With the agent, the PKCS#11
module and `ssh-add -s /usr/local/lib/cayk-pkcs11.dylib` are not needed.

## Troubleshooting

- **`login failed` from `ssh-keygen -D`.** OpenSSH asks for a PIN when a
  provider returns no keys, so this means no keys were found. The module
  never needs a PIN. Check that the YubiKey is plugged in and paired,
  then that `caykd` is registered and allowed in Login Items, with
  `launchctl print` as above. After a reinstall, restart it with
  `launchctl kickstart -k`.
- **Old name in the Touch ID dialog.** `coreauthd` caches the display
  name, and old builds stay registered in Launch Services. Unregister
  old builds with `lsregister -u`. If it persists, ask before quitting
  the user's `coreauthd`.
- **`ssh-add` refused.** `SSH_AUTH_SOCK` may point at another agent,
  such as `gpg-agent`. Name the macOS agent's socket as above.
- **"No longer has the secure channel keys Cayk gave it."** An owned
  YubiKey's Security Domain was reset elsewhere. **Erase and Take
  Ownership…** in its Manage window gives it a new set, along with a new
  PIN and a new SSH key.
- **"Doesn't answer to the Security Domain key Cayk pinned."** A paired
  YubiKey's Security Domain was reset since it was paired, or another
  device has its serial number. Forget it and pair it again, which pins
  the key it has now.
- **`IdentitiesOnly=yes`.** PKCS#11 keys also need `-i` with the public
  key file.
- **`log show` fails with "Could not open local log store".** This
  happens on a non-administrator account. Keep its stderr visible and do
  not read empty output as evidence.
