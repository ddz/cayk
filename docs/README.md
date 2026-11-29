# Cayk

Touch ID for YubiKey SSH keys on macOS.

Cayk is a menu bar app that lets you use the PIV keys on a YubiKey for
SSH without typing the PIN. You pair a YubiKey once, and from then on
Touch ID connects it. The private keys never leave the YubiKey.

Version 0.1 is an early release. Try it on a spare YubiKey first.

## What it does

- **Pair** a YubiKey with its PIN. Cayk stores the PIN in the keychain
  behind Touch ID and writes nothing to the YubiKey, so it keeps working
  everywhere else.
- **Take ownership** of a YubiKey instead. Cayk erases its PIV applet,
  then sets a random PIN, PUK and management key that are never shown.
  The YubiKey's PIV keys then work only through Cayk on that Mac. Cayk
  can generate, replace and delete keys in slots 9A, 9C, 9D and 9E and
  the retired slots, and can keep a recovery secret so the YubiKey
  survives a change of fingerprints.
- **Serve SSH** two ways: as an SSH agent on its own socket, and as a
  PKCS#11 module for Apple's OpenSSH.
- **Show a touch prompt** when a key waits for a touch, naming the
  program that asked and the host it is signing in to.
- **Disconnect** a YubiKey on demand, after a period without use, or
  when the Mac sleeps. The next use asks for Touch ID again.

## Requirements

- macOS 27 on Apple silicon, with Touch ID
- A YubiKey 5 with the PIV applet, on firmware 5.3 or later. Firmware
  5.7 or later is needed to delete keys and to generate RSA 3072 and
  4096 keys.
- RSA, P-256 or P-384 keys. Ed25519 is not supported yet.

## Build and install

There is no signed download yet, so you build Cayk yourself. Cayk uses
the Data Protection keychain, which needs a provisioning profile: set
your own team and profile in [macos/Cayk.xcconfig](macos/Cayk.xcconfig)
first.

```bash
cd macos
```

```bash
xcodebuild -project Cayk.xcodeproj -scheme Cayk -configuration Debug -derivedDataPath build build
```

```bash
ditto build/Build/Products/Debug/Cayk.app ~/Applications/Cayk.app
```

The repository's Nix flake provides a shell with the Xcode selection and
`ykman` that development uses: `nix develop .#macos`.

## Use it with SSH

Open Cayk, plug in a YubiKey and choose **Pair**. Then point `ssh` at
Cayk's agent, in `~/.ssh/config`:

```
Host *
    IdentityAgent $CAYK_AUTH_SOCK
```

For `ssh-add` and other tools that read `SSH_AUTH_SOCK`, add this to
your shell's profile:

```bash
export SSH_AUTH_SOCK=$(launchctl getenv CAYK_AUTH_SOCK)
```

`ssh-add -L` then lists the public keys of every paired YubiKey that is
plugged in. The app shows these lines, and those for the PKCS#11 module,
ready to copy.

## How it works

A background service, `caykd`, is the only process that talks to
YubiKeys. The menu bar app and the PKCS#11 module reach it over XPC, and
it checks the code signature of each caller. launchd starts it when
something first connects. It does not cache the PIN or a Touch ID
result: the YubiKey holds the verification until it is disconnected.

[macos/AGENTS.md](macos/AGENTS.md) describes the design in detail, and
[macos/design](macos/design) has mockups of every view.
