# User certificate requests

A user certificate request is what Cayk hands an SSH certificate
authority (CA) so that it can certify a user's key on a YubiKey: the
certificate it asks for is an SSH user certificate, with which a person
signs in to hosts. It is three files that are made together and can be
checked with no network and without Cayk:

| File | What it is | Who vouches for it |
| --- | --- | --- |
| `yubikey-<serial>-<slot>.pub` | The SSH public key | Nobody yet: this is what the CA signs |
| `yubikey-<serial>-<slot>-attestation.pem` | The YubiKey's attestation of that key | Yubico |
| `yubikey-<serial>-<slot>-appattest.json` | An App Attest assertion over the attestation file | Apple |

`<serial>` is the YubiKey's serial number in decimal and `<slot>` is the
PIV slot in upper-case hex, as in `yubikey-12345678-9A.pub`.

Together they say: this key was generated on this YubiKey and cannot
leave it, it asks for a PIN and a touch as the attestation states, and a
genuine copy of Cayk on genuine Apple hardware read that attestation
from the YubiKey.

The format has no version field yet. It may change before Cayk 1.0.

A host certificate request is another format. A host makes one with
`cayk host`, for a host key in its TPM, and the certificate it asks for
is an SSH host certificate, by which a host shows who it is. `cayk ca`
signs both. See [Host certificate
requests](host-certificate-request.md).

| | User certificate request | Host certificate request |
| --- | --- | --- |
| Made by | Cayk, on a Mac | `cayk host`, on the host |
| The key is in | A YubiKey's PIV slot | The host's TPM, kept by tpm2-pkcs11 |
| Archive | `yubikey-<serial>-<slot>.zip` | `host-<name>.zip` |
| Vouched for by | Yubico, and Apple for Cayk | The TPM's maker |
| The CA signs with | `cayk ca sign` | `cayk ca sign -h` |
| The certificate comes back | As `-cert.pub`, beside the request | In a reply only that TPM opens |
| Signed again | Refused: a request is single-use | Allowed: that renews the certificate |

## Making one

In Cayk, open a paired or owned YubiKey's **Manage…** window, then its
keys, select a key and click **Save Request…**. Cayk saves
`yubikey-<serial>-<slot>.zip`, which holds the three files at its top
level, stored without compression.

- Only a key generated on the YubiKey has a request. An imported key
  cannot be attested.
- Nothing is written to the YubiKey, and neither Touch ID nor a touch is
  asked for.
- The first request Cayk makes on a Mac needs the internet, because
  Apple attests Cayk's App Attest key once. Later requests need no
  network.
- Every request is different, and its three files only verify together.
  See [Replay](#replay).

## The files

### The public key

One line, as `ssh-keygen` writes a `.pub` file: the key type, the key in
base64, and the comment Cayk keeps for the key. Nothing else is in the
file, so every tool that reads a public key reads it.

```
ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBB… Authentication 9A (YubiKey 12345678)
```

### The YubiKey attestation

Two X.509 certificates in PEM, in this order:

1. The attestation certificate the YubiKey made for the key in the slot.
   Its public key is the key in the slot.
2. The certificate from slot F9, whose key signed the first.

The first certificate carries Yubico's extensions, under
`1.3.6.1.4.1.41482.3`:

| OID | Meaning |
| --- | --- |
| `.3` | Firmware version, three bytes |
| `.7` | Serial number of the YubiKey, an integer |
| `.8` | Two bytes: PIN policy, then touch policy |
| `.9` | Form factor |

A YubiKey makes a new attestation certificate each time it is asked, so
the file differs from one request to the next even for the same key.

### The App Attest file

A JSON object with three string fields, named after the parameters of
Apple's `DCAppAttestService`:

```json
{
  "assertionObject" : "<base64>",
  "attestationObject" : "<base64>",
  "keyId" : "<base64>"
}
```

| Field | Contents |
| --- | --- |
| `keyId` | The identifier of Cayk's App Attest key: the base64 of the SHA-256 of its public key, as `generateKey` returned it |
| `attestationObject` | What `attestKey` returned for that key: Apple's attestation, in CBOR, with its certificate chain |
| `assertionObject` | What `generateAssertion` returned for this request: a signature by that key, in CBOR |

Two client data hashes tie these to the request:

- **The assertion** is over the SHA-256 of the attestation file, byte
  for byte as it is in the archive. So the file must not be re-wrapped,
  re-ordered or given other line endings.
- **The key's attestation** is over the SHA-256 of the ASCII text
  `cayk-appattest-key-v1`. The key is attested once, before any request
  exists, so it is bound to this constant.

The App Attest key belongs to `caykd`, Cayk's background service, which
is the only part of Cayk that talks to a YubiKey. Its App ID is the team
identifier, a dot, and `org.theta44.cayk.daemon`. One Mac has one such
key for all its requests. Cayk makes a new one only if macOS reports the
old one invalid, as it may after a reinstall.

## Verifying a request

A CA should do all of this before it signs. None of it needs a network.

[`cayk ca`](../internal/ca), the certificate authority in this
repository, does steps 1 to 3 for a saved archive, or a folder holding
the three files, and prints what the request attests: the YubiKey's
serial number, the key's PIN and touch policies, and the attestation
certificate's serial number to record against replay. With Nix, on a Mac
or on Linux, from this repository:

```bash
nix run .#verify -- yubikey-12345678-9A.zip
```

That runs `cayk ca verify`. `cayk ca sign` makes the same checks before
it signs. See [Sign](#4-sign).

It accepts `caykd` as this repository builds it, App ID
`TBB7ALYZ7D.org.theta44.cayk.daemon`, in Apple's production environment.
`--app-id` names another build and `--allow-development` accepts a key
from the development environment. It trusts Apple's App Attestation Root
CA and the four Yubico PIV attestation authorities `caykd` pins, all in
[`certs/`](../certs); `--apple-root` and `--yubico-ca` replace them. A
leaf certificate that has expired is reported in a note, not as a
failure.

### 1. The YubiKey attestation

1. Verify that the second certificate in the PEM chains to a Yubico PIV
   attestation authority the CA trusts, and that it signed the first.
   YubiKeys with firmware before 5.7.4 chain straight to Yubico PIV Root
   CA Serial 263751. From 5.7.4 the chain runs through Yubico's PIV
   attestation intermediates to Yubico Attestation Root 1, and the
   intermediates, which Yubico publishes, are not in the file.
2. Check that the first certificate's public key is the key in the
   `.pub` file.
3. Read the serial number and the PIN and touch policies from the
   extensions, and apply the CA's policy to them.

### 2. Apple's attestation of Cayk's key

This is Apple's procedure for an attestation object, with the client
data hash `SHA-256("cayk-appattest-key-v1")`:

1. Decode `attestationObject` as CBOR. Verify that the certificates in
   `attStmt.x5c` chain to Apple's App Attestation Root CA.
2. Compute `nonce = SHA-256(authData || clientDataHash)` and check that
   it equals the value in the leaf certificate's extension
   `1.2.840.113635.100.8.2`.
3. Check that the SHA-256 of the leaf certificate's public key equals
   `keyId`, and that the credential ID in `authData` does too.
4. Check that the first 32 bytes of `authData`, the RP ID hash, are the
   SHA-256 of the App ID of the Cayk build the CA trusts. A CA must pin
   this: anyone can build Cayk under a team of their own, and only the
   App ID tells those builds apart.
5. Check that the counter in `authData` is 0, and that the `aaguid` is
   `appattest` followed by seven zero bytes. `appattestdevelop` marks a
   key from Apple's development environment.

The leaf certificate is short-lived: on the one request checked, it was
valid for three days, starting a day before Apple attested the key. Cayk
attests its key once and reuses it, so most requests arrive after that
certificate has expired. A CA therefore verifies the chain as of the
leaf certificate's own start date, not the time of verification, and
should expect the root and the intermediate to be valid at both.

### 3. Cayk's assertion over the YubiKey attestation

1. Compute `clientDataHash` as the SHA-256 of the attestation file.
2. Decode `assertionObject` as CBOR, which gives `signature` and
   `authenticatorData`.
3. Compute `nonce = SHA-256(authenticatorData || clientDataHash)` and
   verify `signature` over it with the public key from step 2, as ECDSA
   with SHA-256.
4. Check that the RP ID hash in `authenticatorData` is the same App ID
   hash as before.

### 4. Sign

`cayk ca`, in [`internal/ca/`](../internal/ca), does steps 1 to 3 and
then has `ssh-keygen` sign, with the authority's key in PIV slot 9C
(Digital Signature) of a YubiKey:

```bash
nix run .#sign -- -I alice@example.com -n alice -V +52w yubikey-12345678-9A.zip
```

It prints what the request attests, runs `ssh-keygen`, asks on the
terminal for the YubiKey's PIN if the slot wants one, waits for a touch
if the slot wants that, and writes `yubikey-12345678-9A-cert.pub` beside
the request. Cayk's agent takes the certificate with `ssh-add -s cayk
yubikey-12345678-9A-cert.pub`.

The certificate is all `ssh-keygen`'s work. `cayk ca` gives it every
argument as it is, except that a request, which is any argument ending
in `.zip`, is replaced by the public key inside it. So `-I`, `-n`, `-V`,
`-O` and `-h` mean what `ssh-keygen(1)` says, and `cayk ca` adds nothing
to them: with no `-n` the certificate is valid for every user name, and
with no `-V` it never expires. Several requests can be signed in one
run.

`cayk ca` numbers the certificates itself, so it takes no `-z`. A
certificate's serial number is one more than the greatest in the ledger,
and 0 when there is no ledger yet.

`cayk ca` passes `-U`, `-s` and `-z` itself, and refuses them and `-D`.
For as long as `ssh-keygen` runs, `cayk ca` is its SSH agent, on a
socket in a temporary folder, and holds only the authority's key. It
then checks that the certificate was signed by that key, for the
request's key, with the serial number it was to have.

`cayk ca`'s own options are written with two dashes, which `ssh-keygen`
has no options with:

| Option | Meaning |
| --- | --- |
| `--device` | The serial number of the authority's YubiKey, when several are connected, as for `ykman` |
| `--ledger` | The file that records signed requests |
| `--app-id`, `--allow-development`, `--apple-root`, `--yubico-ca` | Which requests are accepted, as for `cayk ca verify` |

`cayk ca` keeps a ledger of the requests it has signed, one JSON object
to a line. By default it is `ca-ledger.jsonl` in the authority's folder,
which is named for the serial number of the authority's YubiKey and is
in the data folder, as in `12345678/ca-ledger.jsonl`. The data folder is
the one the environment variable `CAYK_DATA` names. `nix run .#sign`
sets that to the folder it is run from, unless it is already set, so an
authority's folder is at the top of the checkout when the command is run
there. Without the variable, as when `cayk ca` is run by itself, the
data folder is `cayk` under `XDG_DATA_HOME`, which is `~/.local/share`
when that is not set, and `~/Library/Application Support` on a Mac. It
refuses a request whose attestation certificate's serial number is in
the ledger, which is what makes a request single-use. See
[Replay](#replay). A request is recorded before its certificate is
written beside it, so a certificate that was handed out is always in the
ledger.

Each YubiKey has a ledger of its own because the YubiKey is the ledger's
lock. `cayk ca` reads the ledger only once it holds the authority's
YubiKey, and records what it signed before it lets go, and only one
program can hold a YubiKey at a time. So two runs cannot both find a
request new, or give two certificates the same serial number. Two
consequences:

- A second authority, on another YubiKey, numbers its certificates from
  0 too, and does not know what the first has signed. A request is
  single-use for each authority, not across them.
- `--ledger` names a file whatever the YubiKey, and is only locked this
  way if every run that uses it uses the same YubiKey.

The authority's public key, for `TrustedUserCAKeys` in `sshd_config`,
needs no PIN:

```bash
nix run . -- ca public-key
```

`cayk ca` reaches the YubiKey through PC/SC, which on Linux needs
`pcscd` running. The `ssh-keygen` it runs is the first on the path, and
Nix puts its own OpenSSH there, so that it is the same one on a Mac and
on Linux. On a Mac that runs Cayk, `caykd` holds a YubiKey while it is
connected in Cayk, so the authority's YubiKey must not be. `nix develop`
is a shell for working on it, where `go test ./...` runs its tests.

A CA that verifies some other way signs the public key file as it would
any other, here with a key in a file:

```bash
ssh-keygen -s ca_key -I alice@example.com -n alice -V +52w yubikey-12345678-9A.pub
```

## Setting up an authority

`cayk ca init` makes a YubiKey the authority's:

```bash
nix run .#init
```

It **erases the YubiKey's PIV application**: every PIV key and
certificate on it, and its PIN, PUK and management key. It says so and
goes on only once the YubiKey's serial number is typed. The YubiKey's
other applications are not touched. `--device` names the YubiKey when
several are connected.

Then it:

1. Sets a random management key, 24 bytes, and stores it on the YubiKey
   in the object that is read only once the PIN is given. Nobody need
   keep the key: whoever has the PIN can manage the YubiKey.
2. Sets a random PIN of 6 digits and a random PUK of 8.
3. Generates a P-384 key in slot 9C that asks for the PIN and a touch
   for every signature.
4. Has the YubiKey attest the key, and saves the attestation as
   `ca-attestation.pem` in the authority's folder, beside the ledger:
   the key's certificate, then the one from slot F9 that signed it, as
   in a request. It shows that the authority's key was generated on the
   YubiKey and cannot leave it.
5. Stores the key's attestation certificate in slot 9C too, which is
   where the public key is read from on a YubiKey 4.

It shows the PIN and PUK once, on the terminal, and prints the
authority's public key for `TrustedUserCAKeys`. A run that fails part
way leaves the YubiKey erased and says to run it again.

The management key is stored where `ykman piv access
change-management-key --protect` stores it. `cayk ca` does not set the
flag by which `ykman` knows to look there, which piv-go has no call for,
so `ykman` asks for the key all the same.

## Replay

A request has no challenge from the CA, since it is meant to cross an
air gap. It is made single-use another way: the YubiKey gives each
attestation certificate a random serial number, so a CA that records the
serial numbers of the attestation certificates it has accepted can
refuse a request it has seen before. The App Attest counter in
`authenticatorData` also rises with every assertion a Mac makes, which
orders the requests from one Mac.

Until it is used, a request is a bearer token: whoever presents it first
uses it. That costs little, since the certificate the CA issues is
useful only to whoever holds the YubiKey and can satisfy its PIN and
touch policies.

## What a request does not prove

- **Who the user is.** App Attest identifies an install of Cayk on a
  Mac, not a person. The CA decides the principals.
- **That the YubiKey holder asked.** No signature by the YubiKey's key
  is in the request, so nothing in it needed the PIN or a touch.
- **That the key is still on that Mac's YubiKey.** The request is a
  statement about the moment it was made.

## Checked, and not yet

Checked on 2026-11-23 with a YubiKey 5C Nano (firmware 5.7.1, slot 9A,
ECDSA P-384) and a development-signed Cayk: **Save Request…** saved the
archive, the verifier accepted it against the pinned roots, the App
Attest key was attested in Apple's production environment, and
`ssh-keygen -s` signed the public key.

A second request for the same slot, saved on 2026-11-24 after Cayk was
reinstalled, also verified. Its attestation certificate had a different
serial number, 16 random-looking bytes each time. Its App Attest key and
Apple's attestation of it were the same, and its counter was 2 where the
first request's was 1.

Both requests verified again on 2026-11-26, a day after the App Attest
key's certificate expired, with `cayk ca verify`, and with the Python
verifier that `cayk ca` has since replaced.

In `cayk ca`'s tests, `ssh-keygen` signs made-up requests through `cayk
ca`'s agent with ECDSA, RSA and Ed25519 keys held in memory.

Not yet checked:

- `cayk ca sign` and `cayk ca public-key` with a YubiKey: opening it,
  the PIN prompt, the touch, and a wrong PIN. Nothing in the tests
  reaches a YubiKey.
- `cayk ca init` on a YubiKey. Its tests use a made-up card, since it
  erases the real thing.
- `cayk ca sign` with more than one request in a run.
- A second `cayk ca sign` being refused the YubiKey while a first holds
  it. piv-go connects to the card exclusively, by its source.
- `cayk ca` on Linux. It was built and run on a Mac only.
- A YubiKey on firmware 5.7.4 or later, whose chain runs through
  Yubico's intermediates.
- A Developer ID signed, notarized Cayk. App Attest was only tried with
  development signing.
