# The certificate authority

[`cayk ca`](../internal/ca) is an SSH certificate authority (CA) for
Cayk's certificate requests. It verifies a request, with no network, and
signs an SSH certificate for the key the request is for, with a key that
is on a YubiKey or in a TPM:

```
cayk ca sign [options] request.zip ...
cayk ca verify [options] request.zip
cayk ca public-key [options]
cayk ca init [options]
```

A request is a zip archive, of one of three kinds, which `cayk ca`
tells apart by what is in it:

| | The Cayk app's request | `cayk user`'s request | A host's request |
| --- | --- | --- | --- |
| Made by | The Cayk app, on a Mac | `cayk user`, at a terminal | `cayk host`, on the host |
| The key is in | A YubiKey's PIV slot | A YubiKey's slot 9A | The host's TPM, which generated it |
| Archive | `yubikey-<serial>-<slot>.zip` | `yubikey-<serial>-9A.zip` | `host-<name>.zip` |
| Vouched for by | Yubico, and Apple for Cayk | Yubico | The TPM's maker |
| The certificate is | A user's, by which a person signs in | A user's | A host's, by which a host shows who it is |
| It comes back | As `-cert.pub`, beside the request | Wrapped, so that only that YubiKey opens it | Wrapped, so that only that TPM opens it |
| Signed again | Refused: a request is single-use | Refused | Allowed: that renews the certificate |

The first two are a user's request, and differ by the App Attest file
that only the app's holds. [cayk user](cayk-user.md) describes the
request that command makes and the wrapped certificate that answers it.

`cayk user --tpm` makes a fourth, for a user's key in the TPM of the
machine they work at: a host's request in all but its name,
`tpm-<user>-<host>.zip`, which is part of what the TPM certified. It is
verified as a host's is and answered as one is, wrapped for the TPM,
but with a user's certificate. [A key in a
TPM](cayk-user.md#a-key-in-a-tpm) describes it.

[Host certificate requests](host-certificate-request.md) describes a
host's request, how `cayk ca` verifies one, and what differs when it
signs one. A user's request is made by the Cayk app, and its format is
described with the app. What `cayk ca` checks of one is summarized
[below](#verifying-a-request).

## Getting cayk

With Nix, on a Mac or on Linux, `nix shell` in this repository builds
`cayk` and starts a shell with it on the path:

```bash
nix shell
```

With Go, `go install github.com/ddz/cayk@latest` builds it. On NixOS,
the flake's module puts `cayk` on the system's path, which is all a
machine that is a CA needs of it:

```nix
{
  imports = [ cayk.nixosModules.cayk ];
  programs.cayk.enable = true;
}
```

`cayk ca` reaches a YubiKey through PC/SC, which on Linux needs `pcscd`
running: on NixOS, `services.pcscd.enable`. On a Mac that runs Cayk,
`caykd` holds a YubiKey while it is connected in Cayk, so the
authority's YubiKey must not be.

## Setting up an authority

`cayk ca init` makes a YubiKey the authority's:

```bash
cayk ca init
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
3. Generates a P-384 key in slot 9C (Digital Signature) that asks for
   the PIN and a touch for every signature. P-384 is the strongest
   curve a YubiKey has an ECDSA key on.
4. Has the YubiKey attest the key, and saves the attestation as
   `ca-attestation.pem` in the authority's folder, beside the ledger,
   which it checks it can write to before it erases anything: the
   key's certificate, then the one from slot F9 that signed it. It
   shows that the authority's key was generated on the YubiKey and
   cannot leave it.
5. Stores the key's attestation certificate in slot 9C too, which is
   where the public key is read from on a YubiKey 4.

It shows the PIN and PUK once, on the terminal, and prints the
authority's public key. A run that fails part way leaves the YubiKey
erased and says to run it again.

The management key is stored where `ykman piv access
change-management-key --protect` stores it, but without the flag by
which `ykman` knows to look there, so `ykman` asks for the key all the
same.

The authority's public key, for `TrustedUserCAKeys` in `sshd_config` or
a `@cert-authority` line in `known_hosts`, needs no PIN:

```bash
cayk ca public-key
```

### An authority's key in a TPM

An authority's key can be in the TPM of the host `cayk ca` runs on, in
place of a YubiKey:

```bash
cayk ca init --tpm
```

The TPM generates an ECDSA key that it will not load anywhere but in
itself, as it does [a host's
key](host-certificate-request.md#the-host-key), on the strongest curve
it has of P-521, P-384 and P-256. `init --tpm` asks the TPM which
curves it has, and which hashes, since a key on P-384 signs with
SHA-384 and one on P-521 with SHA-512. Many TPMs have P-256 alone.
A host's key and a user's in a TPM go no further than P-384: they
sign far more often than an authority's and are replaced sooner.
What `init --tpm` prints begins with the key's type, as in
`ecdsa-sha2-nistp384`, which says which it chose. A key that is there
already is left as it is. `cayk ca` keeps `cayk ca` keeps
what the TPM gives out of it as `tpm/ca-key.pem` in its store, which
only root reads. `init --tpm` erases nothing and asks nothing, and
refuses when that file is there already. `cayk ca sign --tpm` and `cayk
ca public-key --tpm` then use that key. Its ledger is
`tpm/ca-ledger.jsonl`, and a run locks the key's file for as long as it
holds the key, which does for this ledger what holding a YubiKey does
for a YubiKey's.

This is a weaker authority than one on a YubiKey:

- **The key has no PIN and wants no touch.** Whoever is root on the
  host can sign with it, at any time and unseen. They cannot take the
  key elsewhere.
- **The authority is the host.** It cannot be unplugged and locked
  away, and is lost if the TPM is cleared or the host is.
- **Nothing attests the key.** `init --tpm` saves no attestation, where
  a YubiKey's shows that its key was generated on it.

It is there for an authority on a host that nobody else is root on, and
for tests, where the TPM is software and there is no YubiKey to touch.

## Verifying a request

`cayk ca verify` checks a saved request and prints what it attests. It
signs nothing and needs no authority's key:

```bash
cayk ca verify yubikey-12345678-9A.zip
```

`cayk ca sign` makes the same checks before it signs.

For a host's request, it checks that the host key was generated in a
TPM and cannot leave it, by the word of a TPM whose maker the CA trusts.
`--tpm-ca` names those makers, of which none is pinned. [Verifying a
request](host-certificate-request.md#verifying-a-request) in the host's
document has each check.

For a user's request, it checks three things, and prints the YubiKey's
serial number, the key's PIN and touch policies, and the attestation
certificate's serial number:

1. **The YubiKey's attestation of the key.** It chains to a Yubico PIV
   attestation authority, and is of the key the request is for. So the
   key was generated on that YubiKey and cannot leave it.
2. **Apple's attestation of Cayk's own key**, with App Attest. It
   chains to Apple's App Attestation Root CA, and is for the App ID of
   the Cayk the CA trusts. So that key belongs to a genuine copy of
   Cayk on genuine Apple hardware.
3. **Cayk's assertion over the YubiKey's attestation**, signed with
   that key. So that copy of Cayk read the attestation from the
   YubiKey.

A request from `cayk user` has only the first of the three: it has no
App Attest file. `cayk ca` says so, checks that the key is on P-256 or
P-384, which a certificate can be wrapped for, and accepts it.
`--require-app-attest` refuses it, for an authority that signs only
what the Cayk app asks for.

It accepts `caykd`, Cayk's background service, as this repository
builds it, App ID `TBB7ALYZ7D.org.theta44.cayk.daemon`, in Apple's
production environment. It trusts Apple's App Attestation Root CA and
four Yubico PIV attestation authorities, all in
[`internal/certs/`](../internal/certs).

| Option | Meaning |
| --- | --- |
| `--app-id` | The App ID of the `caykd` to accept a user's request from |
| `--allow-development` | Accept a user's request with an App Attest key from Apple's development environment |
| `--require-app-attest` | Refuse a user's request with no App Attest file, as one from `cayk user` is |
| `--apple-root` | A PEM file of the root to trust for a user's request, in place of the pinned one |
| `--yubico-ca` | A PEM file of the PIV attestation authorities to trust for a user's request, in place of the pinned ones. May be repeated |
| `--tpm-ca` | A PEM file of the TPM makers' authorities to trust for a host's request. May be repeated |

Apple's certificate for Cayk's key lasts three days, and a request may
be verified long after the key was attested. So `cayk ca` checks that
certificate as of its own first day, and says in a note when it has
since expired, which is usual and is not a failure.

## Signing a request

`cayk ca sign` verifies each request and then signs a certificate for
its key, a user's for a user's request and a host's for a host's. A
TPM's request is a user's when its name begins `tpm-`, as `cayk user
--tpm` names one, and a host's otherwise:

```bash
cayk ca sign -I alice@example.com -n alice -V +52w yubikey-12345678-9A.zip
```

It prints what the request attests, asks on the terminal for the
YubiKey's PIN if the slot wants one, waits for a touch if the slot wants
that, and writes `yubikey-12345678-9A-cert.pub` beside the request. A
host's certificate is written only wrapped, as `host-<name>-cert.zip`.
See [Signing a request](host-certificate-request.md#signing-a-request)
in the host's document. So is the certificate for a request from `cayk
user`, as `yubikey-<serial>-9A-cert.zip`: see [The wrapped
certificate](cayk-user.md#the-wrapped-certificate).

What goes in the certificate is said with the letters `ssh-keygen(1)`
has for it, before the requests. Several requests can be signed in one
run, and each gets the same:

| Option | Meaning |
| --- | --- |
| `-I` | The certificate's identity, which sshd logs. Required |
| `-n` | The principals it is valid for, with commas between: user names, or a host's names. Required, since a certificate with none would be valid for any |
| `-V` | How long it lasts from now: a count and `s`, `m`, `h`, `d` or `w`, or several, as in `+52w` or `+12h30m`. It starts a minute before. Without `-V` it never expires |
| `-O` | An option, which may be repeated: `clear`, `no-pty` and `permit-pty` and their like for X11, agent and port forwarding and the user's rc file, `force-command=`, `source-address=`, `verify-required` and `no-touch-required` |

Without `-O`, a user's certificate permits what `ssh-keygen` has one
permit: X11, agent and port forwarding, a terminal, and the user's rc
file. A host's permits nothing. `ssh-keygen` takes more forms of `-V`
and `-O` than these, and other options, which `cayk ca` refuses.

Its other options:

| Option | Meaning |
| --- | --- |
| `--device` | The serial number of the authority's YubiKey, when several are connected, as for `ykman` |
| `--tpm` | The authority's key is in this host's TPM, not on a YubiKey |
| `--store` | The folder `cayk ca` keeps its ledgers in |
| `--app-id`, `--allow-development`, `--require-app-attest`, `--apple-root`, `--yubico-ca`, `--tpm-ca` | Which requests are accepted, as for `cayk ca verify` |

## The ledger

`cayk ca` keeps a ledger of the requests it has signed, one JSON object
to a line. It is `ca-ledger.jsonl` in the authority's folder, which is
named for the serial number of the authority's YubiKey, or `tpm`, and is
in `cayk ca`'s store, as in `/var/lib/cayk/ca/12345678/ca-ledger.jsonl`.
The store is `/var/lib/cayk/ca` unless `--store` or the environment
variable `CAYK_CA_STORE` names another folder, and the option wins when
both do. It is beside `/var/lib/cayk/host`, where [`cayk
host`](host-certificate-request.md) keeps a host's key, so one host can
be a CA and have a host certificate. `cayk ca` checks that it can write
to the authority's folder before it asks the key to sign.

`cayk ca` numbers the certificates itself. A certificate's serial number
is one more than the greatest in the ledger, and 0 when there is no
ledger yet. A request is recorded before its certificate is written
beside it, so a certificate that was handed out is always in the ledger.

Each authority has a ledger of its own because its key is the ledger's
lock. `cayk ca` reads the ledger only once it holds the authority's key,
and records what it signed before it lets go, and only one program can
hold a YubiKey at a time, or the lock on the file of a key in a TPM. So
two runs cannot both find a request new, or give two certificates the
same serial number. A second authority numbers its certificates from 0
too, and does not know what the first has signed.

### Replay

A request has no challenge from the CA, since it is meant to cross an
air gap. A user's request is made single-use another way: the YubiKey
gives each attestation certificate a random serial number, which the
ledger records, and `cayk ca` refuses a request whose attestation
certificate's serial number is in the ledger. That holds for each
authority, not across them.

Until it is used, such a request is a bearer token: whoever presents it
first uses it. That costs little, since the certificate the CA issues is
useful only to whoever holds the YubiKey and can satisfy its PIN and
touch policies.

A host's request may be signed again, which is how its certificate is
renewed, and so may a user's for a key in a TPM. Its certificate is of
use only to the TPM that opens it.

## What a request does not prove

Of a user's from the Cayk app, and see [What a request does not
prove](cayk-user.md#what-a-request-does-not-prove) for one from `cayk
user`:

- **Who the user is.** App Attest identifies an install of Cayk on a
  Mac, not a person. The CA decides the principals.
- **That the YubiKey holder asked.** No signature by the YubiKey's key
  is in the request, so nothing in it needed the PIN or a touch.
- **That the key is still on that Mac's YubiKey.** The request is a
  statement about the moment it was made.

Of a host's, see [What a request does not
prove](host-certificate-request.md#what-a-request-does-not-prove) in
its document.
