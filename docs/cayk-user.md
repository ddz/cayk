# cayk user

[`cayk user`](../internal/user) asks an SSH certificate authority (CA)
for a user's certificate, for the key in PIV slot 9A of a YubiKey. It
runs as the user, on a Mac or on Linux:

```
cayk user public-key [options]
cayk user request [options]
cayk user import [options] yubikey-<serial>-9A-cert.zip
cayk user list [options]
cayk user config [options]
```

`request` saves a certificate request, in which the YubiKey attests
that it generated the key and that the key cannot leave it. [`cayk ca
sign`](certificate-authority.md) verifies the request and answers it
with a wrapped certificate: the user certificate, encrypted so that
only that YubiKey's key opens it. `import` has the YubiKey open it, and
keeps the certificate. `list` prints the files of what is kept, and
`config` the lines of `ssh`'s configuration that have it offer them.

The Cayk app on a Mac makes a user's request too, of another kind:

| | `cayk user`'s request | The Cayk app's request |
| --- | --- | --- |
| Made on | A Mac or Linux, at a terminal | A Mac |
| The key is in | Slot 9A | Any PIV slot the app keeps keys in |
| Files | Public key, attestation | Public key, attestation, App Attest file |
| Vouched for by | Yubico | Yubico, and Apple for Cayk |
| The certificate comes back | Wrapped, so that only the YubiKey opens it | As `-cert.pub`, beside the request |

## Why the certificate is wrapped

The YubiKey's attestation shows that a key was generated on a YubiKey.
It does not show that whoever sent the request holds that YubiKey:
making an attestation takes no PIN and no touch, and the file is not
secret. The app's request answers that with Apple's word for the copy
of Cayk that read the attestation. `cayk user` has no such word to
give.

So the CA gives the certificate out only encrypted to the attested
key. Opening it takes the YubiKey, and whatever PIN and touch the slot
asks for a use of its key. A request needs no signature by the key for
that reason, and making one asks for neither.

## The key

`cayk user` makes no key. The YubiKey generates one in slot 9A
beforehand, as with:

```bash
ykman piv keys generate --algorithm ECCP384 9a 9a-public.pem
```

The key must be:

- **Generated on the YubiKey.** A YubiKey attests no key that was
  imported into it.
- **On P-256 or P-384.** The certificate is wrapped with ECDH, which an
  RSA key has no part in and which a YubiKey's Ed25519 key does not do.

The one key then does two things: ECDSA, when `ssh` signs in with it,
and ECDH, once, when `import` opens a certificate. HPKE's key schedule
keeps what the ECDH yields apart from anything a signature shows.

On a Mac, the Cayk app holds each YubiKey that is connected in it, and
one program holds a YubiKey at a time. `cayk user` is for a YubiKey the
app does not hold. On Linux it reaches the YubiKey through `pcscd`.

## Making a request

```bash
cayk user request
```

It saves `yubikey-<serial>-9A.zip` in the current folder, and prints
the key's fingerprint and the slot's PIN and touch policies. It asks
for no PIN and no touch.

| Option | Meaning |
| --- | --- |
| `--device` | The serial number of the YubiKey, when several are connected |
| `--comment` | The comment after the public key, which the certificate's file ends with too. Unless given, `Authentication 9A (YubiKey <serial>)`, as the Cayk app writes |
| `--output` | The file to save the request as |

`cayk user public-key` prints the same public key line and saves
nothing.

## The files

A request is a zip archive of two files:

| File | What it is |
| --- | --- |
| `yubikey-<serial>-9A.pub` | The SSH public key, one line as `ssh-keygen` writes it |
| `yubikey-<serial>-9A-attestation.pem` | The key's attestation certificate, then the certificate from slot F9 that signed it |

They are the first two files of the Cayk app's request, with the same
names and contents. `cayk ca` tells the two kinds apart by the App
Attest file, which only the app's has.

The YubiKey gives each attestation certificate a serial number of its
own, so two requests for one key differ, and a CA signs each once.

## What the CA does with it

`cayk ca verify` and `cayk ca sign` check the YubiKey's attestation as
they do for the app's request: it chains to a Yubico PIV attestation
authority, and is of the key in the public key file. They check too
that the key is one a certificate can be wrapped for. They say that the
request has no App Attest file, and `--require-app-attest` refuses it
for that.

```bash
cayk ca sign -I alice@example.com -n alice -V +52w yubikey-12345678-9A.zip
```

`sign` records the request in its ledger, with no App Attest key, and
writes `yubikey-12345678-9A-cert.zip` beside the request. The
certificate itself is saved nowhere.

## The wrapped certificate

A wrapped certificate is a zip archive of two files:

| File | What it is |
| --- | --- |
| `yubikey-<serial>-9A-attestation.pem` | The request's attestation file, as it was |
| `yubikey-<serial>-9A-cert.hpke` | The certificate's file, sealed |

The certificate is sealed with HPKE (RFC 9180) in its base mode, in one
shot, to the public key in the attestation certificate:

| | For a key on P-256 | For a key on P-384 |
| --- | --- | --- |
| KEM | DHKEM(P-256, HKDF-SHA256) | DHKEM(P-384, HKDF-SHA384) |
| KDF | HKDF-SHA256 | HKDF-SHA384 |
| AEAD | AES-256-GCM | AES-256-GCM |

`info` is `cayk-user-certificate-v1`, a zero byte, and the SHA-256 of
the attestation file, which ties a wrapped certificate to the request
it answers. There is no additional data. The sealed file is the
encapsulated key, then the ciphertext.

The attestation file is there so that `import` needs nothing kept from
when the request was made. Nothing rests on its being the right one: a
wrapped certificate with another opens with no key.

## Importing the certificate

```bash
cayk user import yubikey-12345678-9A-cert.zip
```

It opens the YubiKey the wrapped certificate names, and checks that the
key now in slot 9A is the one the certificate was wrapped for. Then the
YubiKey does the ECDH, for which `import` asks for the PIN on the
terminal if the slot wants one, and waits for a touch if the slot wants
that.

It refuses a certificate that is not a user's, is not for the key in
slot 9A, names no principals, is not valid now, or whose signature
does not verify. With `--authority` it refuses one that the named key
did not sign.

| Option | Meaning |
| --- | --- |
| `--device` | The serial number of the YubiKey, in place of the one the wrapped certificate names |
| `--authority` | The authority's public key file, when the certificate must be signed by that key |
| `--store` | The folder to keep the certificate in |

What it keeps is two files, each a line as `ssh-keygen` writes one:
`yubikey-<serial>-9A.pub` and `yubikey-<serial>-9A-cert.pub`. Neither
is secret. They are in `cayk user`'s store, a folder that is made for
its user alone:

1. The folder `--store` names.
2. Or the one the environment variable `CAYK_USER_STORE` names.
3. Or `$XDG_DATA_HOME/cayk/user`, when that variable is an absolute
   path.
4. Or `~/.local/share/cayk/user`, on a Mac as on Linux.

`import` prints the line for `ssh`'s configuration that has it offer
the certificate with the YubiKey's key, however `ssh` reaches that key,
through an agent or a PKCS#11 module. `config` prints that line for
every certificate kept.

A certificate is renewed by a new request.

## Listing the certificates

`cayk user list` prints the files of the certificates in the store, a
path to a line and nothing else. It needs no YubiKey:

```bash
cayk user list
```

```
/home/alice/.local/share/cayk/user/yubikey-12345678-9A-cert.pub
```

That is what `ssh-add -s` takes after its PKCS#11 module, to give an
agent the certificates with the YubiKey's keys:

```bash
ssh-add -s pkcs11.so $(cayk user list)
```

A shell splits what `$(...)` yields at spaces, so a store whose path
has one in it needs another way to pass the lines on.

A certificate that has expired is left out, and `list` says so on
standard error. A file that is not a certificate is left out too, and
`list` then ends with an error that names it. With nothing kept it
prints nothing. `--store` names another folder, as for `import`.

## Configuring ssh

`cayk user config` prints the same certificates as a file of `ssh`'s
configuration. It needs no YubiKey either:

```bash
cayk user config
```

```
# The certificates cayk user import keeps in /home/alice/.local/share/cayk/user,
# as cayk user config wrote them, for ssh's configuration to include.

# yubikey-12345678-9A
#   Public key: ecdsa-sha2-nistp384 SHA256:l+89x7wj/XG4IjczbvYcLzxDd/q/QjDHmoBR+3i7O2s
#   Authority: ecdsa-sha2-nistp384 SHA256:4d1s0GvQnxJw+i5jqLsT2Up4C2xW9gx2z/pWTQAY6jc
#   Identity: alice@example.com, serial 3
#   Principals: alice
#   Valid until 2027-12-01 at 09:30
CertificateFile /home/alice/.local/share/cayk/user/yubikey-12345678-9A-cert.pub
```

Each certificate has one `CertificateFile` line, in the order of the
files' names, and everything else is a comment. So the output can be
saved as a file that `~/.ssh/config` includes:

```bash
cayk user config > ~/.ssh/cayk.conf
```

```
Include ~/.ssh/cayk.conf
```

`ssh` reads that file when it starts, so it is written again after an
`import`. Three things are as they are for that file's sake:

- **An expired certificate's line is a comment**, which says when it
  expired. A host refuses the certificate, so `ssh` is not told of it.
- **A path with a space in it is in quotes**, as `ssh` takes one
  argument.
- **A file that is not a certificate is left out**, with its line as a
  comment. The rest is printed all the same, and `config` then ends
  with an error that names the file.

With nothing kept, the output is comments alone. `--store` names
another folder, as for `import`.

`config` and `list` read what each certificate says and check no
signature:
`import` checked it, and the host that is signed in to will.

## What a request does not prove

- **Who the user is.** The CA decides the identity and the principals.
  The comment in the public key file is the requester's own word.
- **That the YubiKey's holder asked.** Anyone who has an attestation
  of the key can send it as a request. The certificate that comes back
  is of use to the YubiKey's holder alone, and until it is signed the
  request is a bearer token for that one certificate.
- **What made the request.** Nothing vouches for the program that read
  the attestation, as App Attest does for the Cayk app.
