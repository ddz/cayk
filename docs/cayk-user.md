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
cayk user agent [options]
```

`request` saves a certificate request, in which the YubiKey attests
that it generated the key and that the key cannot leave it. [`cayk ca
sign`](certificate-authority.md) verifies the request and answers it
with a wrapped certificate: the user certificate, encrypted so that
only that YubiKey's key opens it. `import` has the YubiKey open it, and
keeps the certificate. `list` prints the files of what is kept, and
`config` the lines of `ssh`'s configuration that have it offer them.
`agent` is an SSH agent that offers what is kept, and signs with the
YubiKey.

With `--tpm`, the key is in the TPM of the machine the user works at,
and no YubiKey has a part: [A key in a TPM](#a-key-in-a-tpm) says what
differs.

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
for no PIN and no touch. It keeps the public key in the store too, as
`public-key` does.

| Option | Meaning |
| --- | --- |
| `--device` | The serial number of the YubiKey, when several are connected |
| `--comment` | The comment after the public key, which the certificate's file ends with too. Unless given, `Authentication 9A (YubiKey <serial>)`, as the Cayk app writes |
| `--output` | The file to save the request as |
| `--store` | The folder to keep the public key in |

## The key before it has a certificate

The key is of use before an authority has signed anything, as any SSH
key is: on a host whose `authorized_keys` has its public key.

```bash
cayk user public-key
```

It prints the public key, one line as `ssh-keygen` writes it, and
keeps that line in the store as `yubikey-<serial>-9A.pub`. It asks for
no PIN and no touch, and takes `--device`, `--comment` and `--store` as
`request` does. `request` keeps the same file.

`cayk user agent` offers the key and signs with it, and `cayk user
config` prints the configuration that has `ssh` use it. Neither needs
`public-key` run first: each looks at the YubiKeys that are connected,
and keeps the key of one the store has no key of, as `public-key`
would, with the comment it gives unless told otherwise. The agent
looks when it starts and each time it is asked what it offers, so a
YubiKey that is connected while it runs is offered from then on. Once
`import` keeps a certificate for the key, both go on with the
certificate as well, and nothing else changes.

A YubiKey that another program holds is not looked at, since one
program holds a YubiKey at a time. A YubiKey with no key in slot 9A
that it generated, or with one that is not on P-256 or P-384, is not
offered, and nothing is said of it: `cayk user public-key` says what
is wrong with such a YubiKey.

The file says which key a YubiKey is expected to have, and the agent
offers it once it has seen that key on the YubiKey. A YubiKey that
has made a new key since is not offered until `public-key` or
`request` is run for it, which keep the new one. A certificate for
the old key is then offered no longer.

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
`yubikey-<serial>-9A.pub`, which `public-key` and `request` keep too,
and `yubikey-<serial>-9A-cert.pub`. Neither is secret. They are in
`cayk user`'s store, a folder that is made for its user alone:

1. The folder `--store` names.
2. Or the one the environment variable `CAYK_USER_STORE` names.
3. Or `$XDG_DATA_HOME/cayk/user`, when that variable is an absolute
   path.
4. Or `~/.local/share/cayk/user`, on a Mac as on Linux.

`import` prints the line for `ssh`'s configuration that has it offer
the certificate with the YubiKey's key, however `ssh` reaches that key,
through an agent or a PKCS#11 module. `config` prints that line for
every certificate kept, with the rest of what `ssh` needs.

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

`cayk user config` prints what is in the store as a file of `ssh`'s
configuration: the agent, and each key with its certificate. It needs
no YubiKey either:

```bash
cayk user config
```

```
# The keys and certificates cayk user keeps in /home/alice/.local/share/cayk/user,
# as cayk user config wrote them, for ssh's configuration to include.

# cayk user agent, which signs with the keys where they are kept
IdentityAgent /run/user/1000/cayk/user-agent.sock

# yubikey-12345678-9A
#   Public key: ecdsa-sha2-nistp384 SHA256:l+89x7wj/XG4IjczbvYcLzxDd/q/QjDHmoBR+3i7O2s
IdentityFile /home/alice/.local/share/cayk/user/yubikey-12345678-9A.pub
#   Authority: ecdsa-sha2-nistp384 SHA256:4d1s0GvQnxJw+i5jqLsT2Up4C2xW9gx2z/pWTQAY6jc
#   Identity: alice@example.com, serial 3
#   Principals: alice
#   Valid until 2027-12-01 at 09:30
CertificateFile /home/alice/.local/share/cayk/user/yubikey-12345678-9A-cert.pub
```

A key with no certificate yet has its `IdentityFile` line and no more:

```
# yubikey-12345678-9A
#   Public key: ecdsa-sha2-nistp384 SHA256:l+89x7wj/XG4IjczbvYcLzxDd/q/QjDHmoBR+3i7O2s
IdentityFile /home/alice/.local/share/cayk/user/yubikey-12345678-9A.pub
#   Certificate: none yet, so the key is offered alone: cayk user request asks for one
```

There are three kinds of line, and everything else is a comment:

- **`IdentityAgent`**, once, names the socket of `cayk user agent`,
  which is where `ssh` then looks for keys, and not in the agent that
  `SSH_AUTH_SOCK` names. `--socket` names another, as for `agent`.
- **`IdentityFile`**, for each key in the order of the files' names,
  names its public key's file. `ssh` reads a public key there and has
  the agent sign with it.
- **`CertificateFile`**, for each key that has a certificate, names
  that.

The lines apply wherever `ssh`'s configuration includes them: to every
host at the top of `~/.ssh/config`, or to the hosts of a `Host` block.
The output can be saved as a file to include:

```bash
cayk user config > ~/.ssh/cayk.conf
```

```
Include ~/.ssh/cayk.conf
```

`ssh` reads that file when it starts, so it is written again after an
`import`, and after a `public-key` or `request` that keeps a new key.
Four things are as they are for that file's sake:

- **An expired certificate's line is a comment**, which says when it
  expired. A host refuses the certificate, so `ssh` is not told of it,
  and is left with the key.
- **A certificate for another key than the one kept is a comment** too.
- **A path with a space in it is in quotes**, as `ssh` takes one
  argument.
- **A file that can't be read as what it is named for is left out.**
  The rest is printed all the same, and `config` then ends with an
  error that names the file.

With nothing kept, the output is comments alone. `--store` names
another folder, as for `import`.

`config` and `list` read what each certificate says and check no
signature:
`import` checked it, and the host that is signed in to will.

## The agent

`cayk user agent` is an SSH agent for the keys `cayk user` keeps, with
a certificate or without. With it `ssh` needs no PKCS#11 module:

```bash
cayk user agent
```

It runs until it is stopped, and prints what it starts with, a fact to
a line: the store, each key in it, its certificate when it has one
that is offered, and the socket it answers on.

```
Store: /home/alice/.local/share/cayk/user
Key: ecdsa-sha2-nistp384 SHA256:...
Certificate: alice@example.com, serial 9, expiration 2027-06-01T00:00:00Z
Socket: /run/user/1000/cayk/user-agent.sock
```

A certificate with no end has `expiration never`. While the agent runs it
prints what goes wrong and nothing else: not that it opens a YubiKey,
signs with it or lets go of it. `cayk host agent` prints the same
lines for a host's key when it starts.

`cayk user config` prints the line of `ssh`'s configuration that names
that socket:

```
IdentityAgent /run/user/1000/cayk/user-agent.sock
```

`SSH_AUTH_SOCK`, set to that path, does the same for `ssh-add -l` and
whatever else looks there.

It offers each key in the store whose YubiKey is connected, after its
certificate when it has one. A key with no certificate yet is offered
alone, and so is one whose certificate has expired, or is for another
key. It reads the store each time it is asked, so a key that
`public-key` or `request` keeps while the agent runs, and a
certificate that `import` keeps, are offered from then on. Before it
does, it looks at the YubiKeys that are connected and keeps the key of
one that is new to it, as described under
[The key before it has a certificate](#the-key-before-it-has-a-certificate).

A key is offered once the agent has its YubiKey open and has seen that
key in slot 9A, so what it offers, it can sign with. A key whose
YubiKey is not connected, or is held by another program, or has
another key in the slot now, is not offered. The agent says nothing
of that until it is asked to sign with such a key, when it says why
not where it was started. Seeing the key asks for no PIN and no
touch.

It signs with the key in slot 9A of the YubiKey a key's file is named
for. It signs with no other key, and takes none: `ssh-add` adds
nothing to it.

| Option | Meaning |
| --- | --- |
| `--store` | The folder the keys and certificates are in, as for `import` |
| `--socket` | The path of the agent's socket. Unless given, `$XDG_RUNTIME_DIR/cayk/user-agent.sock`, or `agent.sock` in the store where that variable is not set, as on a Mac |
| `--hold` | How long the agent keeps a YubiKey it offered or signed with, as in `5m` or `30s`. Unless given, 5 minutes. `0` lets go after every use |

### The PIN and the touch

The slot's own policies decide what a signature asks for, and the
agent keeps no PIN.

Whoever is signing in is seldom at the terminal the agent was started
on, and an agent that a login or a service started has none. So the
agent asks as OpenSSH's own agent does, with a program that asks
wherever the user is, in a window most often. Three variables of the
agent's own environment say how, as they do for OpenSSH:

| Variable | Meaning |
| --- | --- |
| `SSH_ASKPASS` | The program that asks. It is run with one argument, what to ask, prints the answer as a line, and exits with status 0. Any other status is no answer, as when it is dismissed |
| `SSH_ASKPASS_REQUIRE` | When the program is used. `never`: not at all, and the agent asks on its terminal. `force`: always, and `ssh-askpass` from `PATH` when `SSH_ASKPASS` names none. Otherwise: when `SSH_ASKPASS` names one |
| `SSH_ASKPASS_PROMPT` | What kind of question the program is asked. The agent has it not set, for a question with an answer to enter, whatever it was started with |

When the slot wants the PIN, the program asks for it, with `PIN for
YubiKey <serial>:`. With no program, the agent asks on the terminal
it was started on, and with no terminal either, the signature is
refused and the agent says why.

When the slot wants a touch, the YubiKey blinks, and that is all
that says so where the user is. The agent prints nothing for it and
runs no program: there is nothing to enter. A
YubiKey 5 that is not touched gives up after about 15 seconds, and
the signature is refused. Nothing ends its wait sooner, and another
signature with it waits until then.

The variables are the agent's and not `ssh`'s: what the terminal that
runs `ssh` has set makes no difference. An agent that launchd or
systemd starts has what its unit gives it.

Two things are otherwise than in OpenSSH. OpenSSH uses the program
only where `DISPLAY` or `WAYLAND_DISPLAY` is set, unless
`SSH_ASKPASS_REQUIRE` is `force`. A Mac sets neither, so here naming a
program is enough, and a display counts only when no program is named
and there is no terminal: then `ssh-askpass` is tried. And OpenSSH's
agent never asks on a terminal, where this one does when it has no
program to ask with.

For GNOME, the flake has a program to name, `gnome-ssh-askpass4`,
which is OpenSSH's own, from the `contrib` folder of its source. It
asks through the prompt that GNOME Shell shows itself. On NixOS, with
the flake as `cayk`:

```nix
programs.ssh.askPassword =
  let
    askpass = cayk.packages.${pkgs.stdenv.hostPlatform.system}.gnome-ssh-askpass4;
  in
  "${askpass}/libexec/gnome-ssh-askpass4";
```

That sets `SSH_ASKPASS` for a session, and so for an agent started
in one.

### Holding the YubiKey

One program holds a YubiKey at a time. The agent opens a YubiKey when
it is asked what it offers, which `ssh` asks before it signs in, and
keeps it for as long as `--hold` says after it was last offered or
signed with. In that time:

- A slot whose PIN policy is once asks for no PIN again.
- No other program opens that YubiKey: not `cayk user request` or
  `import`, not `cayk ca`, not the Cayk app, and not GnuPG's
  `scdaemon`.

The agent lets go of every YubiKey sooner when it is told to, as
[yubikey-agent](https://github.com/FiloSottile/yubikey-agent) is, by
either of:

```bash
ssh-add -D
kill -HUP <the agent's process>
```

`ssh-add -D` asks an agent to remove every key. This one has none to
remove, and offers the same keys when it is next asked, with their
YubiKeys opened anew.

It is the same the other way about. While another program holds a
YubiKey, the agent can't open it, and offers nothing of it. GnuPG's
`scdaemon` keeps a YubiKey once it has used it, until it is stopped:

```bash
gpgconf --kill scdaemon
```

With `--hold 0` the agent lets go after every use, and a slot whose
PIN policy is once asks for the PIN each time.

### With home-manager

The flake has a
[home-manager](https://github.com/nix-community/home-manager) module,
`homeModules.cayk`, that runs the agent for a user: as a systemd user
service on Linux, and as a launchd agent on a Mac. With the flake as
`cayk`:

```nix
{ config, ... }:
{
  imports = [ cayk.homeModules.cayk ];

  services.cayk.enable = true;

  # ssh looks in the agent for every host.
  programs.ssh.settings."*".IdentityAgent = config.services.cayk.identityAgent;
}
```

That puts `cayk` on the user's path too, which `programs.cayk.enable`
does by itself.

| Option of `services.cayk` | Meaning |
| --- | --- |
| `enable` | Whether the agent runs |
| `tpm` | Whether the key is in the machine's TPM and not on a YubiKey, which is `cayk user agent --tpm`. On Linux alone |
| `store` | The folder the keys and certificates are in. Unless given, `cayk/user` in `xdg.dataHome`. Another folder is named for the commands run by hand too, as `CAYK_USER_STORE` in the session's variables |
| `socket` | The path of the agent's socket, as for `--socket` |
| `hold` | How long the agent keeps a YubiKey, as for `--hold` |
| `askpass` | The program that asks for the PIN, which is the agent's `SSH_ASKPASS` |
| `identityAgent` | Not set but read: the socket as `ssh`'s configuration is to name it |

[The home-manager module](home-manager-module.md) says more of each
option, and of what the module sets up.

The module writes no `IdentityAgent` line itself, since which hosts
the agent is for is the user's to say. An older home-manager has
`programs.ssh.matchBlocks."*".identityAgent` where a newer one has
`settings`. The output of `cayk user config`, included as above, does
as well, and names each key's files besides.

The agent a service starts has no terminal, so a slot that asks for
the PIN needs `askpass`, or an `ssh-askpass` the agent finds by
itself. On Linux the service is `cayk-user-agent`, and its reload
has the agent let go of every YubiKey:

```bash
systemctl --user reload cayk-user-agent
```

`journalctl --user -u cayk-user-agent` shows what it printed. On a
Mac that is in `~/Library/Logs/cayk-user-agent.log`. On Linux the
agent reaches a YubiKey through `pcscd`, which is the system's to
run and not home-manager's: on NixOS, `services.pcscd.enable`.

## A key in a TPM

With `--tpm`, `public-key`, `request`, `import` and `agent` go by a
key in the TPM of the machine they run on, in place of one on a
YubiKey, and open no YubiKey:

```bash
cayk user request --tpm
cayk ca sign --tpm-ca maker.pem -I alice@example.com -n alice -V +52w tpm-alice-laptop.zip
cayk user import --tpm tpm-alice-laptop-cert.zip
cayk user agent --tpm
```

It is for a machine with a TPM and no YubiKey, and for testing `cayk
user` where there is neither, as in a virtual machine with a software
TPM. It runs on Linux, as whoever can open `/dev/tpmrm0`: a member of
the group `tss` most often.

What differs from a key on a YubiKey:

- **The TPM generates the key**, on P-384 where it has that curve
  and on P-256 otherwise, as for a host's key, the first time
  `public-key`, `request` or `agent` is run with `--tpm` and the store
  has none. The key is kept as `tpm-key.pem` in the store, for its
  owner alone, in the form `cayk host` keeps a host's key in. Only
  that TPM loads it, and the key is lost with the file.
- **A use of the key asks for nothing**: no PIN and no touch. Whoever
  can read the user's files and open the TPM can sign with it, though
  only on that machine. A YubiKey's key asks what its slot's policies
  say.
- **The request is a host's, named as a user's.**
  `tpm-<user>-<host>.zip` has the five files of [a host's
  request](host-certificate-request.md#the-files), named for the
  user and the machine, so that the requests of two users of one
  machine are two files at the CA. `--name` gives another name to
  follow `tpm-`. The name is a label, which the CA goes by only for
  its `tpm-`. The public key's comment is `<user>@<host>` unless
  `--comment` gives another. The TPM's maker vouches for it, and not Yubico, so the CA
  is told which makers to trust with `--tpm-ca`.
- **The CA signs a user's certificate for it**, by its name. The name
  is part of what the TPM certified, so a host's request that is
  renamed is refused, and so is a user's renamed as a host's. `cayk ca
  verify` says whose it is, with the comment, as `User, by their own
  word`.
- **The certificate comes back wrapped for the TPM**, as a host's
  does: `tpm-<user>-<host>-cert.zip` holds a credential that only the
  request's TPM turns into the key that decrypts the certificate.
  `import --tpm` has the TPM open it and keeps the certificate, not
  wrapped, as for a YubiKey.
- **A request may be signed again**, which renews the certificate, as
  a host's may. A YubiKey's request is signed once.
- **`--require-app-attest` refuses it**, as it does a YubiKey's
  request from `cayk user`.

`request --ek-cert` names the endorsement key's certificate for a TPM
that does not hold it, as for [`cayk host
request`](host-certificate-request.md#making-a-request).

What is kept is `tpm.pub` and, once it is imported, `tpm-cert.pub`,
beside the files of any YubiKey's key. `config` and `list` print them
with the rest, and take no `--tpm`.

`agent --tpm` offers that key and no other, after its certificate
when it has one that is valid, and keeps the key loaded in the TPM
for as long as it runs. It looks at no YubiKey, and `--hold` means
nothing to it: a TPM is held by no one program, so `request --tpm`
and `import --tpm` run beside it. A certificate that is imported
while it runs is offered from then on.

## What a request does not prove

- **Who the user is.** The CA decides the identity and the principals.
  The comment in the public key file is the requester's own word.
- **That the YubiKey's holder asked.** Anyone who has an attestation
  of the key can send it as a request. The certificate that comes back
  is of use to the YubiKey's holder alone, and until it is signed the
  request is a bearer token for that one certificate.
- **What made the request.** Nothing vouches for the program that read
  the attestation, as App Attest does for the Cayk app.
