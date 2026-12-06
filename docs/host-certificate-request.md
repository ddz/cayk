# Host certificate requests

A host certificate request is what a host hands an SSH certificate
authority (CA) so that it can certify a host key in the host's TPM.
[`cayk host`](../internal/host), which runs on the host, keeps that key
from the day it is generated: it has the TPM make it, signs with it for
sshd, makes the request and takes the certificate the CA signs for it.
It needs no other TPM software:

```
cayk host generate [options]
cayk host public-key [options]
cayk host request [options]
cayk host import [options] host-<name>-cert.zip
cayk host agent [options]
```

A request says that the key was generated in a TPM and cannot leave it.
Unlike a user's certificate request, which a YubiKey attests, it cannot
show by itself which TPM that is, so the CA answers with a wrapped
certificate: one that only the TPM the request names can read. One file
goes to the CA and one comes back, and neither needs a network.

[`cayk ca`](../internal/ca), the certificate authority in this
repository, verifies a request and signs it with `cayk ca sign`, which
saves the wrapped certificate. See [Signing a
request](#signing-a-request), and [The certificate
authority](certificate-authority.md) for the authority itself.

The format has no version field yet. It may change before Cayk 1.0.

## Why the certificate must be wrapped

A YubiKey signs an attestation of a key with a key its maker certified,
so one file proves where the key is. A TPM's maker certifies its
endorsement key (EK), and that key cannot sign. So a TPM attests in two
steps:

1. An attestation key (AK), which signs only what its TPM made,
   certifies the host key.
2. The TPM shows that the AK is beside the EK by opening a credential
   made for both, which it does only if it holds that EK and an AK of
   that name.

The second step takes a message from the CA. Here that message is the
wrapped certificate: the certificate, encrypted with a key that is in
such a credential. A request that names a real TPM's EK and an AK that
is somewhere else verifies, and its certificate is signed, but nothing
can read it.

## Setting up a host

Generate the host key:

```bash
cayk host generate
```

The TPM makes an ECDSA key that signs and does nothing else, and that
it will not load anywhere but in itself. The key is on P-384 where the
TPM has that curve and SHA-384, and on P-256 otherwise, which every
TPM has: `generate` asks the TPM. A key that is there already stays on
the curve it was made on. `cayk host` keeps what
the TPM gives out of it in `/var/lib/cayk/host/host-key.pem`, which only
root reads. See [The host key](#the-host-key). `generate` refuses when
there is a key already, unless `--replace` is given. That makes another
key and removes the certificate of the one it replaces.

sshd cannot use a key in a TPM itself. It reaches the key through an SSH
agent, which `HostKeyAgent` names, and `cayk host agent` is that agent:

```bash
cayk host agent
```

It loads the key into the TPM and answers on
`/run/cayk/host-agent.sock`, which only root connects to, until it is
interrupted or terminated. It lists the host key and signs with it, and
refuses everything else an agent can be asked.

When it starts, the agent also writes what sshd is configured with,
beside its socket: the public key, the certificate, which the TPM opens
from the store, and `sshd.conf`, the three directives that name them
and the socket:

```
HostKey /run/cayk/ssh_host_tpm_key.pub
HostKeyAgent /run/cayk/host-agent.sock
HostCertificate /run/cayk/ssh_host_tpm_key-cert.pub
```

`--directory` gives another folder than `/run/cayk` for all four. They
are written each time the agent starts, since `/run` is empty when the
host does. Only root reads the public key's file, which sshd would
warn of otherwise, though nothing in it is secret. `cayk host
public-key` prints the key for anyone else.

A host without a certificate it can offer, because none was imported or
because it has expired, still gets the first two directives, so that
sshd starts with the key in the TPM and the host can be reached to be
given one. The reason is said in a comment in place of the third, and on
standard error when it is other than that none was imported.

A `HostKey` directive is in place of the host keys sshd looks for in
`/etc/ssh` when it is given none. So `sshd_config` includes the file,
and has no `HostKey` of its own, since each one it has is offered beside
this one:

```
Include /run/cayk/sshd.conf
```

On a host with systemd, one service does all of it before sshd starts:

```
[Unit]
Description=Cayk SSH host key agent
Before=sshd.service ssh.service

[Service]
Type=notify
RuntimeDirectory=cayk
ExecStart=/usr/local/bin/cayk host agent
Restart=always

[Install]
WantedBy=multi-user.target
```

sshd connects to the agent when it starts, and has no host key if the
agent is not answering yet. `cayk host agent` tells systemd when it is
and the directives are written, which is what `Type=notify` waits for,
so sshd is started after that.

After a certificate is imported, restart the agent, which opens it, and
then reload sshd:

```bash
systemctl restart cayk-host-agent
```

```bash
systemctl reload sshd
```

Every command takes `--store`, the folder `cayk host` keeps its three
files in: `host-key.pem`, and `host-credential.tpm` and `host-cert.enc`,
the two files of the certificate as the CA wrapped it. None is of use
away from the TPM. The store is `/var/lib/cayk/host` unless `--store` or
the environment variable `CAYK_HOST_STORE` names another folder, and the
option wins when both do. `cayk ca` keeps its own in `/var/lib/cayk/ca`,
beside it, so a host that is also a CA has both.

Every command also takes `--key`, the host key's file when it is not
the store's `host-key.pem`, which the environment variable
`CAYK_HOST_KEY` names too. `generate` writes the key there, and the
others read it. `agent` takes `--certificate` besides: the wrapped
certificate to offer, `host-<name>-cert.zip` as the CA made it, in
place of any that `import` kept in the store. With both, the agent
reads nothing from the store, which is how a host's configuration
holds its key and its certificate. See [The key and the certificate in
the configuration](#the-key-and-the-certificate-in-the-configuration).
A certificate that `--certificate` names has not been through `import`,
so the agent is the first to check it: one that this TPM does not
open, or that is not a certificate for the host key, in date, is not
offered, and the agent says why as it does of one that has expired.

The commands that use the TPM, which are all but `public-key`, open
`/dev/tpmrm0`. They need root, or else to read the store and open that
device.

### On NixOS

The repository's flake has a NixOS module that does all of the above.
In a flake that has this one as the input `cayk`:

```nix
{
  imports = [ cayk.nixosModules.cayk ];
  services.openssh.enable = true;
  services.cayk.host.enable = true;
}
```

It runs the service above as `cayk-host-agent`, with sshd ordered after
it, has sshd's configuration include `/run/cayk/sshd.conf`, and puts
`cayk` on the system's path, by turning on `programs.cayk.enable`. When
the host starts and has no host key, the TPM generates one, as sshd
does for host keys in files.

| Option of `services.cayk.host` | Meaning |
| --- | --- |
| `enable` | Whether sshd uses a host key in the TPM |
| `store` | The folder for the host key and its wrapped certificate, `/var/lib/cayk/host` unless given |
| `key` | The host key's file, when the configuration holds it and the store does not. None unless given |
| `certificate` | The wrapped certificate's file, `host-<name>-cert.zip`, when the configuration holds it. None unless given |
| `generateKey` | Whether a host with no host key generates one when it starts. `true` unless given. When it is off, the agent is not started until `cayk host generate` has been run. It does nothing when `key` is given |
| `replaceHostKeys` | Whether the key in the TPM is the only host key. `true` unless given |

[The NixOS module](nixos-module.md) says more of each option, and of
what the module sets up.

The cayk it runs is `programs.cayk.package`, which is the flake's
unless given. A machine that is a CA and no host of cayk's needs only
that part of the module, which puts `cayk` on its path and does nothing
else:

```nix
{
  imports = [ cayk.nixosModules.cayk ];
  programs.cayk.enable = true;
}
```

A CA whose key is on a YubiKey also needs `services.pcscd.enable`,
which this does not turn on.

With `replaceHostKeys`, `services.openssh.hostKeys` no longer has its
default, so sshd neither generates nor offers the RSA and Ed25519 keys
in `/etc/ssh`. It still offers any that the configuration names there.
Tools that decrypt secrets with `/etc/ssh/ssh_host_ed25519_key`, as
agenix and sops-nix can, need that key named there, or
`replaceHostKeys` turned off.

sshd starts whether or not the agent does. If the TPM or the host key is
gone and sshd was given no other host key, it has none, and the host
cannot be reached over SSH.

After `cayk host import`, restarting the agent and reloading sshd, as
above, has sshd offer the new certificate.

#### The key and the certificate in the configuration

The host key's file and the wrapped certificate are of use to one TPM
alone, so both can be kept with the host's configuration, in git, and
the host then has nothing of its own to keep:

```nix
{
  services.cayk.host = {
    enable = true;
    key = ./web1-host-key.pem;
    certificate = ./host-web1.example.com-cert.zip;
  };
}
```

Both are copied to the Nix store, where anyone on the host reads them.
The host generates no key, and the agent is given the two files, with
`--key` and `--certificate`. Either option may be given without the
other: the store's key or its certificate is used for the one that is
not.

The key is made on the host, since its TPM makes it, before there is a
file to name:

```bash
cayk host generate --key web1-host-key.pem
```

That file goes into the configuration. Once the host runs with it,
`CAYK_HOST_KEY` names the key's file there for `cayk host` run by
hand, as `request` is. sudo does not pass the variable on, so under
sudo the option does:

```bash
sudo cayk host request --key "$CAYK_HOST_KEY"
```

The wrapped certificate that `cayk ca sign` makes for that request
goes into the configuration as it came, with no `cayk host import`. A
configuration with another key or certificate starts the agent and
sshd again when the host switches to it. A certificate that the agent
does not offer leaves sshd with the key alone: `systemctl status
cayk-host-agent` and the comment in `/run/cayk/sshd.conf` say why.

## The host key

The host key is an ordinary TPM key under the primary storage key of the
owner hierarchy: ECC on P-256, from the TCG's template H-2, whose unique
field is empty, which is the parent the key file's format calls for. A
TPM makes that primary key again, the same, each time it is asked, so
nothing is made persistent in the TPM and `host-key.pem` is all there is
to keep. `cayk host` takes the owner hierarchy's authorization to be
empty.

The key's attributes are `fixedTPM`, `fixedParent`,
`sensitiveDataOrigin`, `userWithAuth`, `noDA` and `sign`, and its scheme
is ECDSA with SHA-256. Its authorization is empty, since sshd must reach
it unattended. So whoever is root on the host can sign with it. What the
TPM gives is that the key cannot be copied off the host.

`host-key.pem` is a `TSS2 PRIVATE KEY`, as the TCG's TPM 2.0 Key Files
specification has it: the key's `TPM2B_PUBLIC` and `TPM2B_PRIVATE`, with
the owner hierarchy as its parent and `emptyAuth` true. The private area
is encrypted under the storage key, so the file is of no use away from
the TPM. Clearing the TPM changes the storage key, and the host key is
then lost.

## Making a request

```bash
cayk host request
```

It prints the host key's fingerprint and the EK's, and saves
`host-<name>.zip`, where `<name>` is the host's name, or what `--name`
gives.

| Option | Meaning |
| --- | --- |
| `--store` | The folder that holds the host key |
| `--key` | The host key's file, when it is not in the store |
| `--name` | The host's name in the request |
| `--output` | The file to save |
| `--ek-cert` | The EK's certificate, in PEM or DER, from the TPM's maker, when the TPM does not hold it |

What it does:

1. Loads the host key into the TPM, under the storage key.
2. Reads the EK's certificate from the TPM, the one for its ECC EK if
   it holds that and else the one for its RSA EK, and has the TPM make
   that EK from the TCG's standard template, which must give the key
   the certificate is for.
3. Has the TPM make the AK: a primary key in the endorsement hierarchy,
   ECDSA on P-256, restricted to signing. A TPM makes the same primary
   key from the same template each time, so `cayk host` keeps nothing of
   it between a request and its certificate.
4. Has the AK certify the host key with `TPM2_Certify`.

It takes the endorsement hierarchy's authorization to be empty.

## The files

`host-<name>.zip` holds five files at its top level, stored without
compression:

| File | What it is | Who vouches for it |
| --- | --- | --- |
| `host-<name>.pub` | The SSH public key, with the host's name as its comment | Nobody yet: this is what the CA signs |
| `host-<name>-ek.pem` | The EK's certificate, then any others in the file `--ek-cert` named | The TPM's maker |
| `host-<name>-key.tpm` | The host key's public area, a `TPM2B_PUBLIC` | The AK, by the certification |
| `host-<name>-ak.tpm` | The AK's public area, a `TPM2B_PUBLIC` | Nobody: the wrapped certificate settles it |
| `host-<name>-certify.tpm` | The certification: a `TPM2B_ATTEST`, then a `TPMT_SIGNATURE` | The AK |

The certification's qualifying data is the SHA-256 of the ASCII text
`cayk-request-v1`, a zero byte, and the public key file, byte for byte.
So the host's name in that file cannot be changed on the way.

[`cayk user --tpm`](cayk-user.md#a-key-in-a-tpm) makes the same five
files for a user's key in a TPM, named `tpm-<user>-<host>` in place of
`host-<name>`, and the CA answers that request with a user's
certificate. Its qualifying data begins `cayk-user-request-v1`, so
neither kind of request can be renamed as the other.

## Verifying a request

`cayk ca verify` does this for a saved request, with no network, and
prints what it attests. `cayk ca sign` makes the same checks before it
signs:

```bash
cayk ca verify --tpm-ca makers.pem host-web1.example.com.zip
```

`cayk ca` pins no TPM maker's authority, since there are many makers.
`--tpm-ca` names a PEM file of the ones the CA trusts, and may be
repeated: a certificate in it that signed itself is a root, and any
other may stand between a root and a TPM. With no `--tpm-ca`, every
host's request is refused.

The checks:

1. Verify that the first certificate in `-ek.pem` chains to a TPM
   maker's authority the CA trusts. Its subject alternative name, which
   is critical and names the TPM's model, is not read.
2. Check that the AK's public area is `fixedTPM`, `fixedParent`,
   `sensitiveDataOrigin`, `restricted` and `sign`, and not `decrypt`,
   and named with SHA-256.
3. Verify the signature on the `TPM2B_ATTEST` with the AK, as ECDSA on
   P-256 with SHA-256.
4. Check that the attestation's magic is `TPM_GENERATED_VALUE`, that it
   is a certification of a key, and that its qualifying data is the hash
   above.
5. Check that the name it certifies is the name of the host key's public
   area: the name algorithm, then that hash of the area.
6. Check that the host key's public area is `fixedTPM`, `fixedParent`,
   `sensitiveDataOrigin` and `sign`, and that its key is the one in the
   `.pub` file.

The attestation also carries the TPM's clock, its reset and restart
counts and its firmware version. The clock and counts order the requests
of one TPM.

## Signing a request

```bash
cayk ca sign --tpm-ca makers.pem -I web1.example.com -n web1.example.com -V +52w host-web1.example.com.zip
```

`cayk ca sign` signs a host's request as it does a
[user's](certificate-authority.md#signing-a-request), with the
authority's key in PIV slot 9C, and numbers the certificate from the
same ledger. What differs:

- **The authority's key may be in a TPM**, with `--tpm`, as [An
  authority's key in a
  TPM](certificate-authority.md#an-authoritys-key-in-a-tpm)
  describes. A user's request can be signed that way too.
- **The certificate is a host's**, since the request is. It permits
  nothing of what a user's does.
- **The certificate is saved only wrapped**, as `host-<name>-cert.zip`,
  beside the request. Until the TPM opens that, nothing has shown that
  the request's keys are in a TPM at all, so a CA must not hand the
  certificate out any other way.
- **A request can be signed again**, which is how a host's certificate
  is renewed. The new certificate is for the same key, and only the same
  TPM reads it.
- **The principals are the CA's to decide.** The name in the request is
  the host's own word, which `cayk ca` prints and does not use.

The ledger's line for a host has `host`, the name the host gave,
`endorsementKey`, the fingerprint that names its TPM, and `tpmClock`, in
place of a YubiKey's fields. A certificate is recorded when it is
signed, whether or not it is ever opened.

## The wrapped certificate

`host-<name>-cert.zip` holds two files:

| File | What it is |
| --- | --- |
| `host-<name>-credential.tpm` | A `TPM2B_ID_OBJECT`, then a `TPM2B_ENCRYPTED_SECRET`, as `TPM2_MakeCredential` makes them |
| `host-<name>-cert.enc` | The certificate, encrypted |

The credential is made for the EK in the certificate, as the standard
template has it, and for the AK's name. What it holds is 32 random
bytes, a key that is used once. The certificate, one line as
`ssh-keygen` writes a certificate's file, is encrypted under that key
with AES-256-GCM, with the ASCII text `cayk-certificate-v1` as
additional data. The file is the 12-byte nonce, then the ciphertext and
tag.

## Importing the certificate

```bash
cayk host import --authority /etc/ssh/ca.pub host-web1.example.com-cert.zip
```

| Option | Meaning |
| --- | --- |
| `--store` | The folder that holds the host key, where the wrapped certificate is kept too |
| `--key` | The host key's file, when it is not in the store |
| `--authority` | The CA's public key file. When given, the certificate must be signed by that key |

It has the TPM make the EK and the AK again and open the credential with
`TPM2_ActivateCredential`, decrypts the certificate, and checks that it
is a host certificate for the host key, validly signed and in date. It
then keeps the wrapped certificate's two files in the store as they
came, as `host-credential.tpm` and `host-cert.enc`, in place of any that
were there. The decrypted certificate is not kept.

A wrapped certificate opens as often as it is given, for as long as the
TPM's endorsement seed lasts.

The credential says which EK it was made for, by the size of its
secret, so nothing need be told of the request.

`cayk host agent` gives sshd the certificate when it next starts, as
[Setting up a host](#setting-up-a-host) describes: it has the TPM open
the wrapped certificate in the store, as `import` did, and checks again
that it is for the host key and in date.

## What a request does not prove

- **Which host this is.** The EK's certificate names a TPM, not a host.
  The name in the request is the host's own word, and the CA decides the
  principals.
- **That nobody else can use the key.** Whoever is root on the host can
  sign with it, since its authorization is empty. They cannot take the
  key elsewhere.
- **Anything, before the wrapped certificate is opened.** See [Why the
  certificate must be wrapped](#why-the-certificate-must-be-wrapped).
