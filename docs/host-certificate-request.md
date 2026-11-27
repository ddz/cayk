# Host certificate requests

A host certificate request is what a host hands an SSH certificate
authority (CA) so that it can certify a host key that
[tpm2-pkcs11](https://github.com/tpm2-software/tpm2-pkcs11) keeps in the
host's TPM. [`cayk host`](../internal/host), which runs on the host,
makes the request and takes the CA's reply:

```
cayk host request --token label --key-label label [options]
cayk host accept [options] host-<name>-reply.zip
```

A request says that the key was generated in a TPM and cannot leave it.
Unlike a [user certificate request](user-certificate-request.md), which
a YubiKey attests, it cannot show by itself which TPM that is, so the CA
answers with a certificate that only the TPM the request names can read.
One file goes to the CA and one comes back, and neither needs a network.

[`cayk ca`](../internal/ca), the certificate authority in this
repository, verifies a request and signs it with `cayk ca sign`, which
saves the reply. See [Signing a request](#signing-a-request). Both
programs read and write the files with the package
[`hostrequest`](../internal/hostrequest).

The format has no version field yet. It may change before Cayk 1.0.

## Why a reply must be wrapped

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
reply: the certificate, encrypted with a key that is in such a
credential. A request that names a real TPM's EK and an AK that is
somewhere else verifies, and its certificate is signed, but nothing can
read it.

## Setting up a host

A host key in a tpm2-pkcs11 token, made as that project describes:

```bash
tpm2_ptool init
```

```bash
tpm2_ptool addtoken --pid 1 --label ssh --sopin <SO PIN> --userpin <PIN>
```

```bash
tpm2_ptool addkey --label ssh --key-label host --algorithm ecc256 --userpin <PIN>
```

The public key, where sshd and `cayk host accept` read it:

```bash
ssh-keygen -D /usr/lib/x86_64-linux-gnu/libtpm2_pkcs11.so.1 > /etc/ssh/ssh_host_tpm_key.pub
```

sshd has no option to load a host key from a PKCS#11 library. It reaches
the key through an agent that did, which `HostKeyAgent` names:

```
HostKey /etc/ssh/ssh_host_tpm_key.pub
HostCertificate /etc/ssh/ssh_host_tpm_key-cert.pub
HostKeyAgent /run/ssh-host-agent/agent.sock
```

That agent is an `ssh-agent` on that socket, to which `ssh-add -s` added
the library with the token's PIN. Since sshd must start unattended, the
PIN is in a file that only root reads. So the PIN keeps nobody out who
is root on the host. What the TPM gives is that the key cannot be copied
off it.

## Making a request

```bash
cayk host request --token ssh --key-label host --pin-file /etc/ssh/tpm_pin
```

It prints the host key's fingerprint and the EK's, and saves
`host-<name>.zip`, where `<name>` is the host's name, or what `--name`
gives.

| Option | Meaning |
| --- | --- |
| `--token`, `--key-label` | The token and the key in it |
| `--pin-file` | The file holding the token's user PIN. A token with an empty PIN needs none |
| `--store` | The tpm2-pkcs11 store, when it is not where `tpm2_ptool` looks |
| `--parent` | The persistent handle of the token's primary key, as in `0x81000001`, when the export does not tell it |
| `--name` | The host's name in the request |
| `--output` | The file to save |
| `--tpm` | The TPM's device, `/dev/tpmrm0` unless given |
| `--ek` | The endorsement key to use: `ecc`, `rsa`, or `auto` for the one the TPM holds a certificate for, ECC first |
| `--ek-cert` | The EK's certificate, in PEM or DER, from the TPM's maker, when the TPM does not hold it |

What it does:

1. Runs `tpm2_ptool export`, which comes with tpm2-pkcs11, for the key's
   public and private areas and its authorization. PKCS#11 has no call
   to certify a key, so the key is loaded beside the token. The private
   area stays wrapped by the TPM.
2. Reads the EK's certificate from the TPM, and has the TPM make the EK
   from the TCG's standard template, which must give the key the
   certificate is for.
3. Has the TPM make the AK: a primary key in the endorsement hierarchy,
   ECDSA on P-256, restricted to signing. A TPM makes the same primary
   key from the same template each time, so `cayk host` keeps no file
   between a request and its reply.
4. Loads the host key under the token's primary key, and has the AK
   certify it with `TPM2_Certify`.

It needs root, or else to read the token's store, the PIN and the TPM's
device. It takes the endorsement hierarchy's authorization to be empty.

`tpm2_ptool` takes the PIN only as an argument, so while it runs, the
PIN is in the host's process list.

## The files

`host-<name>.zip` holds five files at its top level, stored without
compression:

| File | What it is | Who vouches for it |
| --- | --- | --- |
| `host-<name>.pub` | The SSH public key, with the host's name as its comment | Nobody yet: this is what the CA signs |
| `host-<name>-ek.pem` | The EK's certificate, then any of its issuers' that the TPM holds | The TPM's maker |
| `host-<name>-key.tpm` | The host key's public area, a `TPM2B_PUBLIC` | The AK, by the certification |
| `host-<name>-ak.tpm` | The AK's public area, a `TPM2B_PUBLIC` | Nobody: the reply settles it |
| `host-<name>-certify.tpm` | The certification: a `TPM2B_ATTEST`, then a `TPMT_SIGNATURE` | The AK |

The certification's qualifying data is the SHA-256 of the ASCII text
`cayk-request-v1`, a zero byte, and the public key file, byte for byte.
So the host's name in that file cannot be changed on the way.

## Verifying a request

`cayk ca verify` does this for a saved request, with no network, and
prints what it attests. `cayk ca sign` makes the same checks before it
signs:

```bash
nix run .#verify -- --tpm-ca makers.pem host-web1.example.com.zip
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
nix run .#sign -- --tpm-ca makers.pem -h -I web1.example.com -n web1.example.com -V +52w host-web1.example.com.zip
```

`cayk ca sign` signs a host's request as it does a
[user's](user-certificate-request.md#4-sign), with `ssh-keygen` and the
authority's key in PIV slot 9C, and numbers the certificate from the
same ledger. What differs:

- **`-h` is required**, so that the certificate is a host's. Without it
  `ssh-keygen` would make a user's certificate for the host key, and
  with no `-n` one for every user name.
- **A run signs hosts' requests or YubiKeys', not both**, since `-h`
  holds for every request of a run.
- **The certificate is saved only in the reply**,
  `host-<name>-reply.zip`, beside the request. Until the TPM opens the
  reply, nothing has shown that the request's keys are in a TPM at all,
  so a CA must not hand the certificate out any other way.
- **A request can be signed again**, which is how a host's certificate
  is renewed. The new certificate is for the same key, and only the same
  TPM reads it.
- **The principals are the CA's to decide.** The name in the request is
  the host's own word, which `cayk ca` prints and does not use.

The ledger's line for a host has `host`, the name the host gave,
`endorsementKey`, the fingerprint that names its TPM, and `tpmClock`, in
place of a YubiKey's fields. A certificate is recorded when it is
signed, whether or not its reply is ever opened.

## The reply

`host-<name>-reply.zip` holds two files:

| File | What it is |
| --- | --- |
| `host-<name>-credential.tpm` | A `TPM2B_ID_OBJECT`, then a `TPM2B_ENCRYPTED_SECRET`, as `TPM2_MakeCredential` makes them |
| `host-<name>-cert.enc` | The certificate, encrypted |

The credential is made for the EK in the certificate, as the standard
template has it, and for the AK's name. What it holds is 32 random
bytes, a key that is used once. The certificate, as `ssh-keygen` wrote
its file, is encrypted under that key with AES-256-GCM, with the ASCII
text `cayk-reply-v1` as additional data. The file is the 12-byte nonce,
then the ciphertext and tag.

## Accepting a reply

```bash
cayk host accept --authority /etc/ssh/ca.pub host-web1.example.com-reply.zip
```

| Option | Meaning |
| --- | --- |
| `--public-key` | The host key's public key file, `/etc/ssh/ssh_host_tpm_key.pub` unless given |
| `--certificate` | The file to save, the public key file's name ending `-cert.pub` unless given |
| `--authority` | The CA's public key file. When given, the certificate must be signed by that key |
| `--tpm`, `--ek` | As for `request`. `--ek` must name the key the request used when the TPM holds no certificate to tell it by |

It has the TPM make the EK and the AK again and open the credential with
`TPM2_ActivateCredential`, decrypts the certificate, and checks that it
is a host certificate for the key in the public key file, validly signed
and in date. It then replaces the certificate file in one step. It does
not reload sshd, which offers the new certificate once that is done.

A reply opens as often as it is given, for as long as the TPM's
endorsement seed lasts.

## What a request does not prove

- **Which host this is.** The EK's certificate names a TPM, not a host.
  The name in the request is the host's own word, and the CA decides the
  principals.
- **That nobody else can use the key.** Whoever is root on the host can
  sign with it, since the PIN is there to read. They cannot take the key
  elsewhere.
- **Anything, before the reply is opened.** See [Why a reply must be
  wrapped](#why-a-reply-must-be-wrapped).

## Checked, and not yet

Checked on 2026-11-26, on a Mac, in `cayk host`'s tests: `request` and
`accept` against a simulated TPM (the TCG's reference implementation, as
go-tpm-tools builds it), with a made-up maker certifying its EK, a
made-up `tpm2_ptool`, and `hostrequest` as the CA. That covers an ECC EK
whose certificate is in the TPM, an RSA EK whose certificate is in a
file, a reply to a request with a forged AK, which the TPM does not
open, and the requests and certificates that are refused. `nix build`
runs them.

Also in `cayk ca`'s tests: `cayk ca sign` and `cayk ca verify` with
made-up requests whose keys are in memory, and a reply opened as a TPM
opens one, by code written for the tests from the TPM's specification.
`ssh-keygen` signs the host certificate through `cayk ca`'s agent.

Not yet checked:

- `cayk ca sign` and `cayk host accept` together. Each was tested
  against the same package, with the other's part played by the test,
  since `cayk ca` needs a YubiKey and `cayk host` a TPM.
- Anything on a real TPM, or on Linux, where `cayk host` was only
  compiled.
- `tpm2_ptool export` itself. What it writes and prints was read from
  its source: the areas as `.pub` and `.priv`, the primary key as a
  serialized `ESYS_TR` in `.tr`, and the authorizations as YAML. How
  `cayk host` reads the handle out of the `.tr` file is from memory of
  that format, and `--parent` is there in case it is wrong.
- A real EK certificate. Some name their key as RSA-OAEP, which Go's
  `crypto/x509` does not read, and `cayk host` refuses those.
- A TPM whose EK was made from a template other than the standard one,
  which `cayk host` refuses.
- sshd with `HostKeyAgent` and a tpm2-pkcs11 key. The configuration
  above is from the two projects' documentation.
