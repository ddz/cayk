# The NixOS module

The repository's flake has a NixOS module, `nixosModules.cayk`, with
two parts:

- `programs.cayk` puts `cayk` on the system's path, and does nothing
  else. It is all that a machine that is a certificate authority needs
  of the module.
- `services.cayk.host` has sshd use a host key in the host's TPM, which
  `cayk host` keeps, in place of host keys in files. It turns the first
  part on.

This document lists the options of both and says what the module sets
up for them. [Host certificate requests](host-certificate-request.md)
describes what `cayk host` does, and [the certificate
authority](certificate-authority.md) what `cayk ca` does. A user's
agent is not this module's but [the home-manager
module](home-manager-module.md)'s.

## Using the module

In a flake that has this one as the input `cayk`, a host whose host key
is in its TPM:

```nix
{
  imports = [ cayk.nixosModules.cayk ];
  services.openssh.enable = true;
  services.cayk.host.enable = true;
}
```

A machine that is a certificate authority and no host of cayk's:

```nix
{
  imports = [ cayk.nixosModules.cayk ];
  programs.cayk.enable = true;
}
```

`nixosModules.default` is the same module. Importing it changes nothing
until one of the two is turned on.

## `programs.cayk`

| Option | Type | Unless given |
| --- | --- | --- |
| [`enable`](#programscaykenable) | boolean | `false` |
| [`package`](#programscaykpackage) | package | The flake's `cayk` |

### `programs.cayk.enable`

Whether `cayk` is on the system's path, in
`environment.systemPackages`, for `cayk ca` and `cayk host` run by
hand. `services.cayk.host.enable` turns it on.

It turns on nothing else. An authority whose key is on a YubiKey also
needs `services.pcscd.enable`.

### `programs.cayk.package`

The cayk to install, which is also the one the host's agent runs. The
flake's module gives it the flake's own `cayk`, built with the
configuration's `pkgs`, as a default that any definition replaces.

## `services.cayk.host`

| Option | Type | Unless given |
| --- | --- | --- |
| [`enable`](#servicescaykhostenable) | boolean | `false` |
| [`store`](#servicescaykhoststore) | path | `/var/lib/cayk/host` |
| [`key`](#servicescaykhostkey) | path or null | `null` |
| [`certificate`](#servicescaykhostcertificate) | path or null | `null` |
| [`generateKey`](#servicescaykhostgeneratekey) | boolean | `true` |
| [`replaceHostKeys`](#servicescaykhostreplacehostkeys) | boolean | `true` |

### `services.cayk.host.enable`

Whether sshd uses a host key in the TPM. It needs
`services.openssh.enable`, and a configuration without that is refused
when it is built. [What it sets up](#what-servicescaykhost-sets-up) is
below.

### `services.cayk.host.store`

The folder `cayk host` keeps the host key and its wrapped certificate
in. Neither is of use away from the TPM, but the host key is lost with
the folder.

The agent is given it with `--store`. The commands run by hand are
not: for another folder than `/var/lib/cayk/host` they take `--store`
or `CAYK_HOST_STORE` themselves.

### `services.cayk.host.key`

The host key's file, as `cayk host generate` made it, when it is kept
with the host's configuration and not in the store.

```nix
{
  services.cayk.host.key = ./web1-host-key.pem;
}
```

A path in the configuration's source is copied to the Nix store, where
anyone on the host reads it. That gives nothing away: the file is of
use to this host's TPM alone. A path that is text, as
`"/etc/cayk/host-key.pem"` is, is left where it is.

With it:

- The agent is given the file with `--key`.
- The host generates no key, whatever `generateKey` says.
- `CAYK_HOST_KEY` names the file in the system's environment, for
  `cayk host` run by hand. sudo does not pass the variable on, so under
  sudo the option does: `sudo cayk host request --key
  "$CAYK_HOST_KEY"`.
- A configuration with another key starts the agent and sshd again when
  the host switches to it.

The key is made on the host, since its TPM makes it, before there is a
file to name: `cayk host generate --key web1-host-key.pem`. [The key
and the certificate in the
configuration](host-certificate-request.md#the-key-and-the-certificate-in-the-configuration)
has the whole of it.

### `services.cayk.host.certificate`

The host key's wrapped certificate, `host-<name>-cert.zip` as `cayk ca
sign` made it, for sshd to offer in place of any that `cayk host
import` kept in the store.

```nix
{
  services.cayk.host.certificate = ./host-web1.example.com-cert.zip;
}
```

It is copied to the Nix store as `key` is, and only this host's TPM
opens it. The agent is given the file with `--certificate`, and no
`cayk host import` is run for it. A configuration with another
certificate starts the agent and sshd again when the host switches to
it.

One that does not open, has expired or is for another key is not
offered, and sshd has the key without it. `systemctl status
cayk-host-agent` and the comment in `/run/cayk/sshd.conf` say why.

It may be given without `key`, for a certificate of the store's key,
and `key` without it.

### `services.cayk.host.generateKey`

Whether the TPM generates the host key when the host starts and has
none, as sshd does for host keys in files. The key is generated in the
store, before the agent starts, and a key that is there is left as it
is.

Without it, the agent is not started until `cayk host generate` has
been run and the store has a `host-key.pem`, and sshd has no host key
from the TPM until then.

It does nothing when `key` is given.

### `services.cayk.host.replaceHostKeys`

Whether the key in the TPM is the host's only host key.

When it is, `services.openssh.hostKeys` no longer has its default, so
sshd neither generates nor offers the RSA and Ed25519 keys in
`/etc/ssh`. It still offers any that the configuration names there
besides. Tools that decrypt secrets with
`/etc/ssh/ssh_host_ed25519_key`, as agenix and sops-nix can, then need
that key named in `services.openssh.hostKeys`, or this option turned
off.

When it is off, sshd offers the key in the TPM beside its others.

## What `services.cayk.host` sets up

- **A service, `cayk-host-agent`**, which runs `cayk host agent` as
  root, with `/run/cayk` as its folder. systemd makes that folder for
  the service and removes it when the service stops. The service is
  started with the host, after `tpm2.target`, and started again 2
  seconds after it ends, however it ends.
- **sshd's configuration**, which includes `/run/cayk/sshd.conf`. The
  agent writes that file when it starts: it names the agent's socket,
  the host key and, when there is one to offer, the certificate.
- **sshd after the agent.** `sshd.service` wants the agent and is
  ordered after it. With `services.openssh.startWhenNeeded`, each
  connection's `sshd@` is, and the socket is not held back.
- **No host keys in files**, with `replaceHostKeys`, and then no
  generating of them either: `services.openssh.generateHostKeys` is
  off unless the configuration says otherwise.
- **`cayk` on the system's path**, as `programs.cayk.enable` does.
- **`CAYK_HOST_KEY`** in the system's environment, when `key` is
  given.

sshd starts whether or not the agent does. If the TPM or the host key
is gone and sshd was given no other host key, it has none, and the
host cannot be reached over SSH.

The commands that are run by hand are still run by hand: `cayk host
request`, and `cayk host import` for a certificate that the
configuration does not hold. After an import, sshd offers the new
certificate once the agent is started again and sshd is reloaded:

```bash
sudo systemctl restart cayk-host-agent
```

```bash
sudo systemctl reload sshd
```

What the agent printed when it started is in the journal:

```bash
journalctl -u cayk-host-agent
```
