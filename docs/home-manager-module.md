# The home-manager module

The repository's flake has a
[home-manager](https://github.com/nix-community/home-manager) module,
`homeModules.cayk`, with two parts:

- `programs.cayk` puts `cayk` on the user's path, and does nothing
  else.
- `services.cayk` runs `cayk user agent` for the user, as a systemd
  user service on Linux and a launchd agent on a Mac. It turns the
  first part on.

This document lists the options of both and says what the module sets
up for them. [cayk user](cayk-user.md) describes what `cayk user` and
its agent do. A host's agent is not this module's but [the NixOS
module](nixos-module.md)'s.

## Using the module

In a flake that has this one as the input `cayk`:

```nix
{ config, ... }:
{
  imports = [ cayk.homeModules.cayk ];

  services.cayk.enable = true;

  # ssh looks in the agent for every host.
  programs.ssh.settings."*".IdentityAgent = config.services.cayk.identityAgent;
}
```

`homeModules.default` is the same module. Importing it changes nothing
until one of the two is turned on.

The module writes no `IdentityAgent` line itself, since which hosts
the agent is for is the user's to say.
[`identityAgent`](#servicescaykidentityagent) is the socket to name in
one.

## `programs.cayk`

| Option | Type | Unless given |
| --- | --- | --- |
| [`enable`](#programscaykenable) | boolean | `false` |
| [`package`](#programscaykpackage) | package | The flake's `cayk` |

### `programs.cayk.enable`

Whether `cayk` is on the user's path, in `home.packages`, for `cayk
user` and `cayk ca` run by hand. `services.cayk.enable` turns it on.

### `programs.cayk.package`

The cayk to install, which is also the one the agent runs. The
flake's module gives it the flake's own `cayk`, built with the
configuration's `pkgs`, as a default that any definition replaces.

## `services.cayk`

| Option | Type | Unless given |
| --- | --- | --- |
| [`enable`](#servicescaykenable) | boolean | `false` |
| [`tpm`](#servicescayktpm) | boolean | `false` |
| [`store`](#servicescaykstore) | string | `"${config.xdg.dataHome}/cayk/user"` |
| [`socket`](#servicescayksocket) | string or null | `null` |
| [`hold`](#servicescaykhold) | string or null | `null` |
| [`askpass`](#servicescaykaskpass) | string or null | `null` |
| [`identityAgent`](#servicescaykidentityagent) | string, read and not set | The agent's socket |

### `services.cayk.enable`

Whether `cayk user agent` runs for the user, as an SSH agent for the
user's keys on YubiKeys. [What it sets up](#what-servicescayk-sets-up)
is below.

### `services.cayk.tpm`

Whether the user's key is in this machine's TPM in place of one on a
YubiKey, which is `cayk user agent --tpm`. The TPM generates the key
when the agent first starts, and `cayk user request --tpm` and `cayk
user import --tpm` ask for its certificate and keep it. [A key in a
TPM](cayk-user.md#a-key-in-a-tpm) says how such a key differs.

It is for Linux alone, and a configuration for a Mac that has it,
with `enable`, is refused when it is built. The user must be able to
open `/dev/tpmrm0`, as a member of the group `tss` can on NixOS with
`security.tpm2.enable`.

### `services.cayk.store`

The folder `cayk user` keeps each key's public key and certificate in,
which the agent offers. The agent is always given it, with `--store`.

Another folder than the default is named for the commands run by hand
too, with `CAYK_USER_STORE` in the session's variables.

### `services.cayk.socket`

The path of the agent's socket, which the agent is given with
`--socket`.

```nix
{
  services.cayk.socket = "/home/alice/.ssh/cayk-agent.sock";
}
```

Unless given, it is where `cayk user agent` answers by itself:
`$XDG_RUNTIME_DIR/cayk/user-agent.sock` on Linux, and `agent.sock` in
the store on a Mac.

### `services.cayk.hold`

How long the agent keeps a YubiKey it offered or signed with, as in
`"5m"` or `"30s"`, which the agent is given with `--hold`. In that
time no other program can open the YubiKey, and a slot whose PIN
policy is once asks for no PIN again.

Unless given, it is the agent's own 5 minutes. `"0"` lets go after
every use. [Holding the YubiKey](cayk-user.md#holding-the-yubikey)
says what else has the agent let go.

### `services.cayk.askpass`

The program the agent asks for a YubiKey's PIN with, which is
`SSH_ASKPASS` in the agent's environment. With the flake's own
`gnome-ssh-askpass4`, which GNOME Shell shows:

```nix
{ pkgs, ... }:
{
  services.cayk.askpass = "${
    cayk.packages.${pkgs.stdenv.hostPlatform.system}.gnome-ssh-askpass4
  }/libexec/gnome-ssh-askpass4";
}
```

The agent a service starts has no terminal to ask on. So with none
named, and no `ssh-askpass` on a display the agent knows of, a
signature that takes the PIN is refused. [The PIN and the
touch](cayk-user.md#the-pin-and-the-touch) says how the agent asks.

### `services.cayk.identityAgent`

The agent's socket as `ssh`'s configuration is to name it, for an
`IdentityAgent` line. It is read and not set: the module gives it the
value of `socket`, or else where the agent answers by itself, which on
Linux is written as `${XDG_RUNTIME_DIR}/cayk/user-agent.sock` for
`ssh` to fill in.

For every host:

```nix
{ config, ... }:
{
  programs.ssh.settings."*".IdentityAgent = config.services.cayk.identityAgent;
}
```

An older home-manager has
`programs.ssh.matchBlocks."*".identityAgent` where a newer one has
`settings`. The output of [`cayk user
config`](cayk-user.md#configuring-ssh), included in `ssh`'s
configuration, does as well, and names each key's files besides.

It has its value whether or not `enable` is on.

## What `services.cayk` sets up

- **On Linux, a systemd user service, `cayk-user-agent`**, which is
  started with the user's session and started again 2 seconds after it
  fails. Its reload sends the agent a hangup signal, which has it let
  go of every YubiKey.
- **On a Mac, a launchd agent, `cayk-user-agent`**, which is started
  when it is loaded and kept running. What the agent prints goes to
  `~/Library/Logs/cayk-user-agent.log`.
- **`cayk` on the user's path**, as `programs.cayk.enable` does.
- **`CAYK_USER_STORE`** in the session's variables, when `store` is
  not the default.

It does not set up `pcscd`, through which the agent reaches a YubiKey
on Linux. That is the system's to run and not home-manager's: on
NixOS, `services.pcscd.enable`. Nor does it write anything of `ssh`'s
configuration.

The commands that are run by hand are still run by hand: `cayk user
request` and `cayk user import`.

On Linux, to have the agent give a YubiKey over to another program,
and to read what it printed:

```bash
systemctl --user reload cayk-user-agent
```

```bash
journalctl --user -u cayk-user-agent
```
