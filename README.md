# Certificate-based Authentication on YubiKeys (CAYK)

Make hardware-bound, certificate-based authentication a piece of cayk
(pronounced "cake"). This is almost completely blind vibe-coded for my
own use. Your mileage may vary.

The hardware requirements are:
* TPM 2.0 or YubiKey 4 and newer for the offline CA
* TPM 2.0 for host SSH certificates
* TPM 2.0 or YubiKey 4 and newer for user SSH certificates

YubiKeys have only been tested with a YubiKey 5 (firmware 5.7.1).

## Usage

Designate a dedicated, offline host as a "sneakernet" CA and manually
shuttle requests to and responses from this host. This is intended for
personal use and an intentionally manual operation.

### Sneakernet CA

The CA can use a TPM or YubiKey 4 or later to store the CA private
key. Its commands use a YubiKey unless given `--tpm`.

`cayk ca init` initializes the CA with a private key generated on the
YubiKey or in the TPM. On a YubiKey this **erases its PIV applet** and
generates a P-384 key in slot 9C. `cayk ca init --tpm` uses the
strongest ECDSA curve the TPM supports, up to P-521.

`cayk ca public-key` prints the authority's public key to use when
configuring trusts.

`cayk ca verify` verifies and prints an attested request.

`cayk ca sign` verifies a host's or user's request, signs a
certificate for it, and wraps it to the requesting TPM or YubiKey.

#### NixOS Module

This flake includes a NixOS module that can be used to install cayk on
the CA:

```nix
{
  imports = [ cayk.nixosModules.cayk ];

  # Install Cayk CLI (e.g. on offline CA host)
  programs.cayk.enable = true;

  # Needed if CA is using a YubiKey
  services.pcscd.enable = true;
}
```

### SSH User Certificates

The user's key is stored in PIV slot 9A of a YubiKey or in a TPM. Cayk
requires the YubiKey key to have already been generated, but a TPM key
is generated when first needed.

`cayk user agent` will start an SSH-agent that signs with that key,
and offers its public key and, once imported, its certificate.

`cayk user request` exports an attested user cert request for cayk CA.

`cayk user import` unwraps the certificate from the CA to verify it
and stores it for `cayk user agent` to use.

#### Home Manager Module

This flake includes a home-manager module to configure the user agent:

```nix
{ config, ... }:
{
  imports = [ cayk.homeModules.cayk ];

  #
  # Enable cayk SSH agent for the user's key
  #
  services.cayk.enable = true;

  programs.ssh.settings."*".IdentityAgent =
    config.services.cayk.identityAgent;
}
```

[The home-manager module](docs/home-manager-module.md) lists its
options.

### SSH Host Certificates

Enabling the NixOS module will automatically generate a TPM-protected
SSH host key, but generating a request and importing the response are
manual. sshd offers the certificate once the agent is restarted and
sshd is reloaded after the import, or after the next boot:

```bash
sudo systemctl restart cayk-host-agent
```

```bash
sudo systemctl reload sshd
```

`cayk host request` exports an attested host cert request for cayk CA.

`cayk host import` unwraps the certificate from the CA to verify it
and stores it wrapped for `cayk host agent` to use.

#### NixOS Module

This flake includes a NixOS module to configure the host agent:

```nix
{
  imports = [ cayk.nixosModules.cayk ];

  services.openssh.enable = true;

  #
  # Enable cayk-managed SSH host key and agent
  # (also installs the Cayk CLI)
  #
  services.cayk.host.enable = true;
}
```

[The NixOS module](docs/nixos-module.md) lists its options.

## Testing

Run all cayk unit tests, on Linux or a Mac:

```bash
nix build -L .#cayk
```

The NixOS VM testing framework is used to implement end-to-end testing
of ca, host, and user functionality using virtualized TPMs. These
checks need Linux with KVM, and exist for `aarch64-linux` too.

Test `cayk ca`:

```bash
nix build -L .#checks.x86_64-linux.ca
```

Test NixOS `services.cayk.host` module:

```bash
nix build -L .#checks.x86_64-linux.host
```

Test Home Manager `services.cayk` module:

```bash
nix build -L .#checks.x86_64-linux.user
```

Test end-to-end functionality between ca, hosts and an SSH client:

```bash
nix build -L .#checks.x86_64-linux.end-to-end
```
