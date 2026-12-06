# Certificate-based Authentication on YubiKeys (CAYK)

Make hardware-bound, certificate-based authentication a piece of cayk
(pronounced "cake"). This is almost completely blind vibe-coded for my
own use. Your mileage may vary.

The hardware requirements are:
* TPM 2.0 or YubiKey 4 and newer for the offline CA YubiKey
* TPM 2.0 for host SSH certificates
* TPM 2.0 or YubiKey 4 and newer for user SSH certificates

## Usage

Designate an dedicated host as a "sneakernet" CA and manually shuttle
requests to and responses from this host. This is intended for
personal use and an intentionally manual operation.

### Sneakernet CA

The CA is designed to be run on an offline, air-gapped host. It can
use a TPM or YubiKey 4 or later to store the CA private
key. Certificate signing requests and responses must be manually
copied to/from it.

`cayk ca init` initializes the CA using a private key generated in a
TPM or YubiKey 4+ PIV applet using the strongest ECDSA curve
supported.

`cayk ca public-key` prints the authority's public key to use when
configuring trusts.

`cayk ca verify` verifies and prints an attested request.

`cayk ca sign` verifies a host's request, signs a host certificate,
and wraps it to the requesting host's TPM or user's TPM or YubiKey.

### SSH User Certificates

`cayk user agent` will start an SSH-agent that signs using the
cayk-managed public key or certificate once imported.

`cayk user request` exports an attested user cert request for cayk CA.

`cayk user import` unwraps the certificate from the CA to verify it
and stores it wrapped for `cayk user agent` to use.

#### Home Manager Module

This flake includes a home-manager module to configure the user agent:

```
{ config, ... }:
{
  imports = [ cayk.homeModules.cayk ];

  #
  # Enable cayk-managed SSH user key and agent
  #
  services.cayk.enable = true;

  programs.ssh.settings."*".IdentityAgent =
    config.services.cayk.identityAgent;
}
```

### SSH Host Certificates

Enabling NixOS module will automatically generate a TPM-protected SSH
host key, but generating a request and importing the response are
manual. Cayk will automatically configure sshd to use the certificate
after it is imported.

`cayk host request` exports an attested host cert request for cayk CA.

`cayk host import` unwraps the certificate from the CA to verify it
and stores it wrapped for `cayk host agent` to use.

#### NixOS Module

This flake includes a NixOS module to configure the host agent:

```
{
  imports = [ cayk.nixosModules.cayk ];

  #
  # Enable cayk-managed SSH host key and agent
  # (requires services.openssh.enable to be true)
  #
  services.cayk.host.enable = true;

  # Install Cayk CLI (e.g. on offline CA host)
  programs.cayk.enable = true;
}
```

## Testing

Run all cayk unit tests:
```
$ nix build -L .#checks.x86_64-linux.cayk
```

The NixOS VM testing framework is used to implement end-to-end testing
of ca, host, and user functionality using virtualized TPMs.

Test `cayk ca`:
```
$ nix build -L .#checks.x86_64-linux.ca
```

Test NixOS `services.cayk.host` module:
```
$ nix build -L .#checks.x86_64-linux.host
```

Test Home Manager `services.cayk` module:
```
$ nix build -L .#checks.x86_64-linux.user
```

Test end-to-end functionality between ca and host:
```
$ nix build -L .#checks.x86_64-linux.end-to-end
```
