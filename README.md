# Certificate-based Authentication on YubiKeys (CAYK)

Make hardware-bound, certificate-based authentication a piece of cayk
(pronounced "cake"). This is completely blind vibe-coded for my own
use cases.  Your mileage may vary.

The hardware requirements are:
* YubiKey 4 or newer for the offline CA YubiKey
* TPM2.0 on Linux hosts

## Usage

### NixOS

Import this flake and enable in a NixOS configuration:

```
{
  imports = [ cayk.nixosModules.cayk ];

  #
  # Enable Cayk-managed SSH host key
  # (requires services.openssh.enable to be true)
  #
  services.cayk.host.enable = true;

  # Install Cayk CLI (e.g. on offline CA host)
  programs.cayk.enable = true;
}
```

### Offline CA

The CA is designed to be run on a separate air-gapped host. It can use
a TPM2 or YubiKey 4 or later to store the CA private key. Certificate
signing requests and responses must be manually copied to/from it.

`cayk ca init` initializes the CA using a private key generated in a
TPM2 or YubiKey 4+ PIV applet.

`cayk ca verify` verifies and prints an attested request.

`cayk ca sign` verifies a host's request, signs a host certificate,
and wraps it to the requesting host's TPM.

### SSH Host Certificates

Enabling NixOS module will automatically generate a TPM-protected SSH
host key, but generating a request and importing the response are
manual. Cayk will automatically configure sshd to use the certificate
after it is imported.

`cayk host request` exports an attested host cert request for Cayk CA.

`cayk host import` checks and unwraps the certificate from the CA and
stores it wrapped for `cayk host agent` to provide to sshd.

## Tests

The NixOS VM testing framework is used to implement end-to-end testing
of ca and host functionality using virtualized TPMs.

Test `cayk ca`:
```
$ nix build -L .#checks.x86_64-linux.ca
```

Test NixOS `services.cayk.host` module:
```
$ nix build -L .#checks.x86_64-linux.host
```

Test end-to-end functionality between ca and host:
```
$ nix build -L .#checks.x86_64-linux.end-to-end
```
