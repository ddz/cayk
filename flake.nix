{
  description = "Cayk";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      # The certificate authority runs wherever one does, so it is not tied to the Mac.
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # The certificate authority in ./ca. It reaches a YubiKey through PC/SC, which is a system
      # framework on a Mac and pcsclite, with pcscd running, on Linux.
      ca =
        pkgs:
        pkgs.buildGoModule {
          pname = "cayk-ca";
          version = "0";
          # ./ca/certs holds the pinned certificates, which caykd shares.
          src = ./ca;
          subPackages = [
            "."
            "internal/request"
          ];
          vendorHash = "sha256-TQSrfPWE/pVCDDVV+UZfyMEjUm2zA1lsl6DTeofG0iY=";
          nativeBuildInputs = nixpkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.pkg-config ];
          buildInputs = nixpkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.pcsclite ];
          meta = {
            description = "Certificate authority for Cayk's certificate requests";
            mainProgram = "ca";
          };
        };
    in
    {
      # `nix run .#ca -- public-key` runs any of the authority's commands.
      packages = forAllSystems (pkgs: {
        ca = ca pkgs;
      });

      # `nix run .#verify -- request.zip` verifies a saved certificate request offline, and
      # `nix run .#sign -- -I identity -n principals request.zip` verifies it and signs a
      # certificate with the key in PIV slot 9C of a YubiKey. See docs/certificate-request.md.
      apps = forAllSystems (pkgs: {
        sign = {
          type = "app";
          program = "${
            pkgs.writeShellApplication {
              name = "cayk-sign-request";
              text = ''exec ${ca pkgs}/bin/ca sign "$@"'';
            }
          }/bin/cayk-sign-request";
          meta.description = "Verify a Cayk certificate request and sign a certificate for it";
        };
        verify = {
          type = "app";
          program = "${
            pkgs.writeShellApplication {
              name = "cayk-verify-request";
              text = ''exec ${ca pkgs}/bin/ca verify "$@"'';
            }
          }/bin/cayk-verify-request";
          meta.description = "Verify a Cayk certificate request offline";
        };
      });

      devShells = forAllSystems (pkgs: {
        # For working on the certificate authority in ./ca: Go, and what cgo links.
        ca = pkgs.mkShell {
          inputsFrom = [ (ca pkgs) ];
          packages = [ pkgs.gopls ];
        };
      });
    };
}
