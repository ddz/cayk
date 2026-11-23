{
  description = "Cayk";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      # The scripts run wherever a certificate authority does, so they are not tied to the Mac.
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # What the scripts in ./scripts import.
      scriptsPython = pkgs: pkgs.python3.withPackages (ps: [ ps.cryptography ]);

      macPkgs = nixpkgs.legacyPackages.aarch64-darwin;
    in
    {
      # `nix run .#verify -- request.zip` verifies a saved certificate request offline. See
      # docs/certificate-request.md.
      apps = forAllSystems (pkgs: {
        verify = {
          type = "app";
          program = "${
            pkgs.writeShellApplication {
              name = "cayk-verify-request";
              runtimeInputs = [ (scriptsPython pkgs) ];
              text = ''exec python3 ${./scripts/verify-request.py} "$@"'';
            }
          }/bin/cayk-verify-request";
          meta.description = "Verify a Cayk certificate request offline";
        };
      });

      devShells =
        nixpkgs.lib.recursiveUpdate
          # For working on the scripts in ./scripts.
          (forAllSystems (pkgs: {
            scripts = pkgs.mkShellNoCC {
              packages = [ (scriptsPython pkgs) ];
            };
          }))
          {
            # Xcode is not in the Nix store, so this selects the installed copy. NoCC
            # keeps Nix's compiler and SDK variables out of xcodebuild.
            aarch64-darwin.macos = macPkgs.mkShellNoCC {
              # ykman, for reading a YubiKey's state before and after a test on hardware.
              packages = [ macPkgs.yubikey-manager ];

              shellHook = ''
                unset SDKROOT
                export DEVELOPER_DIR=/Applications/Xcode-beta.app/Contents/Developer
              '';
            };
          };
    };
}
