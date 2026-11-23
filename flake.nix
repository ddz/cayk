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

      # For working on the scripts in ./scripts.
      devShells = forAllSystems (pkgs: {
        scripts = pkgs.mkShellNoCC {
          packages = [ (scriptsPython pkgs) ];
        };
      });
    };
}
