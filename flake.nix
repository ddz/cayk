{
  description = "Cayk";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      pkgs = nixpkgs.legacyPackages.aarch64-darwin;
    in
    {
      # Xcode is not in the Nix store, so this selects the installed copy. NoCC
      # keeps Nix's compiler and SDK variables out of xcodebuild.
      devShells.aarch64-darwin.macos = pkgs.mkShellNoCC {
        # ykman, for reading a YubiKey's state before and after a test on hardware.
        packages = [ pkgs.yubikey-manager ];

        shellHook = ''
          unset SDKROOT
          export DEVELOPER_DIR=/Applications/Xcode-beta.app/Contents/Developer
        '';
      };
    };
}
