{
  description = "Cayk";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      # cayk runs wherever a certificate authority or a host does, so it
      # is not tied to the Mac.
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # cayk, the Go program at the top of the repository. `cayk ca` is
      # the certificate authority, which reaches a YubiKey through
      # PC/SC: a system framework on a Mac and pcsclite, with pcscd
      # running, on Linux. `cayk host` asks it for a host certificate
      # for a key in a host's TPM. That runs on Linux, where the hosts
      # are, and builds on a Mac for working on it.
      cayk' =
        pkgs:
        pkgs.buildGoModule {
          pname = "cayk";
          version = "0";
          # ./certs holds the pinned certificates, which caykd shares.
          src = nixpkgs.lib.fileset.toSource {
            root = ./.;
            fileset = nixpkgs.lib.fileset.unions [
              ./go.mod
              ./go.sum
              ./main.go
              ./certs
              ./internal
            ];
          };
          # The tests of cayk host run a simulated TPM, which is C that
          # a vendor folder would leave out.
          proxyVendor = true;
          vendorHash = "sha256-rG6QmjkfnxhP0WI2nTcq5Rwmx3yErXgQO3MaUnoS5j0=";
          nativeBuildInputs = [
            pkgs.makeWrapper
          ]
          ++ nixpkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.pkg-config ];
          # cayk ca has ssh-keygen make the certificates. It gets Nix's,
          # ahead of whatever is on the path, so that it behaves the
          # same on every system.
          nativeCheckInputs = [ pkgs.openssh ];
          postInstall = ''
            wrapProgram $out/bin/cayk --prefix PATH : ${nixpkgs.lib.makeBinPath [ pkgs.openssh ]}
          '';
          # The simulated TPM links OpenSSL. cayk itself links nothing
          # but PC/SC.
          buildInputs = [
            pkgs.openssl
          ]
          ++ nixpkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.pcsclite ];
          meta = {
            description = "Certificate authority and host certificate requests for Cayk";
            mainProgram = "cayk";
          };
        };

      macPkgs = nixpkgs.legacyPackages.aarch64-darwin;
    in
    {
      # `nix run . -- ca public-key` runs any of the authority's
      # commands, and `nix run . -- host request --token label
      # --key-label label` asks for a host certificate on a host with a
      # TPM.
      packages = forAllSystems (pkgs: rec {
        cayk = cayk' pkgs;
        default = cayk;
      });

      # `nix run .#verify -- request.zip` verifies a saved certificate
      # request offline, and `nix run .#sign -- -I identity -n
      # principals request.zip` verifies it and signs a certificate, by
      # ssh-keygen, with the key in PIV slot 9C of a YubiKey. `nix run
      # .#init` erases a YubiKey's PIV application and makes that key.
      # See docs/user-certificate-request.md, and
      # docs/host-certificate-request.md for a host's.
      apps = forAllSystems (
        pkgs:
        let
          # One of the authority's commands. What it keeps, the ledger
          # of what was signed and the authority's attestation, is in
          # the folder it is run from, which is the checkout, unless
          # CAYK_DATA already names another.
          command = name: description: {
            type = "app";
            program = "${
              pkgs.writeShellApplication {
                name = "cayk-ca-${name}";
                text = ''
                  export CAYK_DATA="''${CAYK_DATA:-$PWD}"
                  exec ${cayk' pkgs}/bin/cayk ca ${name} "$@"
                '';
              }
            }/bin/cayk-ca-${name}";
            meta.description = description;
          };
        in
        {
          init = command "init" "Erase a YubiKey's PIV application and make it a Cayk certificate authority";
          sign = command "sign" "Verify a Cayk certificate request and sign a certificate for it";
          verify = command "verify" "Verify a Cayk certificate request offline";
        }
      );

      devShells =
        nixpkgs.lib.recursiveUpdate
          # The shells that are not tied to the Mac.
          (forAllSystems (pkgs: {
            # For working on cayk: Go, what cgo links, and the OpenSSL
            # its tests' TPM links.
            default = pkgs.mkShell {
              inputsFrom = [ (cayk' pkgs) ];
              packages = [
                pkgs.gopls
                pkgs.openssh
              ];
              # As `nix run .#sign` does, so that a cayk built in this
              # shell keeps the same ledger.
              shellHook = ''
                export CAYK_DATA="''${CAYK_DATA:-$PWD}"
              '';
            };
          }))
          {
            # Xcode is not in the Nix store, so this selects the
            # installed copy. NoCC keeps Nix's compiler and SDK
            # variables out of xcodebuild.
            aarch64-darwin.macos = macPkgs.mkShellNoCC {
              # ykman, for reading a YubiKey's state before and after a
              # test on hardware.
              packages = [ macPkgs.yubikey-manager ];

              shellHook = ''
                unset SDKROOT
                export DEVELOPER_DIR=/Applications/Xcode-beta.app/Contents/Developer
              '';
            };
          };
    };
}
