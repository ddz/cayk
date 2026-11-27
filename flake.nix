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
          # ./ca/certs holds the pinned certificates, which caykd shares. ./host is beside it
          # for the package that reads a host's request, which ca's go.mod takes from there.
          src = nixpkgs.lib.fileset.toSource {
            root = ./.;
            fileset = nixpkgs.lib.fileset.unions [
              ./ca
              ./host
            ];
          };
          modRoot = "ca";
          subPackages = [
            "."
            "internal/request"
          ];
          vendorHash = "sha256-tczHuUHt6EUOm6TIzcZ84UOhiUlp1o3G48xPWRcA7nQ=";
          nativeBuildInputs = [
            pkgs.makeWrapper
          ]
          ++ nixpkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.pkg-config ];
          # ca has ssh-keygen make the certificates. It gets Nix's, ahead of whatever is on the
          # path, so that it behaves the same on every system.
          nativeCheckInputs = [ pkgs.openssh ];
          postInstall = ''
            wrapProgram $out/bin/ca --prefix PATH : ${nixpkgs.lib.makeBinPath [ pkgs.openssh ]}
          '';
          buildInputs = nixpkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.pcsclite ];
          meta = {
            description = "Certificate authority for Cayk's certificate requests";
            mainProgram = "ca";
          };
        };

      # cayk-host in ./host, which asks the authority for a host certificate for a key in a
      # host's TPM. It runs on Linux, where the hosts are, and builds on a Mac for working on it.
      host =
        pkgs:
        pkgs.buildGoModule {
          pname = "cayk-host";
          version = "0";
          src = ./host;
          subPackages = [
            "."
            "hostrequest"
            "hostrequest/hostrequesttest"
          ];
          # The tests run a simulated TPM, which is C that a vendor folder would leave out.
          proxyVendor = true;
          vendorHash = "sha256-Skq01J8Y/E4Hny37/rppcoNpIcEPzNvjlOXhRfPtnIA=";
          # That simulator links OpenSSL. cayk-host itself is Go alone.
          buildInputs = [ pkgs.openssl ];
          # Go names the program for its folder, which is another program's name.
          postInstall = ''
            mv $out/bin/host $out/bin/cayk-host
          '';
          meta = {
            description = "Requests an SSH host certificate for a host key in a TPM";
            mainProgram = "cayk-host";
          };
        };

      macPkgs = nixpkgs.legacyPackages.aarch64-darwin;
    in
    {
      # `nix run .#ca -- public-key` runs any of the authority's commands.
      packages = forAllSystems (pkgs: {
        ca = ca pkgs;
        # `nix run .#host -- request --token label --key-label label` on a host with a TPM.
        host = host pkgs;
      });

      # `nix run .#verify -- request.zip` verifies a saved certificate request offline, and
      # `nix run .#sign -- -I identity -n principals request.zip` verifies it and signs a
      # certificate, by ssh-keygen, with the key in PIV slot 9C of a YubiKey.
      # `nix run .#init` erases a YubiKey's PIV application and makes that key.
      # See docs/certificate-request.md.
      apps = forAllSystems (
        pkgs:
        let
          # One of the authority's commands. What it keeps, the ledger of what was signed and
          # the authority's attestation, is in the folder it is run from, which is the
          # checkout, unless CAYK_CA_DATA already names another.
          command = name: description: {
            type = "app";
            program = "${
              pkgs.writeShellApplication {
                name = "cayk-ca-${name}";
                text = ''
                  export CAYK_CA_DATA="''${CAYK_CA_DATA:-$PWD}"
                  exec ${ca pkgs}/bin/ca ${name} "$@"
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
            # For working on the certificate authority in ./ca: Go, and what cgo links.
            ca = pkgs.mkShell {
              inputsFrom = [ (ca pkgs) ];
              packages = [
                pkgs.gopls
                pkgs.openssh
              ];
              # As `nix run .#sign` does, so that a ca built in this shell keeps the same ledger.
              shellHook = ''
                export CAYK_CA_DATA="''${CAYK_CA_DATA:-$PWD}"
              '';
            };
            # For working on cayk-host in ./host: Go, and the OpenSSL its tests' TPM links.
            host = pkgs.mkShell {
              inputsFrom = [ (host pkgs) ];
              packages = [ pkgs.gopls ];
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
