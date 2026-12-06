{
  description = "Cayk";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  # For the check of the home-manager module alone: the module itself
  # is given to whatever home-manager imports it.
  inputs.home-manager = {
    url = "github:nix-community/home-manager";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    {
      self,
      nixpkgs,
      home-manager,
      ...
    }:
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
      # running, on Linux. `cayk host` keeps a host's SSH key in its
      # TPM and asks the authority for its certificate. That runs on
      # Linux, where the hosts are, and builds on a Mac for working on
      # it.
      cayk' =
        pkgs:
        let
          inherit (pkgs) lib;
        in
        pkgs.buildGoModule {
          pname = "cayk";
          version = "0";
          # Only what the Go module is built from, so that a change to
          # anything else builds nothing again.
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./go.mod
              ./go.sum
              ./main.go
              ./internal
            ];
          };
          # The tests of cayk host run a simulated TPM, which is C that
          # a vendor folder would leave out.
          proxyVendor = true;
          vendorHash = "sha256-+o5cyP5ewB3Hbk2Oe4ED44r7x7/iEhUIq9DvmNcaO/4=";
          nativeBuildInputs = lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.pkg-config ];
          # A test of cayk host has sshd offer the key in the
          # simulated TPM, and one of cayk ca has ssh-keygen read a
          # certificate.
          nativeCheckInputs = [ pkgs.openssh ];
          # The tests are run after go vet has looked at everything,
          # tests included.
          preCheck = "go vet ./...";
          # The simulated TPM links OpenSSL. cayk itself links nothing
          # but PC/SC.
          buildInputs = [
            pkgs.openssl
          ]
          ++ lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.pcsclite ];
          meta = {
            description = "Certificate authority and host certificate requests for Cayk";
            mainProgram = "cayk";
          };
        };

      # An askpass program for GNOME, which `cayk user agent` can ask
      # for a PIN with: SSH_ASKPASS names its
      # libexec/gnome-ssh-askpass4. It is from the contrib folder of
      # OpenSSH's source, as nixpkgs' openssh-askpass is, which builds
      # the one for GTK 3 from there. This one asks through GCR's
      # system prompt, which GNOME Shell shows as its own, so it does
      # not take the keyboard as the others do.
      gnome-ssh-askpass4' =
        pkgs:
        pkgs.openssh-askpass.overrideAttrs (old: {
          pname = "gnome-ssh-askpass4";
          buildInputs = [
            pkgs.gcr_4
            pkgs.glib
          ];
          makeFlags = "gnome-ssh-askpass4";
          installPhase = ''
            runHook preInstall
            mkdir -p $out/libexec
            cp -a gnome-ssh-askpass4 $out/libexec/gnome-ssh-askpass4
            runHook postInstall
          '';
          meta = old.meta // {
            description = "A passphrase dialog for OpenSSH that GNOME Shell shows";
            platforms = pkgs.lib.platforms.linux;
          };
        });
    in
    {
      # `nix build` builds cayk, and `nix shell` starts a shell with it
      # on the path.
      packages = forAllSystems (
        pkgs:
        rec {
          cayk = cayk' pkgs;
          default = cayk;
        }
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          gnome-ssh-askpass4 = gnome-ssh-askpass4' pkgs;
        }
      );

      # A NixOS module. `programs.cayk.enable = true` puts cayk on the
      # system's path, as for a host that is a certificate authority.
      # `services.cayk.host.enable = true`, beside
      # `services.openssh.enable`, has sshd use a host key in the
      # host's TPM, which `cayk host` generates and keeps, in place of
      # host keys in files.
      nixosModules = rec {
        cayk =
          { pkgs, lib, ... }:
          {
            imports = [ ./nixos/cayk.nix ];
            programs.cayk.package = lib.mkDefault (cayk' pkgs);
          };
        default = cayk;
      };

      # A home-manager module. `services.cayk.enable = true` runs
      # `cayk user agent` for the user, as a systemd user service on
      # Linux and a launchd agent on a Mac, and puts cayk on the
      # user's path, which `programs.cayk.enable = true` does alone.
      homeModules = rec {
        cayk =
          { pkgs, lib, ... }:
          {
            imports = [ ./home-manager/cayk.nix ];
            programs.cayk.package = lib.mkDefault (cayk' pkgs);
          };
        default = cayk;
      };

      # `nix flake check` runs go vet and the Go tests everywhere, as
      # the check cayk: building cayk runs them all, so the check is
      # the package, and costs nothing where that is built already. On
      # Linux it also starts machines with software TPMs
      # and the module. One test is of the module and its options,
      # one of an authority whose key is in a TPM, and one of both
      # together: hosts whose certificates the authority signs, and a
      # client that takes them. One is of the home-manager module: a
      # user whose key is in a TPM, and who signs in with the
      # certificate the authority signs for it.
      checks = forAllSystems (
        pkgs:
        let
          test = file: pkgs.testers.runNixOSTest (import file { module = self.nixosModules.cayk; });
        in
        {
          cayk = cayk' pkgs;
        }
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          host = test ./nixos/host.nix;
          ca = test ./nixos/ca.nix;
          end-to-end = test ./nixos/end-to-end.nix;
          user = pkgs.testers.runNixOSTest (
            import ./nixos/user.nix {
              module = self.nixosModules.cayk;
              homeModule = self.homeModules.cayk;
              home-manager = home-manager.nixosModules.home-manager;
            }
          );
        }
      );

      devShells = forAllSystems (pkgs: {
        # For working on cayk: Go, what cgo links, and the OpenSSL its
        # tests' TPM links.
        default = pkgs.mkShell {
          inputsFrom = [ (cayk' pkgs) ];
          packages = [
            pkgs.gopls
            pkgs.openssh
          ];
        };
      });
    };
}
