# A NixOS module with two parts. `programs.cayk` puts cayk on the
# system's path, which is all a host that is a certificate authority
# needs of it. `services.cayk.host` has sshd use a host key in the
# host's TPM, kept by `cayk host`, in place of host keys in files, and
# turns the first part on. The flake gives the module out as
# nixosModules.cayk, with the flake's own cayk as the package.
# docs/host-certificate-request.md describes what `cayk host` does.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.cayk.host;

  # Where cayk host agent answers and saves what sshd reads. systemd
  # makes the folder for the service and removes it when the service
  # stops.
  runtime = "/run/cayk";

  cayk = lib.getExe config.programs.cayk.package;

  # What `services.cayk.host` configures.
  host = {
    assertions = [
      {
        assertion = config.services.openssh.enable;
        message = "services.cayk.host is for sshd, so it needs services.openssh.enable.";
      }
    ];

    # For `cayk host request` and `cayk host import`, which are run by
    # hand.
    programs.cayk.enable = true;

    # An option's default gives way to any definition, and this one adds
    # nothing to the keys that are named elsewhere.
    services.openssh.hostKeys = lib.mkIf cfg.replaceHostKeys [ ];
    # With no host keys in files there are none to generate, and the
    # service that would is one systemd refuses, for having nothing to
    # run.
    services.openssh.generateHostKeys = lib.mkIf (config.services.openssh.hostKeys == [ ]) (
      lib.mkDefault false
    );

    # The agent writes the directives when it starts, since they name
    # the certificate only when there is one to offer. sshd does not
    # mind that the file is not there when its configuration is checked
    # as the system is built.
    services.openssh.extraConfig = ''
      Include ${runtime}/sshd.conf
    '';

    systemd.services.cayk-host-agent = {
      description = "Cayk SSH host key agent";
      wantedBy = [ "multi-user.target" ];
      # sshd connects to the agent when it starts, and has no host key
      # if the agent is not answering by then. Its socket, when that
      # is what starts it, is not held back: a socket is listened on
      # before any service starts, and each connection's sshd waits
      # for the agent itself, below.
      before = [ "sshd.service" ];
      # Where systemd has one, this is reached once the TPM's device is
      # there.
      after = [ "tpm2.target" ];
      unitConfig.RequiresMountsFor = [ cfg.store ];
      # A host that is to be given its key by hand has no agent until
      # it has one, where it would have an agent that fails over and
      # over.
      unitConfig.ConditionPathExists = lib.mkIf (!cfg.generateKey) "${cfg.store}/host-key.pem";

      serviceConfig = {
        # The agent tells systemd when its socket is answering and
        # the directives are written.
        Type = "notify";
        RuntimeDirectory = "cayk";
        ExecStartPre = lib.optional cfg.generateKey (
          pkgs.writeShellScript "cayk-host-generate" ''
            if [ ! -e ${lib.escapeShellArg "${cfg.store}/host-key.pem"} ]; then
              exec ${
                lib.escapeShellArgs [
                  cayk
                  "host"
                  "generate"
                  "--store"
                  cfg.store
                ]
              }
            fi
          ''
        );
        # After `cayk host import`, `systemctl restart cayk-host-agent`
        # and `systemctl reload sshd` have sshd offer the new
        # certificate.
        ExecStart = lib.escapeShellArgs [
          cayk
          "host"
          "agent"
          "--store"
          cfg.store
          "--directory"
          runtime
        ];
        Restart = "always";
        RestartSec = 2;
      };
    };

    # sshd is not kept from starting when the agent can't: it then has
    # whatever other host keys it was given, or none, and says so.
    systemd.services.sshd = lib.mkIf (!config.services.openssh.startWhenNeeded) {
      wants = [ "cayk-host-agent.service" ];
      after = [ "cayk-host-agent.service" ];
    };
    systemd.services."sshd@" = lib.mkIf config.services.openssh.startWhenNeeded {
      wants = [ "cayk-host-agent.service" ];
      after = [ "cayk-host-agent.service" ];
    };
  };
in
{
  options.programs.cayk = {
    enable = lib.mkEnableOption "cayk on the system's path, for `cayk ca` and `cayk host` run by hand";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The cayk to install, which is also the one `services.cayk.host` runs.";
    };
  };

  options.services.cayk.host = {
    enable = lib.mkEnableOption "an SSH host key in the TPM, kept by cayk host, for sshd";

    store = lib.mkOption {
      type = lib.types.path;
      default = "/var/lib/cayk/host";
      description = ''
        The folder `cayk host` keeps the host key and its wrapped
        certificate in. Neither is of use away from the TPM, but the
        host key is lost with the folder.
      '';
    };

    generateKey = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Whether to have the TPM generate the host key when the host
        starts and has none, as sshd does for host keys in files.
        Without it, the agent is not started until `cayk host
        generate` has been run, and sshd has no host key from the TPM
        until then.
      '';
    };

    replaceHostKeys = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Whether the key in the TPM is the host's only host key. When it
        is, `services.openssh.hostKeys` no longer has its default, so
        sshd neither generates nor offers the keys in /etc/ssh, though
        it does those that are named there besides. Anything else that
        reads /etc/ssh/ssh_host_ed25519_key, as some tools for secrets
        do, then needs it named.
      '';
    };
  };

  config = lib.mkMerge [
    (lib.mkIf config.programs.cayk.enable {
      environment.systemPackages = [ config.programs.cayk.package ];
    })
    (lib.mkIf cfg.enable host)
  ];
}
