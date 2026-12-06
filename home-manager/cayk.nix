# A home-manager module with two parts. `programs.cayk` puts cayk on
# the user's path. `services.cayk` runs `cayk user agent` for the
# user, as a systemd user service on Linux and a launchd agent on a
# Mac, and turns the first part on. It is not named for the agent,
# since that is all of cayk a user's configuration runs: a host's
# agent is the NixOS module's. The flake gives the module out as
# homeModules.cayk, with the flake's own cayk as the package.
# docs/cayk-user.md describes what `cayk user agent` does.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.cayk;

  inherit (pkgs.stdenv.hostPlatform) isLinux isDarwin;

  # Where cayk user keeps its files unless told otherwise, as
  # home-manager names it. The agent is told, since a service has
  # none of a shell's variables to find it by.
  defaultStore = "${config.xdg.dataHome}/cayk/user";

  # The agent's socket as ssh's configuration names it. Unless the
  # option names one it is where the agent answers by itself: with a
  # user's other sockets on Linux, which ssh finds by the variable,
  # and in the store on a Mac, which has no such folder.
  socket =
    if cfg.socket != null then
      cfg.socket
    else if isLinux then
      "\${XDG_RUNTIME_DIR}/cayk/user-agent.sock"
    else
      "${cfg.store}/agent.sock";

  command = [
    (lib.getExe config.programs.cayk.package)
    "user"
    "agent"
    "--store"
    cfg.store
  ]
  ++ lib.optional cfg.tpm "--tpm"
  ++ lib.optionals (cfg.socket != null) [
    "--socket"
    cfg.socket
  ]
  ++ lib.optionals (cfg.hold != null) [
    "--hold"
    cfg.hold
  ];

  # What `services.cayk` configures.
  agent = {
    assertions = [
      {
        assertion = cfg.tpm -> isLinux;
        message = "services.cayk.tpm is for a machine with a TPM that Linux gives out, which a Mac is not.";
      }
    ];

    # For `cayk user request` and `cayk user import`, which are run
    # by hand.
    programs.cayk.enable = true;

    # The commands that are run by hand go by the same store as the
    # agent. They find the one that is used unless told otherwise by
    # themselves.
    home.sessionVariables = lib.mkIf (cfg.store != defaultStore) {
      CAYK_USER_STORE = cfg.store;
    };

    systemd.user.services = lib.mkIf isLinux {
      cayk-user-agent = {
        Unit.Description = "Cayk SSH agent for a user's keys";
        Service = {
          ExecStart = lib.escapeShellArgs command;
          # A hangup signal has the agent let go of every YubiKey, so
          # `systemctl --user reload cayk-user-agent` gives one over
          # to another program.
          ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
          Environment = lib.optional (cfg.askpass != null) "SSH_ASKPASS=${cfg.askpass}";
          Restart = "on-failure";
          RestartSec = 2;
        };
        Install.WantedBy = [ "default.target" ];
      };
    };

    launchd.agents = lib.mkIf isDarwin {
      cayk-user-agent = {
        enable = true;
        config = {
          ProgramArguments = command;
          EnvironmentVariables = lib.optionalAttrs (cfg.askpass != null) {
            SSH_ASKPASS = cfg.askpass;
          };
          RunAtLoad = true;
          KeepAlive = true;
          ProcessType = "Background";
          # What the agent prints, which is what it starts with and
          # what goes wrong. launchd makes no folder for a log, and
          # this one is there.
          StandardOutPath = "${config.home.homeDirectory}/Library/Logs/cayk-user-agent.log";
          StandardErrorPath = "${config.home.homeDirectory}/Library/Logs/cayk-user-agent.log";
        };
      };
    };
  };
in
{
  options.programs.cayk = {
    enable = lib.mkEnableOption "cayk on the user's path, for `cayk user` and `cayk ca` run by hand";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The cayk to install, which is also the one `services.cayk` runs.";
    };
  };

  options.services.cayk = {
    enable = lib.mkEnableOption "cayk user agent, an SSH agent for the user's keys on YubiKeys";

    tpm = lib.mkEnableOption ''
      the user's key in this machine's TPM in place of one on a
      YubiKey, which is `cayk user agent --tpm`. The TPM generates the
      key when the agent first starts, and `cayk user request --tpm`
      and `cayk user import --tpm` ask for its certificate and keep
      it. The user must be able to open `/dev/tpmrm0`, as a member of
      the group `tss` can on NixOS with `security.tpm2.enable`
    '';

    store = lib.mkOption {
      type = lib.types.str;
      default = defaultStore;
      defaultText = lib.literalExpression ''"''${config.xdg.dataHome}/cayk/user"'';
      description = ''
        The folder `cayk user` keeps each key's public key and
        certificate in, which the agent offers. Another folder than
        the default is named for the commands run by hand too, with
        `CAYK_USER_STORE` in the session's variables.
      '';
    };

    socket = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/home/alice/.ssh/cayk-agent.sock";
      description = ''
        The path of the agent's socket. Unless given, it is where
        `cayk user agent` answers by itself:
        `$XDG_RUNTIME_DIR/cayk/user-agent.sock` on Linux, and
        `agent.sock` in the store on a Mac.
      '';
    };

    hold = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "30s";
      description = ''
        How long the agent keeps a YubiKey it offered or signed with,
        in which no other program can open it and a slot whose PIN
        policy is once asks for no PIN again. Unless given, it is the
        agent's own 5 minutes. `0` lets go after every use.
      '';
    };

    askpass = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = lib.literalExpression ''"''${cayk.packages.''${pkgs.stdenv.hostPlatform.system}.gnome-ssh-askpass4}/libexec/gnome-ssh-askpass4"'';
      description = ''
        The program the agent asks for a YubiKey's PIN with, which
        is `SSH_ASKPASS` in the agent's environment. The agent has no
        terminal to ask on, so with none named, and no `ssh-askpass`
        on a display it knows of, a signature that takes the PIN is
        refused.
      '';
    };

    identityAgent = lib.mkOption {
      type = lib.types.str;
      readOnly = true;
      description = ''
        The agent's socket as `ssh`'s configuration is to name it,
        for an `IdentityAgent` line. The module writes none, since
        which hosts the agent is for is the user's to say: for every
        host, it is `programs.ssh.settings."*".IdentityAgent`.
      '';
    };
  };

  config = lib.mkMerge [
    { services.cayk.identityAgent = socket; }
    (lib.mkIf config.programs.cayk.enable {
      home.packages = [ config.programs.cayk.package ];
    })
    (lib.mkIf cfg.enable agent)
  ];
}
