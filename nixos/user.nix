# A NixOS test of cayk user and the home-manager module, with no
# hardware: a user whose key is in the TPM of the machine she works
# at, an agent that home-manager starts for her, and an authority,
# whose key is in its own TPM, that signs the certificate she then
# signs in to it with. Each machine's TPM is software (swtpm). It
# needs Linux and KVM, so `nix flake check` runs it there and nowhere
# else.
{
  module,
  homeModule,
  home-manager,
}:
{
  name = "cayk-user";

  # The authority is also the host alice signs in to, which takes a
  # user's certificate from that authority and has no key of hers.
  nodes.authority = {
    imports = [
      module
      ./made-up-tpm.nix
    ];
    programs.cayk.enable = true;
    services.openssh.enable = true;
    services.openssh.settings.TrustedUserCAKeys = "/var/lib/cayk/user-ca.pub";
    users.users.alice.isNormalUser = true;
  };

  # The machine alice works at. home-manager runs her agent, and
  # nothing of cayk is the system's.
  nodes.laptop = {
    imports = [
      home-manager
      ./made-up-tpm.nix
    ];
    # The TPM's device is the group tss's.
    security.tpm2.enable = true;
    users.users.alice = {
      isNormalUser = true;
      uid = 1000;
      extraGroups = [ "tss" ];
      # Her services run with no one signed in, as the test has no
      # one.
      linger = true;
    };
    home-manager.useGlobalPkgs = true;
    home-manager.useUserPackages = true;
    home-manager.users.alice =
      { config, ... }:
      {
        imports = [ homeModule ];
        home.stateVersion = "25.11";
        home.enableNixpkgsReleaseCheck = false;
        services.cayk = {
          enable = true;
          tpm = true;
        };
        programs.ssh = {
          enable = true;
          enableDefaultConfig = false;
          settings."*".IdentityAgent = config.services.cayk.identityAgent;
        };
      };
  };

  testScript = ''
    import shlex

    MAKER = "/etc/cayk/tpm-maker.pem"
    SOCKET = "/run/user/1000/cayk/user-agent.sock"
    REQUEST = "/tmp/tpm-alice-laptop.zip"
    WRAPPED = "/tmp/tpm-alice-laptop-cert.zip"
    SSH = (
        "ssh -o BatchMode=yes -o StrictHostKeyChecking=no"
        " -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=no alice@authority"
    )

    def carry(source, target, path):
        """Take a file from one machine to another, as a person would."""
        data = source.succeed(f"base64 -w0 {path}")
        target.succeed(f"echo {data} | base64 -d > {path}")

    def as_alice(command):
        """A command as alice runs it in a session, where her services'
        folder is known."""
        return "su - alice -c " + shlex.quote("XDG_RUNTIME_DIR=/run/user/1000 " + command)

    def wait_for_agent():
        laptop.wait_for_unit("home-manager-alice.service")
        laptop.wait_until_succeeds(f"test -S {SOCKET}")

    start_all()
    authority.wait_for_unit("sshd.service")
    authority.wait_for_open_port(22)
    wait_for_agent()

    with subtest("the agent offers the key the TPM generated for it"):
        offered = laptop.succeed(as_alice(f"SSH_AUTH_SOCK={SOCKET} ssh-add -L")).split()
        # On P-384 where the software TPM has it.
        assert offered[0] in ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384"), offered
        printed = laptop.succeed(as_alice("cayk user public-key --tpm")).split()
        assert printed[:2] == offered[:2], (printed, offered)
        assert printed[2] == "alice@laptop", printed
        laptop.succeed("test -e /home/alice/.local/share/cayk/user/tpm-key.pem")
        unit = laptop.succeed(as_alice("systemctl --user cat cayk-user-agent"))
        assert "user agent --store /home/alice/.local/share/cayk/user --tpm" in unit, unit

    with subtest("ssh is told of the agent by what the module gives out"):
        configured = laptop.succeed("cat /home/alice/.ssh/config")
        assert "IdentityAgent ''${XDG_RUNTIME_DIR}/cayk/user-agent.sock" in configured, configured

    with subtest("the authority takes a user's certificate from its own key"):
        authority.succeed("cayk ca init --tpm")
        authority.succeed("cayk ca public-key --tpm > /var/lib/cayk/user-ca.pub")
        authority.succeed("chmod 644 /var/lib/cayk/user-ca.pub")
        authority.succeed("cp /var/lib/cayk/user-ca.pub /tmp/authority.pub")
        carry(authority, laptop, "/tmp/authority.pub")

    with subtest("a key with no certificate does not sign in"):
        laptop.fail(as_alice(f"{SSH} true"))

    with subtest("the authority signs a user's certificate for the request"):
        requested = laptop.succeed(as_alice(f"cayk user request --tpm --output {REQUEST}"))
        assert "Request for the key in this machine's TPM" in requested, requested
        carry(laptop, authority, REQUEST)
        verified = authority.succeed(f"cayk ca verify --tpm-ca {MAKER} {REQUEST}")
        assert "User, by their own word: alice@laptop" in verified, verified
        authority.fail(f"cayk ca verify --tpm-ca {MAKER} --require-app-attest {REQUEST}")
        authority.succeed(
            f"cayk ca sign --tpm --tpm-ca {MAKER} -I alice@example.com -n alice -V +1h {REQUEST}"
        )
        ledger = authority.succeed("cat /var/lib/cayk/ca/tpm/ca-ledger.jsonl")
        assert '"user":"alice@laptop"' in ledger, ledger
        carry(authority, laptop, WRAPPED)

    with subtest("another machine's TPM does not open the certificate"):
        authority.succeed("cayk user public-key --tpm")
        refused = authority.fail(f"cayk user import --tpm {WRAPPED} 2>&1")
        assert "was not wrapped for this TPM" in refused, refused

    with subtest("the user's TPM opens it, and the agent offers it"):
        imported = laptop.succeed(
            as_alice(f"cayk user import --tpm --authority /tmp/authority.pub {WRAPPED}")
        )
        assert "Identity: alice@example.com, serial 0" in imported, imported
        offered = laptop.succeed(as_alice(f"SSH_AUTH_SOCK={SOCKET} ssh-add -l"))
        assert "ECDSA-CERT" in offered, offered
        listed = laptop.succeed(as_alice("cayk user list")).strip()
        assert listed == "/home/alice/.local/share/cayk/user/tpm-cert.pub", listed

    with subtest("alice signs in with the certificate, through the agent"):
        who = laptop.succeed(as_alice(f"{SSH} whoami")).strip()
        assert who == "alice", who
        authority.succeed("journalctl --no-pager | grep -F 'ID alice@example.com (serial 0)'")

    with subtest("the service's reload is no failure, and the agent goes on"):
        laptop.succeed(as_alice("systemctl --user reload cayk-user-agent"))
        laptop.succeed(as_alice(f"{SSH} true"))

    with subtest("an agent that is killed is started again"):
        laptop.succeed(as_alice("systemctl --user kill --signal=KILL cayk-user-agent"))
        laptop.wait_until_succeeds(as_alice(f"SSH_AUTH_SOCK={SOCKET} ssh-add -l"))
        laptop.succeed(as_alice(f"{SSH} true"))

    with subtest("a machine that is restarted signs in with the same key"):
        laptop.shutdown()
        laptop.start()
        wait_for_agent()
        laptop.wait_until_succeeds(as_alice(f"{SSH} true"))
  '';
}
