# A NixOS test of cayk ca, and of `programs.cayk`, with an authority
# whose key is in the machine's TPM, which is software (swtpm). The requests it signs are a
# host's, which the machine makes of its own host key: a user's takes a
# YubiKey and a Mac, which a test has neither of. So the authority's
# YubiKey, and what it checks of a user's request, are not covered
# here. It needs Linux and KVM, so `nix flake check` runs it there and
# nowhere else.
{ module }:
{
  name = "cayk-ca";

  nodes.machine =
    { pkgs, ... }:
    {
      # The machine is a host too, which is how it comes by a request
      # and reads the certificates it signs.
      imports = [
        module
        ./made-up-tpm.nix
      ];
      services.openssh.enable = true;
      services.cayk.host.enable = true;
      environment.systemPackages = [
        pkgs.openssl
        pkgs.unzip
        pkgs.zip
      ];
    };

  # An authority and nothing else: `programs.cayk` puts cayk on its
  # path, and it is no host of cayk's, with no sshd.
  nodes.offline = {
    imports = [
      module
      ./made-up-tpm.nix
    ];
    programs.cayk.enable = true;
  };

  testScript = ''
    MAKER = "/etc/cayk/tpm-maker.pem"
    REQUEST = "/root/host-machine.zip"
    WRAPPED = "/root/host-machine-cert.zip"
    AUTHORITY = "/var/lib/cayk/ca/tpm"
    LEDGER = f"{AUTHORITY}/ca-ledger.jsonl"

    def refused(command, why):
        """A command that fails, and says why."""
        said = machine.fail(f"{command} 2>&1")
        assert why in said, said

    def ledger(path=LEDGER):
        return machine.succeed(f"cat {path}").splitlines()

    def certificate():
        """The certificate that was last signed, as ssh-keygen reads
        it, once the host's TPM has opened it."""
        machine.succeed(f"cayk host import {WRAPPED}")
        machine.succeed("systemctl restart cayk-host-agent.service")
        return machine.succeed("ssh-keygen -L -f /run/cayk/ssh_host_tpm_key-cert.pub")

    machine.wait_for_unit("cayk-host-agent.service")
    machine.succeed(f"cayk host request --output {REQUEST}")

    with subtest("before there is a key, the commands say how to get one"):
        refused("cayk ca public-key --tpm", "cayk ca init --tpm makes")
        refused(f"cayk ca sign --tpm --tpm-ca {MAKER} -I machine -n machine {REQUEST}", "cayk ca init --tpm makes")

    with subtest("init --tpm has the TPM generate the authority's key"):
        made = machine.succeed("cayk ca init --tpm")
        key = machine.succeed("cayk ca public-key --tpm").split()
        # On the strongest curve the TPM has, which is the software
        # TPM's to say.
        assert key[0] in ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"), key
        assert key[1] in made, made
        assert machine.succeed(f"stat -c %a {AUTHORITY}/ca-key.pem").strip() == "600"
        fingerprint = machine.succeed("cayk ca public-key --tpm | ssh-keygen -lf -").split()[1]
        assert fingerprint in made, made

    with subtest("a key that is there is left alone"):
        refused("cayk ca init --tpm", "already")
        assert machine.succeed("cayk ca public-key --tpm").split()[1] == key[1]

    with subtest("without --tpm the key is a YubiKey's, which the machine has none of"):
        machine.fail("cayk ca public-key")

    with subtest("verify prints what a request attests, and records nothing"):
        attested = machine.succeed(f"cayk ca verify --tpm-ca {MAKER} {REQUEST}")
        for want in ("TPM attestation", "Host, by its own word: machine", "from CN=Made-up TPM Maker", "Verified."):
            assert want in attested, attested
        machine.fail(f"test -e {LEDGER}")

    with subtest("a request that is not to be trusted is not signed"):
        signing = "cayk ca sign --tpm -I machine -n machine"
        refused(f"{signing} {REQUEST}", "no TPM maker is trusted")
        machine.succeed(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
            " -subj '/CN=Another Maker' -keyout /root/another.key -out /root/another.pem 2>/dev/null"
        )
        refused(f"{signing} --tpm-ca /root/another.pem {REQUEST}", "does not chain to a trusted TPM maker")
        # The host's name is changed on the way.
        machine.succeed(
            f"mkdir /root/changed && cd /root/changed && unzip -q {REQUEST}"
            " && sed -i 's/ machine$/ impostor/' host-machine.pub && zip -q -0 /root/changed.zip *"
        )
        refused(f"{signing} --tpm-ca {MAKER} /root/changed.zip", "made for another public key file")
        refused(f"{signing} --tpm-ca {MAKER} /root/another.pem", "can't be read as a zip archive")

    with subtest("a command line that can't be acted on signs nothing"):
        for options in ("-n machine", "-I machine", "-I machine -n machine -V tomorrow", "-I machine -n machine -O pty"):
            status, _ = machine.execute(f"cayk ca sign --tpm --tpm-ca {MAKER} {options} {REQUEST}")
            assert status == 2, (options, status)
        machine.fail(f"test -e {LEDGER}")
        machine.fail(f"test -e {WRAPPED}")

    with subtest("sign signs a host's certificate with the key in the TPM"):
        said = machine.succeed(
            f"cayk ca sign --tpm --tpm-ca {MAKER} -I machine.example.com -n machine,machine.example.com -V +1d {REQUEST}"
        )
        assert f"Authority: {key[0]} {fingerprint} (this host's TPM)" in said, said
        assert f"Ledger: {LEDGER}" in said, said
        assert f"only the request's TPM opens, is {WRAPPED}" in said, said
        listed = certificate()
        for want in (
            "host certificate",
            f"Signing CA: ECDSA {fingerprint}",
            'Key ID: "machine.example.com"',
            "Serial: 0",
            "machine.example.com",
            "Valid: from ",
            "Extensions: (none)",
        ):
            assert want in listed, listed

    with subtest("and records it"):
        assert machine.succeed(f"stat -c %a {LEDGER}").strip() == "600"
        entries = ledger()
        assert len(entries) == 1, entries
        for want in (
            '"host":"machine"',
            '"certificateSerial":0',
            '"identity":"machine.example.com"',
            '"principals":["machine","machine.example.com"]',
            '"validBefore":"',
            f'"authority":"{fingerprint}"',
            '"endorsementKey":"SHA256:',
        ):
            assert want in entries[0], entries

    with subtest("a host's request is signed again, with the next number"):
        machine.succeed(f"cayk ca sign --tpm --tpm-ca {MAKER} -I machine -n machine {REQUEST}")
        listed = certificate()
        assert "Serial: 1" in listed and "Valid: forever" in listed, listed
        entries = ledger()
        assert len(entries) == 2 and '"certificateSerial":1' in entries[1], entries
        assert "validBefore" not in entries[1], entries

    with subtest("one run holds the key at a time"):
        refused(f"flock -n {AUTHORITY}/ca-key.pem cayk ca public-key --tpm", "another cayk ca holds")
        machine.succeed("cayk ca public-key --tpm")

    with subtest("another store has an authority and a ledger of its own"):
        machine.succeed("cayk ca init --tpm --store /root/elsewhere")
        other = machine.succeed("CAYK_CA_STORE=/root/elsewhere cayk ca public-key --tpm").split()
        assert other[1] != key[1], other
        # The option wins over the variable.
        assert machine.succeed("CAYK_CA_STORE=/root/elsewhere cayk ca public-key --tpm --store /var/lib/cayk/ca").split()[1] == key[1]
        machine.succeed(f"CAYK_CA_STORE=/root/elsewhere cayk ca sign --tpm --tpm-ca {MAKER} -I machine -n machine {REQUEST}")
        entries = ledger("/root/elsewhere/tpm/ca-ledger.jsonl")
        assert len(entries) == 1 and '"certificateSerial":0' in entries[0], entries
        assert len(ledger()) == 2

    with subtest("the key and the ledger are there after a restart"):
        machine.shutdown()
        machine.start()
        machine.wait_for_unit("cayk-host-agent.service")
        assert machine.succeed("cayk ca public-key --tpm").split()[1] == key[1]
        machine.succeed(f"cayk ca sign --tpm --tpm-ca {MAKER} -I machine -n machine -V +52w {REQUEST}")
        listed = certificate()
        assert "Serial: 2" in listed and f"Signing CA: ECDSA {fingerprint}" in listed, listed
        assert len(ledger()) == 3

    with subtest("programs.cayk: a machine with cayk and no more is an authority"):
        offline.wait_for_unit("multi-user.target")
        offline.fail("systemctl cat cayk-host-agent.service")
        offline.fail("systemctl cat sshd.service")
        offline.fail("test -e /var/lib/cayk")
        offline.succeed("cayk ca init --tpm")
        elsewhere = offline.succeed("cayk ca public-key --tpm | ssh-keygen -lf -").split()[1]
        assert elsewhere != fingerprint, elsewhere
        # The request is carried to it, and the certificate back, as
        # a person would.
        request = machine.succeed(f"base64 -w0 {REQUEST}")
        offline.succeed(f"echo {request} | base64 -d > {REQUEST}")
        offline.succeed(f"cayk ca sign --tpm --tpm-ca {MAKER} -I machine -n machine -V +1d {REQUEST}")
        wrapped = offline.succeed(f"base64 -w0 {WRAPPED}")
        machine.succeed(f"echo {wrapped} | base64 -d > {WRAPPED}")
        listed = certificate()
        assert f"Signing CA: ECDSA {elsewhere}" in listed and "Serial: 0" in listed, listed
        offline.fail("test -e /var/lib/cayk/host")
  '';
}
