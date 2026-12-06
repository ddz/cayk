# A NixOS test of cayk ca and cayk host together, with no hardware: an
# authority whose key is in its TPM signs the certificate requests of
# two hosts, one of them itself, and sshd on each then offers a host
# certificate that a client takes from that authority and no other.
# Each machine's TPM is software (swtpm). It needs Linux and KVM, so
# `nix flake check` runs it there and nowhere else.
{ module }:
let
  # A made-up maker certifies each machine's endorsement key before it
  # starts.
  machine = {
    imports = [
      module
      ./made-up-tpm.nix
    ];
    services.openssh.enable = true;
    services.cayk.host.enable = true;
  };
in
{
  name = "cayk-end-to-end";

  # The authority is a host too, so it has both of cayk's stores.
  nodes.authority = machine;
  nodes.web = machine;

  testScript = ''
    MAKER = "/etc/cayk/tpm-maker.pem"
    HOST_KEYS = ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384")

    def carry(source, target, path):
        """Take a file from one machine to another, as a person would."""
        if source is not target:
            data = source.succeed(f"base64 -w0 {path}")
            target.succeed(f"echo {data} | base64 -d > {path}")

    def connect(client, host, authority_key):
        """Have ssh on client connect to host, taking a host certificate
        from the authority and nothing else. It has no way to sign in, so
        what comes back says how far it got."""
        client.succeed(f"echo '@cert-authority {host.name} {authority_key}' > /root/known_hosts")
        _, output = client.execute(
            "ssh -o BatchMode=yes -o StrictHostKeyChecking=yes"
            " -o UserKnownHostsFile=/root/known_hosts -o GlobalKnownHostsFile=/dev/null"
            f" -o HostKeyAlgorithms={CERTIFICATE} root@{host.name} true 2>&1"
        )
        return output

    start_all()
    for machine in (authority, web):
        machine.wait_for_unit("cayk-host-agent.service")
        machine.wait_for_unit("sshd.service")
        machine.wait_for_open_port(22)

    # A host's key is on P-384 where its TPM has it, and the two
    # machines' TPMs are the same software.
    kind = authority.succeed("cayk host public-key").split()[0]
    assert kind in HOST_KEYS, kind
    CERTIFICATE = kind + "-cert-v01@openssh.com"

    with subtest("the TPM generates the authority's key"):
        authority.succeed("cayk ca init --tpm")
        printed = authority.succeed("cayk ca public-key --tpm").split()
        # On the strongest curve the TPM has, which is the software
        # TPM's to say.
        assert printed[0] in ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"), printed
        key = " ".join(printed[:2])
        authority.succeed("test -e /var/lib/cayk/ca/tpm/ca-key.pem")
        # A key that is there is left alone.
        authority.fail("cayk ca init --tpm")
        assert authority.succeed("cayk ca public-key --tpm").split()[:2] == printed[:2]

    with subtest("a host without a certificate offers none"):
        output = connect(authority, web, key)
        assert "no matching host key type" in output, output

    for host in (web, authority):
        request = f"/root/host-{host.name}.zip"
        wrapped = f"/root/host-{host.name}-cert.zip"

        with subtest(f"{host.name} asks for a certificate"):
            host.succeed(f"cayk host request --output {request}")
            carry(host, authority, request)

        with subtest(f"the authority signs {host.name}'s request"):
            attested = authority.succeed(f"cayk ca verify --tpm-ca {MAKER} {request}")
            assert f"Host, by its own word: {host.name}" in attested, attested
            assert "CN=Made-up TPM Maker" in attested, attested
            # With no maker trusted, a host's request is refused.
            authority.fail(f"cayk ca sign --tpm -I {host.name} -n {host.name} {request}")
            authority.succeed(
                f"cayk ca sign --tpm --tpm-ca {MAKER} -I {host.name} -n {host.name} -V +1d {request}"
            )
            # The certificate leaves only wrapped.
            authority.succeed(f"test -e {wrapped}")
            authority.fail("ls /root/*-cert.pub")
            carry(authority, host, wrapped)

        with subtest(f"{host.name} imports its certificate"):
            host.succeed(f"echo '{key}' > /root/ca.pub")
            imported = host.succeed(f"cayk host import --authority /root/ca.pub {wrapped}")
            assert f"Principals: {host.name}" in imported, imported
            host.succeed("test -e /var/lib/cayk/host/host-cert.enc")
            # As the document says to: the agent is started again, to
            # open the certificate, and sshd is only told to read its
            # configuration again.
            host.succeed("systemctl restart cayk-host-agent.service")
            host.succeed("grep -F 'HostCertificate /run/cayk/ssh_host_tpm_key-cert.pub' /run/cayk/sshd.conf")
            host.succeed("systemctl reload sshd.service")
            host.wait_until_succeeds(f"ssh-keyscan -c -t ecdsa 127.0.0.1 2>/dev/null | grep -F {CERTIFICATE}")

    with subtest("another host's TPM does not open a wrapped certificate"):
        carry(authority, web, "/root/host-authority-cert.zip")
        refused = web.fail("cayk host import /root/host-authority-cert.zip 2>&1")
        assert "was not wrapped for this TPM" in refused, refused

    with subtest("a client takes each host's certificate from the authority"):
        # The key exchange is done, with the TPM's signature, and the
        # certificate taken, when what fails is signing in.
        for client, host in ((authority, web), (web, authority)):
            output = connect(client, host, key)
            assert "Permission denied" in output, output
            assert "verification failed" not in output, output

    with subtest("and from no other authority"):
        web.succeed("ssh-keygen -q -t ecdsa -N ''' -f /root/other")
        other = " ".join(web.succeed("cat /root/other.pub").split()[:2])
        # ssh sets aside a certificate it has no authority for, and is
        # then left with a plain key, which it was told not to take. So
        # it never gets as far as signing in.
        output = connect(web, authority, other)
        assert "Permission denied" not in output, output
        assert "not permitted by HostkeyAlgorithms" in output or "verification failed" in output, output

    with subtest("the authority recorded both certificates"):
        ledger = authority.succeed("cat /var/lib/cayk/ca/tpm/ca-ledger.jsonl").splitlines()
        assert len(ledger) == 2, ledger
        assert '"host":"web"' in ledger[0] and '"certificateSerial":0' in ledger[0], ledger
        assert '"host":"authority"' in ledger[1] and '"certificateSerial":1' in ledger[1], ledger

    with subtest("the certificates are offered after a restart"):
        web.shutdown()
        web.start()
        web.wait_for_unit("sshd.service")
        web.wait_for_open_port(22)
        output = connect(authority, web, key)
        assert "Permission denied" in output, output
  '';
}
