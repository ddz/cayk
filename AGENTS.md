# Working on cayk

For Claude and other agents, and for people who want what an agent
would: how the repository is laid out, how to build and test it, what
has bitten before, and what has and has not been checked.

The documents in [docs](docs) say what cayk is meant to do and how it is
used. Status, history and advice on working here belong in this file,
not in them.

## What is here

`cayk` is one Go program with three commands, built from the top of the
repository so that `go install github.com/ddz/cayk@latest` finds it.

| Path | What it is |
| --- | --- |
| `main.go` | Dispatches to `cayk ca`, `cayk host` and `cayk user` |
| `internal/ca` | `cayk ca`: `sign`, `verify`, `public-key`, `init`, and the ledger |
| `internal/user` | `cayk user`: `public-key`, `request`, `import`, `list`, `config`, `agent`, and its store. `tpm.go` is all of them with `--tpm` |
| `internal/userrequest` | A user's request and its wrapped certificate: the files, `Verify`, `Wrap` and `Open`. `cayk ca` and `cayk user` use it |
| `internal/pivkey` | Opening a YubiKey's PIV application and asking for its PIN, for `cayk ca` and `cayk user` |
| `internal/sshagent` | An SSH agent's socket and answering on it, for `cayk host agent` and `cayk user agent` |
| `internal/host` | `cayk host`: `generate`, `public-key`, `request`, `import`, `agent` |
| `internal/hostrequest` | A TPM's request and its wrapped certificate, a host's or a user's by its name: the files, `Verify` and `Wrap`. `cayk ca`, `cayk host` and `cayk user --tpm` use it |
| `internal/tpmattest` | What a TPM is asked for such a request and to open its certificate: the endorsement key, the attestation key, `Request` and `Open`. `cayk host` and `cayk user --tpm` use it |
| `internal/tpmkey` | An SSH key kept in a TPM: generate, key file, load, sign. A host's key and a CA's key in a TPM are both one of these |
| `internal/archive` | The zip archives that requests and wrapped certificates are |
| `internal/certs` | The pinned Yubico and Apple certificates, and PEM parsing |
| `internal/cli` | Options, usage filled at 72 columns, and exit statuses, for every command |
| `internal/userrequest/userrequesttest`, `internal/hostrequest/hostrequesttest` | Made-up requests for tests, with keys in memory |
| `internal/tpmattest/tpmattesttest` | A made-up TPM maker for tests, which certifies the simulated TPM's endorsement key |
| `nixos/cayk.nix` | The NixOS module: `programs.cayk` and `services.cayk.host` |
| `nixos/host.nix`, `nixos/ca.nix`, `nixos/end-to-end.nix`, `nixos/user.nix` | NixOS VM tests, which are the flake's checks `host`, `ca`, `end-to-end` and `user` |
| `nixos/made-up-tpm.nix` | For those tests: a software TPM whose endorsement key a made-up maker certified |
| `home-manager/cayk.nix` | The home-manager module: `programs.cayk` and `services.cayk` |
| `flake.nix` | `cayk` as a package, the modules, the checks (`cayk` everywhere, the VM tests on Linux), a development shell and, on Linux, `gnome-ssh-askpass4` |
| `docs/certificate-authority.md` | What `cayk ca` does and how it is used |
| `docs/host-certificate-request.md` | A host's request, its wrapped certificate, and `cayk host` |
| `docs/cayk-user.md` | The request `cayk user` makes, its wrapped certificate, and `cayk user` |
| `docs/nixos-module.md` | The NixOS module's options, and what it sets up |
| `docs/home-manager-module.md` | The home-manager module's options, and what it sets up |

## Building and testing

The Go tests run a simulated TPM, which is C that links OpenSSL, so they
need the flake's shell:

```bash
nix develop --command sh -c 'go vet ./... && go test -count=1 ./...'
```

`nix build` builds `cayk` and runs the same: `go vet`, then the tests.
The flake's check `cayk` is that package, so `nix flake check` runs
both on a Mac as on Linux, and builds nothing twice.
`go build ./...` works without the shell, since only the tests link
OpenSSL.

The VM tests need Linux and KVM. On Linux, `nix flake check -L` runs
everything, and one check alone is:

```bash
nix build -L .#checks.x86_64-linux.end-to-end
```

Things to know:

- **A flake sees only files git tracks.** A new file needs `git add -N`
  before `nix build` or `nix eval` can see it, or the build fails as
  though the file were not there.
- **`nix build` prints nothing when the result is already in the
  store.** `--rebuild` runs a check again.
- **VM tests can't run on a Mac.** Evaluate them there, with `nix eval
  .#checks.x86_64-linux.<name>.drvPath`, and lint their scripts, since
  the test driver runs pyflakes on a script before it starts a machine:
  an f-string with nothing to fill in fails the build. Then have them
  run on Linux, and record here that they were.
- **`proxyVendor` and `vendorHash`.** The simulated TPM's C would be
  left out of a vendor folder. A change to `go.mod` changes the hash.
- **The package's `src` is listed file by file** in `flake.nix`:
  `go.mod`, `go.sum`, `main.go` and `internal`. A new top-level Go file
  or package must be added there.

## Conventions

- **Fill at 72 columns**: comment blocks, Markdown prose, and the help
  and usage text `cayk` prints, for a terminal of 80. `internal/cli`
  fills option help as it prints it. The usage constants are filled by
  hand, and a long example command is broken with a backslash. Tables,
  code blocks and long commands in Markdown are left as they are.
- **PIV slots in upper case**: 9A, 9C, 9D, 9E.
- **What an agent prints is in `agent_output.go`** of its package,
  a function to a message: `internal/host` for `cayk host agent` and
  `internal/user` for `cayk user agent`. A new message of an agent's
  goes there, and the two say the same thing the same way.
- **Plain, declarative prose** in comments, docs and messages. An error
  says what happened and what to do about it.
- **Documents describe what cayk does.** What was tested, when and
  where goes in [Checked, and not yet](#checked-and-not-yet) below, and
  is only said to be checked once it was run.
- **Tests replace what a command reaches outside itself**: each
  command's `program` struct holds the functions that open a YubiKey, a
  TPM or a terminal, and tests give it others. No test reaches a real
  YubiKey or TPM.

## Merging a pull request

A pull request is merged from the command line, and not with GitHub's
merge buttons. That leaves one commit on `main`, signed with its
author's key and not GitHub's, and GitHub still shows the pull request
as merged.

1. Squash the branch to one signed commit on top of `main`.
2. Force-push the branch, with `--force-with-lease`, so that the pull
   request's head is that commit.
3. Fast-forward `main` to it and push:

   ```bash
   git checkout main
   git merge --ff-only <branch>
   git push origin main
   ```

Things to know:

- **Ask before pushing `main` or force-pushing**, unless the request
  says to do so.
- **GitHub marks a pull request as merged when `main` holds its head
  commit.** A commit that is amended or rebased after the force-push
  is another commit, and its pull request stays open.
- **Each of GitHub's buttons puts another commit on `main`.** A merge
  commit and a squashed one are signed with GitHub's key, and a rebased
  one is not signed at all.
- **Check that the commit is signed before pushing `main`.** The
  author's git signs commits as it makes them, with `commit.gpgsign`
  and an SSH key, and one made where that is not set is not signed.
  `git cat-file commit <commit>` shows a `gpgsig` header for one that
  is, and GitHub says whether it verified.

## Why some things are as they are

- **The storage key's template is the TCG's H-2, with an empty unique
  field**, which the TPM 2.0 Key Files specification has a reader make.
  go-tpm's `ECCSRKTemplate` fills that field with zeros, which makes
  another key, so a key file would not load elsewhere.
- **Go's SSH library will not sign a certificate with no principals**,
  so `cayk ca sign` requires `-n`.
- **`-V` takes no bare number**, which could as easily be a date as a
  count of seconds.
- **sshd reads the file `HostKey` names as a private key first**, and
  warns at length of one that others can read, before it reads it as a
  public key. So the agent writes the public key for its owner alone.
- **sshd lists no `hostkey` in `sshd -T` for a key it reaches through
  an agent.** `ssh-keyscan` is what shows which keys it offers.
- **The agent is ordered before `sshd.service` and not before
  `sshd.socket`.** A service is after every socket, so ordering one
  before a socket is a cycle, which systemd breaks by leaving the
  socket out.
- **With no host keys in files, NixOS's `sshd-keygen` has nothing to
  run**, which systemd refuses. The module turns
  `services.openssh.generateHostKeys` off then.
- **`cayk host agent --certificate` takes the archive the authority
  made**, and not the two files `import` keeps, so that a host's
  configuration holds one file that nothing on the host had to make.
  The agent is then the first to check it, and does not fail for one
  it can't offer, as it does not for one that has expired.
- **The module's `key` and `certificate` are sshd's
  `restartTriggers`.** sshd reads what the agent writes only when it
  starts, and the path the agent writes to does not change with them.
- **The simulated TPM is one to a process.** A second
  `simulator.OpenSimulator` waits for the first to close, for ever in a
  test that holds both.
- **A credential says which endorsement key it was made for by the
  size of its secret**: 256 bytes for RSA 2048, and a point on P-256
  otherwise. That is why `cayk host` has no option to say.
- **`ssh` with a certificate from an authority it does not know** sets
  the certificate aside and is left with the plain key. With
  `HostKeyAlgorithms` naming certificates alone it then says the key is
  not permitted, not that verification failed.
- **`cayk ca init` stores the management key where `ykman piv access
  change-management-key --protect` does**, and does not set the flag by
  which `ykman` knows to look there: piv-go has no call for it.
- **`cayk user`'s document is `docs/cayk-user.md`**, since the branch
  with the Mac app, `claude/macos`, has a
  `docs/user-certificate-request.md` for the app's request. That
  branch still has `internal/ca/request`, which is
  `internal/userrequest` here.
- **A request from `cayk user` is known by its lack of an App Attest
  file**, and its certificate is wrapped for that reason alone. The
  app's request, which has one, gets its certificate plain as before.
- **`cayk user config` prints nothing to standard output that is not
  `ssh`'s configuration**: what a certificate says is in comments, and
  what went wrong goes to standard error. Its output is redirected to
  a file that `ssh` reads.
- **`cayk user agent` goes by the public key files in the store** for
  which key a YubiKey is to have, with a certificate or without. So
  `public-key` and `request` keep that file,
  which only `import` did at first, and `agent` and `config` keep it
  for a connected YubiKey the store has none for. That was added
  after a first run on Linux, where an agent started before
  `public-key` was run offered nothing.
- **The agent opens a YubiKey and sees its key before it offers
  it**, and holds it from then on, as yubikey-agent does. It offered
  what the store had at first, with no YubiKey opened, and so offered
  keys it then could not sign with, as when GnuPG's scdaemon held the
  YubiKey. While it signs it opens nothing and offers what it last
  did: whoever asks is not to wait for a touch.
- **`ssh-add -D` and a hangup signal have the agent let go**, as
  they have yubikey-agent, since nothing else has a program that
  holds a YubiKey exclusively give way to another.
- **Go's SSH agent server gives `Sign` the key as the bytes the client
  sent**, an `*agent.Key` and not a parsed key or certificate. The
  agent parses it to find a certificate's key.
- **An authority's key in a TPM is on the strongest curve the TPM
  has**, P-521, P-384 or P-256, since it outlasts what it signs. A
  host's key and a user's are on P-384 where the TPM has it and on
  P-256 otherwise, and never on P-521: they sign at every connection
  and are replaced sooner, and P-521 costs more for each signature.
  The attestation key and the storage key stay on P-256: the
  authority takes an attestation key on no other curve, and the
  storage key is the TCG's template, which wraps the key's file and
  signs nothing.
- **A YubiKey is not asked which curves it has.** P-384 is the
  strongest its PIV application has for ECDSA, and it came with the
  YubiKey 4, as did the attestation that `init` takes.
- **`cayk user --tpm` is there so that `cayk user` and the
  home-manager module can be tested in a VM**, which has a software
  TPM and no YubiKey. It is `cayk host`'s request and wrapped
  certificate with a user's certificate in it, so that nothing of the
  authority's checks is new but the name.
- **A TPM's request is a user's by its name, `tpm-`**, and the name's
  kind is in the qualifying data's first words. With the name alone, a
  host's request that was renamed would be answered with a user's
  certificate for the host's key.
- **`cayk user agent --tpm` offers the TPM's key and looks at no
  YubiKey**, so that it runs where there is no pcscd, and says nothing
  of there being none.
- **`cayk user agent --tpm` takes the hangup signal and does
  nothing for it.** Go ends a program at a hangup it does not take,
  and the home-manager module's unit sends one at a reload. The first
  run of the `user` check found the agent ended that way.
- **The flake has home-manager as an input for the `user` check
  alone.** The module is a function that whatever home-manager
  imports it calls.
- **The home-manager module sets nothing of `programs.ssh`.**
  home-manager is replacing `matchBlocks` with `settings`, and
  warns of the first where it has the second, so a module that
  wrote the `IdentityAgent` line would suit one or the other. It
  gives the socket out as `identityAgent` for the user to place.
- **The home-manager module always passes `--store`**, as
  home-manager's `xdg.dataHome` has it. A service has none of a
  shell's variables, so an `XDG_DATA_HOME` that home-manager sets
  for a session would have the agent and the commands run by hand
  go by two stores.
- **`cayk user config` prints `IdentityAgent`**, which has `ssh` look
  in `cayk user agent` and not in the agent `SSH_AUTH_SOCK` names, for
  the hosts the file is included for.
- **`cayk user list` prints paths and nothing else**, since its
  output is another command's arguments, as in `ssh-add -s pkcs11.so
  $(cayk user list)`. It was first what `config` is now.
- **`cayk user agent` lets go of a YubiKey it has not used for a
  while**, since piv-go holds a card exclusively and `request`,
  `import`, `cayk ca` and the Cayk app all need it too. It keeps it
  that long so that a slot whose PIN policy is once asks once.
- **`cayk user agent` asks for the PIN with `$SSH_ASKPASS`**, since
  an agent is not the program whose terminal the user is at. It does
  not ask for `$DISPLAY` as OpenSSH does, since a Mac sets none.
- **The agent says nothing of a touch where the user is**: the
  YubiKey's blinking does. An askpass program was run for that at
  first, as OpenSSH's agent runs one, with `SSH_ASKPASS_PROMPT=none`
  and then `confirm`, and was more in the way than of use. seahorse's
  asks for a passphrase whatever it is told, `gnome-ssh-askpass4`
  shows two buttons for `none` that do the same, and a script must
  pass on the signal that takes its window down.
- **Nothing cancels a signature that a YubiKey waits for a touch to
  make.** `Close` on piv-go's YubiKey waits for the signature to end,
  and so does a second process that opens the YubiKey after the one
  that was signing is killed. A YubiKey 5 gives up after about 15
  seconds.
- **A YubiKey that was let go of and opened again may have its PIN
  still**, when nothing reset it: piv-go asks a slot whose policy is
  once only when the YubiKey says it must. So whether a signature
  will ask for the PIN can't be told from the slot's policy.
- **A socket's path is at most 104 bytes on a Mac**, which a test's
  own temporary folder exceeds. The agent's tests make a short one.
- **Go's SSH agent server logs each request it refuses** with the
  standard logger, as `agent 13: ...`. Both agents show those lines.
- **A wrapped user certificate carries the request's attestation
  file**, so that `import` can make HPKE's `info` with nothing kept
  from when the request was made.
- **piv-go's key for a slot is not an `ecdh.KeyExchanger`**: it has
  `ECDH` and neither `PublicKey` nor `Curve`. `userrequest.Open` takes
  the public key and a function, and makes one.
- **piv-go connects to a card exclusively**, by its source, which is
  what makes holding a YubiKey a lock on its ledger.

## Checked, and not yet

Say what was run, where and when. Software stands in for hardware in
every test here: the simulated TPM is the TCG's reference
implementation, as go-tpm-tools builds it, and the VMs' TPMs are swtpm.

### Checked

**Go tests**, on a Mac on 2026-11-29 and in `nix build` on a Mac and on
Linux:

- `cayk host`, every command against the simulated TPM, with a made-up
  maker certifying its EK and `hostrequest` as the CA: a key that is
  generated, requested for and replaced, an agent whose signature
  verifies under the key `public-key` prints, what the agent writes
  for sshd with a certificate, without one and with one that has
  expired, an ECC EK whose certificate is in the TPM, an RSA EK whose
  certificate is in a file, a certificate wrapped for a request with a
  forged AK, which the TPM does not open, and the requests and
  certificates that are refused.
- A real sshd, OpenSSH 10.6p1, whose configuration includes what `cayk
  host agent` wrote and has no other host key: it offers the host
  certificate to Go's SSH client, proves it holds the key through the
  agent, and says nothing against the files it was given. This one is
  passed over in `nix build` on a Mac, where sshd can't make its own
  sandbox.
- `cayk ca sign` and `cayk ca verify` with made-up requests of both
  kinds, and authority keys held in memory, ECDSA, RSA and Ed25519. Go's
  SSH library takes the certificates as valid, and `ssh-keygen -L` reads
  a user's with the identity, principals and options it was given.
- A wrapped certificate opened as a TPM opens one, by code written for
  the tests from the TPM's specification.
- An authority in the simulated TPM: it makes its key, signs with it,
  and a second run is refused the key while a first holds it.
- `cayk ca init` against a made-up card.

**Go tests of `cayk user`**, on a Mac on 2026-12-01 and in `nix build`
there, against a made-up YubiKey whose key is in memory and whose
Yubico is made up:

- `request` and `public-key` for keys on P-256 and P-384, a request
  that `userrequest.Verify` accepts, an RSA key and a key the YubiKey
  does not attest, which are refused.
- A certificate wrapped with HPKE, by `cayk ca sign` and by the tests'
  own authority, that `import` opens and keeps, and the ones it does
  not: a wrong PIN, a YubiKey with another key, a certificate wrapped
  for another request, a host's, an expired one, one for another key,
  and one by another authority than `--authority` names.
- `cayk ca sign` writing only the wrapped certificate for such a
  request, recording it, refusing it a second time, and refusing it
  with `--require-app-attest`.
- `config` and `list`, added on 2026-12-02. `config`: a line for each
  certificate that is valid, in quotes for a path with a space, an
  expired one's line as a comment, a file that is not a certificate
  left out, and an empty store. `list`: the paths of the valid ones
  alone, and the same two left out.

- `agent`, added on 2026-12-02, with Go's SSH agent client and the
  race detector: a certificate and its key offered, a signature asked for by either that verifies, the PIN asked
  for once while the YubiKey is held, a YubiKey let go of after
  `--hold` and when the agent stops, an expired certificate's key
  offered alone, a certificate kept while the agent runs, and what is
  refused: a key it does not offer, a YubiKey with another key, a
  wrong PIN, and a YubiKey that is not connected.

- Offering what is connected, and letting go, added on 2026-12-05: a
  key offered once its YubiKey is opened and seen to have it, with no
  PIN asked for, and the YubiKey held from then on. A key not offered,
  with nothing said, when its YubiKey is not connected, is taken out
  while it is held, or has another key. Every YubiKey let go of at
  `ssh-add -D` and at a hangup signal, and opened again the next time
  the agent is asked what it offers.

- A key with no certificate, added on 2026-12-05: `public-key` and
  `request` keeping the public key, and `public-key` printing it when
  it can't be kept, the agent offering that key alone and signing with
  it, then with a certificate kept while it runs, and alone again when
  the certificate is for another key, and `config` printing the
  agent, each key and its certificate, the socket `--socket` names,
  and a certificate for another key as a comment.

- Finding a YubiKey, added on 2026-12-05: the agent keeping and
  offering the key of a made-up YubiKey that is connected when it
  starts, or that makes a key while it runs, offering nothing of one
  with no key, and having a YubiKey whose key is kept attest nothing.
  `config` doing the same for one that is connected. Neither says
  anything of what it finds.

- Askpass, added on 2026-12-05, with shell scripts as the program:
  the PIN as the first line of what it prints, `SSH_ASKPASS_PROMPT`
  not set for the PIN, though the test has it set, each value of
  `SSH_ASKPASS_REQUIRE`, and a program that is dismissed, answers
  nothing or is not there.

**`cayk user config` with OpenSSH, by hand** on a Mac on 2026-12-02:
`ssh -G -F` read a file of its output for a store whose path has a
space in it, and reported the `CertificateFile` it names. The
certificate was the one from the real YubiKey the day before, which
had expired, so its line was uncommented by hand first.

**`cayk user` with a real YubiKey, by hand** on a Mac on 2026-12-01,
with the Cayk app not running: a YubiKey 5C Nano (firmware 5.7.1)
whose 9A key is ECDSA P-384, with a PIN policy of once and a touch
policy of always. `public-key` and `request` asked for nothing, and
`cayk ca verify` took the request against the pinned Yubico
authorities and refused it with `--require-app-attest`. An authority
with a key in memory, in a test that is not kept, verified the request
and wrapped a certificate, and not `cayk ca sign`. `import` asked for
the PIN on the terminal, opened the certificate with the YubiKey and
kept it, and `ssh-keygen -L` read what it kept.

**`cayk user list` with `ssh-add -s` and a real YubiKey, by hand** on a
Mac on 2026-12-02, with the same YubiKey and a certificate made and
imported as the day before: `ssh-add -s libykcs11.dylib $(cayk user
list)`, with ykcs11 from yubico-piv-tool 2.7.3 and the Mac's own
`ssh-add` and `ssh-agent`, added the card, and `ssh-add -l` then
listed the 9A key as ECDSA-CERT beside the plain key. The agent was
one started for it, with `-P '/nix/store/*'`: `ssh-agent` takes a
PKCS#11 module only from `/usr/lib` and `/usr/local/lib` unless told
otherwise, and gpg-agent, as an SSH agent, takes none. `import` with a
wrong PIN said so with the tries left, and `import` while gpg's
scdaemon held the YubiKey said that it could not be opened.

**`cayk user agent` with a real YubiKey and a real sshd, by hand** on
a Mac on 2026-12-02, with the same YubiKey and a certificate made and
imported as before. The agent ran on a terminal with no
`SSH_ASKPASS`. `ssh-add -l` listed the certificate and the key through
it. Then the Mac's `ssh`, OpenSSH 10.6p1, with `IdentityAgent` naming
the agent and no other key, signed in to an sshd 10.6p1 on the same
Mac whose `TrustedUserCAKeys` was the authority's key: the agent
asked for the PIN on its terminal, the YubiKey signed, and sshd
accepted the certificate by its identity and serial number. An
`agent` whose socket's path was too long said so. In a second run of
the agent, two sign-ins one after the other both succeeded, and the
agent asked for the PIN before the first alone. In a third, with
`SSH_ASKPASS` naming a script that asks with a dialog, by `osascript`,
a sign-in succeeded and the agent asked nothing on its terminal.

**`cayk user agent` asking with askpass, with a real YubiKey**, by
hand on a Mac on 2026-12-05, with the same YubiKey, a new request and
a certificate made and imported as before. The agent ran with no
terminal to read from, and `SSH_ASKPASS` naming a script that shows a
dialog, by `osascript`. Two sign-ins to the same sshd one after the
other both succeeded, and the script was run for the PIN before the
first alone. The agent then ran the script for a notice of each touch
as well, which it does no more.

**The agent with no notice of a touch, with a real YubiKey**, by hand
on a Mac on 2026-12-05, with the same YubiKey, a store that was new
and the askpass script as before. Two signatures were asked for with
`ssh-keygen -Y sign` through the agent, one after the other, and
both were made at a touch. The script was run once, for the PIN
before the first, with `SSH_ASKPASS_PROMPT` not set.

**The agent holding a real YubiKey and letting go**, by hand on a Mac
on 2026-12-05, with the same YubiKey, a store that was new and the
askpass script as before. `cayk user public-key` with another store
stood for another program. It opened the YubiKey before the agent
was asked anything, and could not after `ssh-add -l` through the
agent, which listed the key and asked for no PIN. It could again
after `ssh-add -D`, and after a hangup signal, each of which the
agent said it let go for, and `ssh-add -l` listed the key again after
each. A signature with `ssh-keygen -Y sign` in between was made,
with the PIN asked for once.

**What does not cancel a signature**, by hand on a Mac on 2026-12-05
with the same YubiKey, in a test that is not kept. `Close` on the
YubiKey, 8 seconds after the PIN, had not returned 5 seconds later,
and the signature ended by itself 14 seconds after the PIN, with
status 6982. With the signature in another process that was killed
8 seconds after the PIN, the YubiKey could not be opened again until
14.5 seconds after it. And a YubiKey that the agent let go of after
a signature and opened again for the next signed with no PIN asked
for.

**The home-manager module, evaluated** on a Mac on 2026-12-05, with
home-manager's main branch of that day, which calls itself 27.05,
and the flake's nixpkgs: a configuration with the module and
`services.cayk.enable` evaluated to a generation's derivation for
`x86_64-linux` and for `aarch64-darwin`, with the unit's command, the
launchd agent's arguments and `identityAgent` as expected, with the
options as they are unless given and with `store`, `socket`, `hold`
and `askpass` all given. With
`programs.ssh.settings."*".IdentityAgent` set from `identityAgent`,
`~/.ssh/config` had that line. With `tpm`, the unit's command ended
`--tpm` for Linux, and the configuration was refused for a Mac.
Nothing was built or run.

**Go tests of `cayk user --tpm`**, on a Mac on 2026-12-05 and in `nix
build` there, with the race detector, against the simulated TPM, whose
endorsement key a made-up maker certified, and `hostrequest` as the
CA:

- The TPM generating the key once, for `public-key`, `request` or
  `agent`, kept for its owner alone, with the comment `<user>@<host>`
  or the one given.
- A request that `hostrequest.Verify` accepts as a user's, a
  certificate wrapped for it that `import --tpm` has the TPM open and
  keeps, and `config` printing the key's and the certificate's lines.
- The agent offering the key alone, signing with it, offering a
  certificate that is imported while it runs and signing for that,
  and offering none that has expired.
- What is refused: a user's request renamed as a host's and a host's
  as a user's, a host's certificate, one for another key, an expired
  one, one by another authority than `--authority` names, `import`
  with no key, `--device` beside `--tpm`, and `--name` without it.
- `cayk ca sign` answering a made-up user's request for a key in a
  TPM with a user's certificate, wrapped, recording it as a user's,
  and refusing it with `--require-app-attest`.
- `cayk host`'s tests, which pass as before with its TPM calls moved
  to `internal/tpmattest`.

**The strongest curve for an authority in a TPM**, in Go tests on a
Mac on 2026-12-06 and in `nix build` there: the choice among P-521,
P-384 and P-256 for made-up TPMs that have some of the curves and
hashes and not others, and `cayk ca init --tpm` against the simulated
TPM, which has them all, making a key on P-521 that signs a
certificate Go's SSH library takes as valid. The same day, a host's
key and a user's on P-384 from the simulated TPM, in every test of
`cayk host` and `cayk user --tpm`: a request the authority's half
verifies, a certificate imported, an agent's signature that verifies,
and a real sshd, OpenSSH 10.6p1, offering a host certificate for the
P-384 key through the agent.

**The check `cayk`**, on a Mac on 2026-12-06: `nix flake check` there
ran it and nothing else, with `go vet` and then every package's
tests in the sandbox, where the test with a real sshd is passed
over.

**`nix flake check` on Linux**, as a whole on 2026-12-06, at the commit
that put an authority's key in a TPM on the strongest curve the TPM
has and a host's and a user's on P-384 where it has that: the check
`cayk`, with `go vet` and the Go tests, and `host`, `ca`,
`end-to-end` and `user`, all passed.

**The curves swtpm gave the keys**, as the logs of that run of
2026-12-06 show them. In `end-to-end` the authority's key was on
P-521 and both hosts' keys on P-384: `ssh`, OpenSSH on NixOS, was
given `ecdsa-sha2-nistp384-cert-v01@openssh.com` as the only host key
algorithm and a `@cert-authority` line with the P-521 key, and took
the certificate. The agents wrote a P-384 key for sshd in `host`,
`ca` and `end-to-end`, and for the user in `user`, whose certificate
sshd accepted.

**The `user` check**, on Linux on 2026-12-06, for `x86_64-linux`: the
home-manager module's service started the agent with `--tpm` for a
user in the group `tss`, with no one signed in, and the agent offered
the key the TPM generated. The authority verified her request as a
user's and signed it, another machine's TPM did not open the wrapped
certificate, hers did, and `ssh`, told of the agent by the module's
`identityAgent`, signed in to sshd with the certificate. The
service's reload left the agent running, an agent that was killed
was started again, and the machine, restarted, signed in with the
same key. A first run that day ended at the reload, which ended the
agent as it then was.

**`IdentityFile` naming a public key's file, with OpenSSH, by hand**
on a Mac on 2026-12-05, with no YubiKey: a key in OpenSSH's own
`ssh-agent` whose private key's file was removed, and a configuration
of the two lines `cayk user config` prints for a key with no
certificate, `IdentityAgent` and `IdentityFile`, the second for a
path with a space in it. The Mac's `ssh`, OpenSSH 10.6p1, with
`IdentitiesOnly`, signed in to an sshd 10.6p1 whose `authorized_keys`
had the key, and said nothing against the file.

**A key with no certificate, with a real YubiKey and a real sshd**, by
hand on a Mac on 2026-12-05, with the same YubiKey and a store that
was new. `public-key` kept the key, asking for nothing. `config`
printed `IdentityAgent` and `IdentityFile` lines for it and said it
has no certificate. `agent`, with the askpass script as before, listed
the key alone, as `ssh-add -l` did through it. The Mac's `ssh`, with
what `config` printed as its whole configuration and
`IdentitiesOnly`, signed in twice to an sshd 10.6p1 whose
`authorized_keys` had the key: sshd accepted the plain key each time,
and the PIN was asked for before the first alone.

**`agent` and `config` finding a real YubiKey, by hand** on a Mac on
2026-12-05, with the same YubiKey and stores that were not there:
`config` kept the key, said on standard error that it found the
YubiKey, and printed the lines for it. `agent` did the same when it
started, listed the key as its own output, and `ssh-add -l` through it
listed the key twice running.

**Two real user's requests**, saved on 2026-11-23 and 2026-11-24 for a
key in slot 9A of a YubiKey 5C Nano (firmware 5.7.1, ECDSA P-384), with
an App Attest key that Apple attested in its production environment.
Both verified with `cayk ca verify` against the pinned authorities on
2026-11-26, a day after the App Attest key's certificate expired. The
second's attestation certificate had another serial number, 16
random-looking bytes each time, and its App Attest counter was 2 where
the first's was 1.

**`nix flake check` on Linux**, as a whole on 2026-11-29 after the last
change to the module's units, and `end-to-end` again that day after it
was changed to reload sshd:

- `host`: three machines with the module and no certificate. One has
  the options as they are unless given: the TPM generates the host key,
  sshd starts once the agent answers and offers that key and no other,
  an agent that is killed is started again, and the same key is offered
  after a restart. One has `store`, `generateKey` and `replaceHostKeys`
  all otherwise: it has sshd and no agent until its key is generated by
  hand, and then offers that key beside sshd's own. One has
  `services.openssh.startWhenNeeded`, and the sshd its socket starts
  offers the key in the TPM.
- `ca`: an authority whose key is in the machine's TPM, signing a
  host's requests that the machine makes of its own host key. `init
  --tpm`, `public-key`, `verify`, the requests and command lines `sign`
  refuses, a certificate as `ssh-keygen -L` reads it, the ledger and
  its numbering, a request signed again, one run holding the key at a
  time, another store, and a restart. A second machine, which has
  `programs.cayk` and nothing else of the module, with no sshd and no
  agent, is an authority that signs the first machine's request. That
  machine was added after the whole check passed, and `ca` passed
  again with it the same day.
- `end-to-end`: two machines, one of them an authority whose key is in
  its TPM and which is a host too. A made-up maker certifies each TPM's
  EK before the machine starts, with tpm2-tools and the TCG's standard
  template. Each machine makes a request, the authority verifies and
  signs it, and the machine imports the wrapped certificate, which the
  other machine's TPM does not open. Once the agent is started again
  and sshd is reloaded, `ssh` on the other machine takes the host
  certificate from that authority and from no other, and a machine
  that is restarted offers its certificate again.

**Go tests of a host key and certificate kept elsewhere**, added on
2026-12-05 and run on a Mac that day, against the simulated TPM:
`generate`, `public-key`, `request` and `import` with `--key` or
`CAYK_HOST_KEY`, with no store made until `import`, and the agent
with `--key` and `--certificate` writing the certificate for sshd from
the authority's archive, and offering the key alone for an archive
that is not there or holds another key's certificate.

**By hand, once, in tests that are not kept**: on 2026-11-27,
[go-tpm-keyfiles](https://github.com/foxboron/go-tpm-keyfiles) read a
key `cayk host` generated, loaded it in the simulated TPM and signed
with it, and `cayk host` read a key that library made.

### Not yet

In the tests:

- Whether the test with a real sshd runs in `nix build` on Linux or is
  passed over as on a Mac. The build passes either way.
- In a VM: an RSA EK, `generate --replace`, a certificate that has
  expired, and `request` with `--name` or `--ek-cert`. The Go tests
  cover each against the simulated TPM.

- The module's `key` and `certificate`, added on 2026-12-05. The
  `host` check has a machine whose configuration names its key, and
  was evaluated and its script linted on a Mac, and has not run since.
  No VM test gives a machine `certificate`. Nothing has shown that
  switching to a configuration with another key or certificate starts
  the agent before it starts sshd again, or that a login shell has
  `CAYK_HOST_KEY`.

On hardware, where nothing has been tried:

- A real TPM, for a host's key or an authority's, and a real EK
  certificate. Some name their key as RSA-OAEP, which Go's
  `crypto/x509` does not read, and `cayk host` refuses those, as it
  does a TPM whose EK is not from the standard template.
- A TPM whose owner hierarchy or endorsement hierarchy has an
  authorization. `cayk host` takes both to be empty.
- `cayk user` with a YubiKey on Linux, with a key on P-256, with
  other PIN and touch policies than once and always,
  and with a YubiKey 4, whose attestation `import` reads the PIN
  policy from.
- `cayk ca sign` with a YubiKey answering a request from `cayk user`.
- `cayk ca sign`, `public-key` and `init` with a YubiKey: opening it,
  the PIN prompt, the touch, a wrong PIN, and a second run being
  refused the YubiKey while a first holds it.
- `cayk ca` with a YubiKey on Linux, which takes `pcscd`.
- A YubiKey on firmware 5.7.4 or later, whose attestation chain runs
  through Yubico's intermediates.

Elsewhere:

- A user certificate `cayk ca sign` made, with sshd. One that a
  throwaway authority made has signed in.
- The `CertificateFile` line `cayk user import` prints, with `ssh` and
  a key it reaches through an agent or a PKCS#11 module.
- Signing in to a host with a certificate that `ssh-agent` holds
  that way, or that `CertificateFile` names.
- `cayk user agent` letting go of a real YubiKey after `--hold`, and
  with an askpass program that is not a script written for the test.
- The agent with GnuPG's scdaemon: a key not offered while scdaemon
  holds the YubiKey, offered once it is stopped, and scdaemon
  reaching the YubiKey after `ssh-add -D`. And any of holding and
  letting go on Linux.
- `agent` and `config` finding a real YubiKey on Linux, and one that
  is connected while the agent runs.
- The `user` check for `aarch64-linux`.
- Which curve swtpm gave the authority's key in the `ca` and `user`
  checks: their logs do not show it. It is the same swtpm and the
  same `cayk` as in `end-to-end`, where it was P-521.
- A real TPM's choice of curve, and one that lists a curve it then
  does not make a key on.
- The home-manager module on a Mac, built and switched to: the
  launchd agent starting the agent. And on either: its reload
  letting go of a YubiKey, an askpass program asking from the
  service, and the module with a released home-manager, which has
  `matchBlocks` and no `settings`.
- `cayk user --tpm` with a real TPM, and as a user who is not in the
  TPM device's group.
- Askpass with `SSH_ASKPASS_REQUIRE` and a real YubiKey, and with
  `ssh-askpass` on Linux.
- The flake's `gnome-ssh-askpass4` asking for a PIN, since the agent
  shows no notice of a touch. It was built and used on Linux on
  2026-12-05 with the agent as it was then, and showed the notice.
- Whether a signature can be cancelled on Linux, where pcscd is
  between the agent and the YubiKey, and how long a YubiKey other
  than this one waits for a touch.
- `cayk user` in a VM test, and `nix build` on Linux since `cayk user`
  was added.
- The systemd unit in `docs/host-certificate-request.md` for a host
  that is not NixOS. The module's unit, which is checked, is the same
  but for its paths.
- `host-key.pem` with OpenSSL's TPM providers.
- A user's request whose App Attest key is not a development build's.
