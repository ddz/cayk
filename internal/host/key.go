package host

import (
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/tpmkey"
)

func (program program) generate(arguments []string) error {
	flags := program.flags("generate", "[options]")
	store := storeFlag(flags)
	replace := flags.Bool("replace", false, "generate a key in place of the one there is, whose certificate is then of no use")
	if err := cli.Parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	has, err := store.hasKey()
	if err != nil {
		return err
	}
	if has && !*replace {
		return fmt.Errorf("there is a host key at %s already. --replace generates another in its place, which the clients that know this one won't know", store.keyFile())
	}

	tpm, err := program.tpm()
	if err != nil {
		return err
	}
	defer tpm.Close()
	key, err := tpmkey.Create(tpm)
	if err != nil {
		return err
	}
	sshKey, err := key.SSHKey()
	if err != nil {
		return err
	}
	if err := store.saveKey(key); err != nil {
		return fmt.Errorf("the host key can't be saved: %v", err)
	}
	// A certificate that was there is for the key that was.
	if err := store.removeCertificate(); err != nil {
		return fmt.Errorf("the host key was replaced, but the old key's certificate can't be removed: %v", err)
	}

	fmt.Fprintln(program.out, "Host key")
	fmt.Fprintf(program.out, "  %s %s\n", sshKey.Type(), ssh.FingerprintSHA256(sshKey))
	fmt.Fprintf(program.out, "Saved. The key is %s, which only this TPM can use.\n", store.keyFile())
	return nil
}

func (program program) publicKey(arguments []string) error {
	flags := program.flags("public-key", "[options]")
	store := storeFlag(flags)
	if err := cli.Parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	key, err := store.key()
	if err != nil {
		return err
	}
	sshKey, err := key.SSHKey()
	if err != nil {
		return err
	}
	_, err = program.out.Write(ssh.MarshalAuthorizedKey(sshKey))
	return err
}
