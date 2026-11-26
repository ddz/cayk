package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/ca/internal/request"
)

// issue is what the authority decides about a certificate: the request says none of it.
type issue struct {
	// identity is the certificate's key ID, which sshd logs when the certificate is used.
	identity   string
	principals []string
	validity   time.Duration
	now        time.Time
}

// ssh-keygen dates a certificate from a minute before it signs, for clocks that disagree.
const backdate = time.Minute

// certify signs a user certificate for a verified request's public key.
func certify(facts *request.Facts, authority ssh.Signer, issue issue) (*ssh.Certificate, error) {
	if issue.identity == "" {
		return nil, errors.New("a certificate needs an identity")
	}
	// A certificate with no principals is valid for every user name.
	if len(issue.principals) == 0 {
		return nil, errors.New("a certificate needs at least one principal")
	}
	if issue.validity <= 0 {
		return nil, errors.New("a certificate needs a validity longer than nothing")
	}
	var serial [8]byte
	if _, err := rand.Read(serial[:]); err != nil {
		return nil, err
	}
	certificate := &ssh.Certificate{
		Key:             facts.PublicKey,
		Serial:          binary.BigEndian.Uint64(serial[:]),
		CertType:        ssh.UserCert,
		KeyId:           issue.identity,
		ValidPrincipals: issue.principals,
		ValidAfter:      uint64(issue.now.Add(-backdate).Unix()),
		ValidBefore:     uint64(issue.now.Add(issue.validity).Unix()),
		Permissions: ssh.Permissions{
			// What ssh-keygen -s grants a user certificate.
			Extensions: map[string]string{
				"permit-X11-forwarding":   "",
				"permit-agent-forwarding": "",
				"permit-port-forwarding":  "",
				"permit-pty":              "",
				"permit-user-rc":          "",
			},
		},
	}
	if err := certificate.SignCert(rand.Reader, authority); err != nil {
		return nil, err
	}
	return certificate, nil
}

// certificateFile is the certificate as ssh-keygen writes a -cert.pub file, with the public
// key's comment.
func certificateFile(certificate *ssh.Certificate, comment string) []byte {
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(certificate)), "\n")
	if comment != "" {
		line += " " + comment
	}
	return []byte(line + "\n")
}

// parseValidity reads how long a certificate lasts, as in 52w, 90d, 12h or 1w2d. A leading plus
// is allowed, since ssh-keygen -V wants one.
func parseValidity(text string) (time.Duration, error) {
	units := map[rune]time.Duration{
		's': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour,
	}
	malformed := fmt.Errorf("%q is not a validity such as 52w, 90d or 12h", text)
	rest := strings.TrimPrefix(text, "+")
	if rest == "" {
		return 0, malformed
	}
	var total time.Duration
	for rest != "" {
		digits := strings.IndexFunc(rest, func(character rune) bool { return !unicode.IsDigit(character) })
		if digits <= 0 {
			return 0, malformed
		}
		count, err := strconv.ParseInt(rest[:digits], 10, 32)
		unit, known := units[rune(rest[digits])]
		if err != nil || !known {
			return 0, malformed
		}
		total += time.Duration(count) * unit
		rest = rest[digits+1:]
	}
	if total <= 0 {
		return 0, malformed
	}
	return total, nil
}

// parsePrincipals splits a comma-separated list, as ssh-keygen -n takes it.
func parsePrincipals(text string) []string {
	var principals []string
	for _, principal := range strings.Split(text, ",") {
		if principal = strings.TrimSpace(principal); principal != "" {
			principals = append(principals, principal)
		}
	}
	return principals
}
