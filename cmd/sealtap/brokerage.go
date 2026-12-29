package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"

	"sealtap.dev/sealtap/internal/claim"
	"sealtap.dev/sealtap/internal/config"
)

// The age commands of the broker host (DESIGN.md section 18, "Credentials
// from the config repo"). The pullgate recipe uses them to take a broker
// credential from an age-encrypted file of the config repo:
//
//   - age-keygen makes the host's age identity once, and prints its
//     recipient (the public key);
//   - age-recipient prints the recipient again;
//   - age-check checks the form of NAME.age files as data, with no key;
//
// The identity is of age's post-quantum hybrid type (ML-KEM-768 with
// X25519; recipients start with age1pq1): a NAME.age stays in the git
// history for good, so it must stay closed also to a later quantum
// computer. Encrypting to it needs age 1.3.0 or newer.
//   - age-to-cred decrypts one file with the identity, in memory, and
//     gives the value to systemd-creds encrypt on a pipe.
//
// The value is never written to a file, an argument, the environment,
// stdout or stderr. The identity is never printed.

// ageIdentityName is the credential name of the identity. No
// credentials/NAME.age may have it.
const ageIdentityName = "age-identity"

// defaultAgeIdentity is the host's age identity: itself a systemd
// credential, so it is bound to this host (and its TPM2 chip) like every
// other credential, and a copy of the disk with the git history of the
// config repo opens nothing.
const defaultAgeIdentity = "/etc/sealtap/credentials/age-identity.cred"

// ageMaxFile is the most bytes of one NAME.age file, in armor.
const ageMaxFile = 16 * 1024

// ageNameRE is the rule of a credential name: the NAME of
// LoadCredentialEncrypted=NAME:..., and of NAME.age.
var ageNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// ageWithKeyRE is the rule of the --with-key value of systemd-creds: a
// key of the host or of the TPM2 chip; never null (no encryption).
var ageWithKeyRE = regexp.MustCompile(`^(host|tpm2|host\+tpm2)$`)

const brokerAgeUsage = `Usage: sealtap broker age-keygen --with-key KEY [--identity FILE]
       sealtap broker age-recipient [--identity FILE]
       sealtap broker age-check FILE...
       sealtap broker age-to-cred --name NAME --with-key KEY [--identity FILE] FILE OUT

The age identity of the broker host, and broker credentials from
age-encrypted files of the config repo (docs/setup.md, "Credentials
from the config repo").

  age-keygen     make the identity if there is none, as a systemd
                 credential (systemd-creds encrypt --name=age-identity),
                 and print its recipient (age1pq1...). An identity that is
                 there is kept, never changed. Run it as root
  age-recipient  print the recipient of the identity again. Run it as root
  age-check      check each FILE as data, with no key: a plain file of at
                 most 16 KiB, in age armor, for exactly one post-quantum
                 recipient (age1pq1...). It cannot tell which one: only
                 the identity can
  age-to-cred    decrypt FILE with the identity, in memory, and run
                 systemd-creds encrypt --name=NAME --with-key=KEY - OUT
                 with the value on its stdin. One line break at the end of
                 the value is dropped. Run it as root

  --identity FILE  the identity (default /etc/sealtap/credentials/age-identity.cred)
  --name NAME      the credential name, as in LoadCredentialEncrypted=NAME:
  --with-key KEY   the --with-key of systemd-creds encrypt: host+tpm2, host
                   or tpm2 (docs/setup.md, "Encrypted credentials")

No command prints the value or the identity. Exit codes: 0 done, 1 an
error, 64 wrong usage.
`

// runBrokerAge runs one age command of the broker; sub is its name.
func runBrokerAge(sub string, args []string, stdout, stderr io.Writer) int {
	cmd := "broker " + sub
	fs := flag.NewFlagSet("sealtap "+cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var identity, name, withKey *string
	if sub != "age-check" {
		identity = fs.String("identity", defaultAgeIdentity, "the age identity")
	}
	if sub == "age-to-cred" {
		name = fs.String("name", "", "the credential name")
	}
	if sub == "age-to-cred" || sub == "age-keygen" {
		withKey = fs.String("with-key", "", "the --with-key of systemd-creds")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stdout, brokerAgeUsage)
			return exitOK
		}
		return parseErrorCode(stderr, cmd, err)
	}
	if withKey != nil && !ageWithKeyRE.MatchString(*withKey) {
		return usageFail(stderr, cmd, "give --with-key host+tpm2, host or tpm2")
	}
	switch sub {
	case "age-keygen", "age-recipient":
		if fs.NArg() > 0 {
			return usageFail(stderr, cmd, fmt.Sprintf("unexpected argument %.64q; it takes only --identity FILE", fs.Arg(0)))
		}
		if sub == "age-keygen" {
			return ageKeygen(*identity, *withKey, stdout, stderr)
		}
		id, err := readAgeIdentity(*identity, stderr)
		if err != nil {
			return fail(stderr, exitFailure, err.Error())
		}
		_, _ = fmt.Fprintln(stdout, id.Recipient().String())
		return exitOK
	case "age-check":
		if fs.NArg() == 0 {
			return usageFail(stderr, cmd, "give at least one FILE")
		}
		bad := 0
		for _, f := range fs.Args() {
			if _, err := readAgeFile(f); err != nil {
				_, _ = fmt.Fprintf(stderr, "sealtap broker age-check: %s\n", claim.Line(err.Error(), checkLineMax))
				bad++
			}
		}
		if bad > 0 {
			return fail(stderr, exitFailure, fmt.Sprintf("%d of %d files failed the check; encrypt each again "+
				"with age -a -R credentials/recipient.txt (docs/setup.md, \"Credentials from the config repo\")", bad, fs.NArg()))
		}
		return exitOK
	default: // age-to-cred
		if fs.NArg() != 2 {
			return usageFail(stderr, cmd, "give FILE and OUT, and --name NAME")
		}
		if !ageNameRE.MatchString(*name) || *name == ageIdentityName {
			return usageFail(stderr, cmd, "--name must be 1 to 64 letters, digits, \"-\" or \"_\", start with a letter "+
				"or digit, and not be "+ageIdentityName)
		}
		if err := ageToCred(*identity, *name, *withKey, fs.Arg(0), fs.Arg(1), stderr); err != nil {
			return fail(stderr, exitFailure, err.Error())
		}
		return exitOK
	}
}

// systemdCreds runs systemd-creds with args and the bytes in on its
// stdin, and returns its stdout. Its stderr goes to stderr, one cleaned
// line: systemd-creds prints no value there.
func systemdCreds(args []string, in []byte, stderr io.Writer) ([]byte, error) {
	cmd := exec.Command("systemd-creds", args...) //nolint:gosec,noctx // G204: a fixed program; no value in an argument.
	cmd.Stdin = bytes.NewReader(in)
	var out, msg bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &msg
	if err := cmd.Run(); err != nil {
		wipe(out.Bytes())
		if msg.Len() > 0 {
			_, _ = fmt.Fprintf(stderr, "systemd-creds: %s\n", claim.Line(msg.String(), 400))
		}
		return nil, err
	}
	return out.Bytes(), nil
}

// ageKeygen makes the identity at path if there is none, and prints its
// recipient. It never replaces a file that is there.
func ageKeygen(path, withKey string, stdout, stderr io.Writer) int {
	if _, err := os.Lstat(path); err == nil {
		id, err := readAgeIdentity(path, stderr)
		if err != nil {
			return fail(stderr, exitFailure, err.Error())
		}
		_, _ = fmt.Fprintf(stderr, "sealtap broker age-keygen: kept the identity in %s\n", path)
		_, _ = fmt.Fprintln(stdout, id.Recipient().String())
		return exitOK
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fail(stderr, exitFailure, fmt.Sprintf("cannot look at %s: %v; check the directory as root", path, errors.Unwrap(err)))
	}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return fail(stderr, exitFailure, "cannot make an age identity: no random numbers")
	}
	secret := []byte(id.String() + "\n")
	_, err = systemdCreds([]string{"encrypt", "--name=" + ageIdentityName, "--with-key=" + withKey, "-", path}, secret, stderr)
	wipe(secret)
	if err != nil {
		_ = os.Remove(path)
		return fail(stderr, exitFailure, fmt.Sprintf("systemd-creds encrypt --name=%s failed (above); check its folder "+
			"and systemd-creds has-tpm2 as root (docs/setup.md, \"Encrypted credentials\")", ageIdentityName))
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = os.Remove(path)
		return fail(stderr, exitFailure, fmt.Sprintf("cannot set the mode of %s, so it was removed; run it again as root", path))
	}
	// The check of a read, at once: the file must pass it later.
	if _, err := readAgeIdentity(path, stderr); err != nil {
		_ = os.Remove(path)
		return fail(stderr, exitFailure, err.Error()+"; the new file was removed")
	}
	_, _ = fmt.Fprintf(stderr, "sealtap broker age-keygen: made the identity %s\n", path)
	_, _ = fmt.Fprintln(stdout, id.Recipient().String())
	return exitOK
}

// readAgeIdentity reads the identity: the checks of a private file on
// the credential (config.CheckPrivateFile), then systemd-creds decrypt
// into memory. An error never holds the key.
func readAgeIdentity(path string, stderr io.Writer) (*age.HybridIdentity, error) {
	if err := config.CheckPrivateFile(path); err != nil {
		return nil, fmt.Errorf("the age identity: %w; it must be a file of root with mode 0600 (run sealtap broker "+
			"age-keygen as root, docs/setup.md \"Credentials from the config repo\")", err)
	}
	data, err := systemdCreds([]string{"decrypt", "--name=" + ageIdentityName, path, "-"}, nil, stderr)
	if err != nil {
		return nil, fmt.Errorf("systemd-creds cannot decrypt the age identity %s (above); if the TPM2 chip or the host "+
			"key changed, make a new identity and encrypt each credential again (docs/setup.md, \"Rebuild a broker host\")", path)
	}
	defer wipe(data)
	var id *age.HybridIdentity
	n := 0
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n++
		if x, err := age.ParseHybridIdentity(line); err == nil {
			id = x
		}
	}
	if n != 1 || id == nil {
		return nil, fmt.Errorf("%s does not hold exactly one post-quantum age identity (AGE-SECRET-KEY-PQ-1...); "+
			"restore it from a backup, or make a new one and encrypt every credential again "+
			"(docs/setup.md, \"Rebuild a broker host\")", path)
	}
	return id, nil
}

// errOneStanza stops age.Decrypt in readAgeFile after the header.
var errOneStanza = errors.New("header read")

// ageStanza is the stanza type of a post-quantum recipient (age1pq1...).
const ageStanza = "mlkem768x25519"

// stanzaCheck is an age.Identity that only checks the recipient stanzas
// of a header: exactly one, of type ageStanza. It never unwraps a key.
type stanzaCheck struct{ err error }

func (s *stanzaCheck) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	switch {
	case len(stanzas) != 1:
		s.err = fmt.Errorf("it is for %d recipients; encrypt it for the one recipient of the host", len(stanzas))
	case stanzas[0].Type != ageStanza:
		s.err = fmt.Errorf("its recipient is of type %.32q, not %s; encrypt it to the recipient of the host (age1pq1..., "+
			"with age 1.3.0 or newer)", stanzas[0].Type, ageStanza)
	}
	return nil, errOneStanza
}

// readAgeFile reads a NAME.age file: a plain file (no symlink) of at most
// ageMaxFile bytes, in age armor, whose header parses and names exactly
// one post-quantum recipient. It returns the file without the armor.
func readAgeFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, errors.Unwrap(err))
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a plain file (a symlink is refused)", path)
	}
	f, err := os.Open(path) //nolint:gosec // G304: a file of the config repo, read as data.
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, errors.Unwrap(err))
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, ageMaxFile+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, errors.Unwrap(err))
	}
	if len(raw) > ageMaxFile {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, ageMaxFile)
	}
	if !bytes.HasPrefix(raw, []byte(armor.Header+"\n")) {
		return nil, fmt.Errorf("%s: not in age armor (%s); encrypt it with age -a", path, armor.Header)
	}
	bin, err := io.ReadAll(armor.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return nil, fmt.Errorf("%s: the armor is broken; encrypt it again with age -a", path)
	}
	check := &stanzaCheck{}
	_, err = age.Decrypt(bytes.NewReader(bin), check)
	switch {
	case errors.Is(err, errOneStanza) && check.err == nil:
		return bin, nil
	case check.err != nil:
		return nil, fmt.Errorf("%s: %w", path, check.err)
	default:
		return nil, fmt.Errorf("%s: not a valid age file; encrypt it again with age -a -R credentials/recipient.txt", path)
	}
}

// ageToCred decrypts the file in with the identity at idPath, in memory,
// and runs systemd-creds encrypt with the value on its stdin. The value
// is wiped after. On any error, out is removed.
func ageToCred(idPath, name, withKey, in, out string, stderr io.Writer) error {
	bin, err := readAgeFile(in)
	if err != nil {
		return err
	}
	id, err := readAgeIdentity(idPath, stderr)
	if err != nil {
		return err
	}
	r, err := age.Decrypt(bytes.NewReader(bin), id)
	if err != nil {
		return fmt.Errorf("%s: cannot decrypt it with the identity of this host; encrypt it to the recipient "+
			"that sealtap broker age-recipient prints", in)
	}
	// Read all of it first: age checks each chunk, and the end. Only a
	// value that passed every check goes to systemd-creds.
	value, err := io.ReadAll(io.LimitReader(r, ageMaxFile+1))
	defer wipe(value)
	if err != nil || len(value) > ageMaxFile {
		return fmt.Errorf("%s: the encrypted data is broken; encrypt it again", in)
	}
	v := value
	v = bytes.TrimSuffix(v, []byte("\n"))
	v = bytes.TrimSuffix(v, []byte("\r"))
	if len(v) == 0 {
		return fmt.Errorf("%s: the value is empty; encrypt the value again", in)
	}
	if _, err := systemdCreds([]string{"encrypt", "--name=" + name, "--with-key=" + withKey, "-", out}, v, stderr); err != nil {
		_ = os.Remove(out)
		return fmt.Errorf("systemd-creds encrypt --name=%s failed (above); check it as root with "+
			"systemd-creds has-tpm2, and the setting credential_with_key", name)
	}
	return nil
}

// wipe sets each byte of b to 0.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
