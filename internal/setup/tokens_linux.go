package setup

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/code6x/nodkey/internal/claim"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/doctor"
)

// maxTries is how often the setup asks for one token.
const maxTries = 3

// maxToken is the most bytes of a token.
const maxToken = 4000

// errNoToken is the error when each try gave a token that does not work.
var errNoToken = errors.New("no token worked, so none was stored; check the server and the token, or make a new token, then run the setup again: it asks for both")

// askToken asks for a token with hidden input until check accepts it, and
// then stores it as the credential name. An empty answer skips it: then
// stored is false. The value is cleared at the end.
func (h *Host) askToken(name, prompt string, check func(token []byte) error, say func(string)) (stored bool, err error) {
	if err := h.checkSwapFirst(); err != nil {
		return false, err
	}
	for range maxTries {
		token, again, err := h.readToken(prompt, say)
		if err != nil {
			return false, err
		}
		if again {
			continue
		}
		if len(token) == 0 {
			say("skipped; the credential " + name + " is not made")
			return false, nil
		}
		if err := check(token); err != nil {
			clear(token)
			say("this token does not work, and it was not stored: " + err.Error())
			continue
		}
		err = h.storeCredential(name, token, say)
		clear(token)
		return err == nil, err
	}
	return false, errNoToken
}

// readToken reads one token. again is true when it cannot be a token.
func (h *Host) readToken(prompt string, say func(string)) (token []byte, again bool, err error) {
	raw, err := h.Ask(prompt)
	if err != nil {
		return nil, false, err
	}
	token = bytes.TrimSpace(raw)
	bad := len(token) > maxToken || slices.ContainsFunc(token, func(c byte) bool { return c <= ' ' || c > '~' })
	if bad {
		clear(raw)
		say("this is not a token: it has a space or another character that no token has, or it is too long")
		return nil, true, nil
	}
	return token, false, nil
}

// yes asks a question; only y or yes is a yes.
func (h *Host) yes(question string) (bool, error) {
	a, err := h.Line(question + " [y/N] ")
	a = strings.ToLower(strings.TrimSpace(a))
	return a == "y" || a == "yes", err
}

// bwsStore is a bws store whose token is missing.
type bwsStore struct{ name, cred, program string }

// missingBWS returns the bws stores of the config whose credential is not
// there. Without a config, it asks whether there will be one.
func (h *Host) missingBWS() ([]bwsStore, error) {
	unit, err := h.loadedUnit()
	if err != nil {
		return nil, err
	}
	missing := func(cred string) bool {
		_, err := os.Lstat(h.Root + defaultCredPath(cred))
		if !errors.Is(err, fs.ErrNotExist) {
			return false
		}
		// The unit may have it from another place. A line for the file that is
		// not there is no reason not to make it.
		_, files := doctor.ParseUnit(unit)
		return !loadsCredential(unit, cred) || files[cred] == defaultCredPath(cred)
	}
	cfg, step := h.checkConfig()
	if cfg == nil {
		if step.State != Missing || !missing(bwsTokenName) {
			return nil, nil
		}
		use, err := h.yes("Will nodkey hand out secrets from Bitwarden Secrets Manager (bws)?")
		if err != nil || !use {
			return nil, err
		}
		return []bwsStore{{bwsStoreName, bwsTokenName, bwsPath}}, nil
	}
	var stores []bwsStore
	for _, name := range slices.Sorted(maps.Keys(cfg.Stores)) {
		s := cfg.Stores[name]
		cred, ok := strings.CutPrefix(s.TokenFile, h.Doctor.CredDir+"/")
		if s.Type == config.StoreBWS && ok && credNamePattern.MatchString(cred) && missing(cred) {
			stores = append(stores, bwsStore{name, cred, s.Program})
		}
	}
	return stores, nil
}

// makeBWS installs bws when it is missing, and stores the token of each
// bws store that has none.
func (h *Host) makeBWS(say func(string)) error {
	stores, err := h.missingBWS()
	if err != nil {
		return err
	}
	refused := false             // the install of bws
	asked := map[string]string{} // the store that each credential was asked for
	for _, st := range stores {
		if refused && st.program == bwsPath {
			continue
		}
		done, err := h.installBWS(st.program, say)
		if err != nil {
			return err
		}
		if !done {
			refused = true
			continue
		}
		u, home, err := h.makeStoreHome(st.name)
		if err != nil {
			return err
		}
		if err := h.setBWSServer(st, u, home, say); err != nil {
			return err
		}
		if first, ok := asked[st.cred]; ok {
			say("the store " + st.name + " has the same token as the store " + first)
			continue
		}
		asked[st.cred] = st.name
		var list []string
		check := func(token []byte) (err error) {
			list, err = h.listBWS(st, u, home, token)
			return err
		}
		stored, err := h.askToken(st.cred, "Access token of the machine account for the store "+st.name+" (Enter to skip)", check, say)
		if err != nil {
			return err
		}
		if stored {
			say(fmt.Sprintf("the token works; the machine account can read %d secrets (the ID is the id in the config):", len(list)))
			if len(list) == 0 {
				say("  none: put the secrets into the project of the machine account, and give it read access")
			}
			for _, l := range list[:min(len(list), maxListed)] {
				say("  " + l)
			}
		}
	}
	return nil
}

// maxListed is the most secrets that the setup names.
const maxListed = 100

// The pinned release of bws. Change the version and the SHA-256 of both
// files together, from the checksum file of the release.
const bwsVersion = "2.1.0"

var bwsPins = map[string]struct{ file, sha256 string }{
	"amd64": {"bws-x86_64-unknown-linux-gnu-" + bwsVersion + ".zip", "ba8233c3a4aee5d43e3c73bbd04d99e9bc5aba13bbbfd06d89b073abe732b860"},
	"arm64": {"bws-aarch64-unknown-linux-gnu-" + bwsVersion + ".zip", "18253757286e119d450133a87eb463bf8c1ce418ce24c834f4f250d60cba6f9e"},
}

// maxBWS is the most bytes of the program.
const maxBWS = 64 << 20

// installBWS installs the pinned bws at bwsPath when it is not there.
// done is false when the person does not want it.
func (h *Host) installBWS(path string, say func(string)) (done bool, err error) {
	s := h.bwsStep()
	if s.State, s.Detail = h.checkBWSProgram(path); s.State == Done {
		return true, nil
	}
	pin, ok := bwsPins[runtime.GOARCH]
	if s.State != Missing || path != bwsPath || !ok {
		return false, stepError(s)
	}
	from := "https://github.com/bitwarden/sdk-sm/releases/download/bws-v" + bwsVersion + "/" + pin.file
	if ok, err := h.yes("bws is not installed. Install bws " + bwsVersion + " from " + from + "?"); err != nil || !ok {
		return false, err
	}
	data, err := h.Download(from)
	if err != nil {
		return false, errors.New("cannot download " + from + "; check the network of this machine, or install bws by hand (docs/setup.md section 5)")
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != pin.sha256 {
		return false, errors.New("the download of bws has another SHA-256 than the one in nodkey, so it was not installed; do not use this file, and try again later")
	}
	program, err := unzipBWS(data)
	if err != nil {
		return false, err
	}
	if err := h.writeFile(bwsPath, program, 0o755, false); err != nil {
		return false, err
	}
	say("installed bws " + bwsVersion + " in " + bwsPath + "; its SHA-256 is the one in nodkey")
	if s.State, s.Detail = h.checkBWSProgram(path); s.State != Done {
		return false, stepError(s)
	}
	return true, nil
}

// unzipBWS returns the file bws of the zip file.
func unzipBWS(data []byte) ([]byte, error) {
	bad := errors.New("the zip file of bws does not hold the program bws")
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, bad
	}
	for _, f := range z.File {
		if f.Name != "bws" {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return nil, bad
		}
		out, err := io.ReadAll(io.LimitReader(r, maxBWS+1))
		if cerr := r.Close(); err != nil || cerr != nil || len(out) == 0 || len(out) > maxBWS {
			return nil, bad
		}
		return out, nil
	}
	return nil, bad
}

// makeStoreHome makes the home directory of a store, as the broker makes
// it, so that bws runs here as it runs in the broker. root makes only the
// state directory: the ones below are in a directory that the user of the
// broker can change, so that user makes them.
func (h *Host) makeStoreHome(store string) (User, string, error) {
	u, err := h.makeState()
	if err != nil {
		return User{}, "", err
	}
	stores := stateDir + "/stores"
	home := stores + "/" + store
	for _, dir := range []string{stateDir, stores, home} {
		fi, err := os.Lstat(h.Root + dir)
		if errors.Is(err, fs.ErrNotExist) {
			if _, err := h.RunAs(u, "mkdir", []string{"-m", "0700", h.Root + dir}, h.Root+stateDir, nil); err != nil {
				return User{}, "", errors.New("the user " + userName + " cannot make the folder " + dir + "; check it as root")
			}
			fi, err = os.Lstat(h.Root + dir)
		}
		if err != nil {
			return User{}, "", errors.New("cannot look at the folder " + dir + "; check it as root")
		}
		if uid, ok := fileOwner(fi); !ok || !fi.IsDir() || uid != u.UID || fi.Mode().Perm() != 0o700 {
			return User{}, "", errors.New(dir + " is not a folder of the user " + userName + " with mode 0700; look at what is there, then fix it as root")
		}
	}
	return u, home, nil
}

// makeState makes the state directory when there is none, as systemd makes
// it at the first start. It returns its user.
func (h *Host) makeState() (User, error) {
	u, found, err := h.LookupUser(userName)
	if err != nil || !found || u.UID == 0 {
		return User{}, errors.New("cannot look up the user " + userName + "; run nodkey setup broker --check")
	}
	if _, err := os.Lstat(h.Root + stateDir); errors.Is(err, fs.ErrNotExist) {
		if err := h.makeStateDir(u); err != nil {
			return User{}, errors.New("cannot make the folder " + stateDir + "; check /var/lib as root")
		}
	}
	return u, nil
}

func (h *Host) makeStateDir(u User) error {
	parent := h.Root + "/var/lib"
	if err := h.removeTemps("/var/lib"); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, tempPrefix) // mode 0700
	if err != nil {
		return err
	}
	if err = os.Lchown(tmp, int(u.UID), int(u.GID)); err == nil {
		err = os.Rename(tmp, h.Root+stateDir)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(parent)
}

// setBWSServer sets the server of a store that is not on Bitwarden's US
// cloud. bws keeps it in the home directory of the store.
func (h *Host) setBWSServer(st bwsStore, u User, home string, say func(string)) error {
	for range maxTries {
		a, err := h.Line("Bitwarden server of the store " + st.name + ": press Enter to keep what is set (the US cloud, if nothing is), or type us, eu, or the https:// address of your own server: ")
		if err != nil {
			return err
		}
		a = strings.TrimSpace(a)
		switch {
		case a == "":
			return nil
		case strings.EqualFold(a, "eu"):
			a = "https://vault.bitwarden.eu"
		case strings.EqualFold(a, "us"):
			a = "https://vault.bitwarden.com"
		}
		if x, err := url.Parse(a); err != nil || x.Scheme != "https" || x.Host == "" || x.User != nil || x.RawQuery != "" || x.Fragment != "" || len(a) > 200 {
			say("this is not the https:// address of a server")
			continue
		}
		if _, err := h.runBWS(st, u, home, []string{"config", "server-base", a}, nil); err != nil {
			return errors.New("bws config server-base failed for the store " + st.name + "; see docs/setup.md section 5")
		}
		say("the store " + st.name + " uses the server " + a)
		return nil
	}
	return errors.New("no address of a server; run the setup again")
}

// runBWS runs bws as the broker does: as its user, in the home directory of
// the store. bws takes the token only from its environment (or from an
// argument, which every user could read).
func (h *Host) runBWS(st bwsStore, u User, home string, args []string, token []byte) ([]byte, error) {
	program, err := h.RootProgram(h.Root + st.program)
	if err != nil {
		return nil, err
	}
	var env []string
	if token != nil {
		env = []string{"BWS_ACCESS_TOKEN=" + string(token)}
	}
	return h.RunAs(u, program, args, h.Root+home, env)
}

// listBWS returns the ID and the name of each secret that the token can
// read. The answer of bws holds the values too: they are skipped, and the
// answer is cleared.
func (h *Host) listBWS(st bwsStore, u User, home string, token []byte) ([]string, error) {
	out, err := h.runBWS(st, u, home, []string{"secret", "list", "--output", "json", "--color", "no"}, token)
	defer clear(out)
	if err != nil {
		return nil, errors.New("bws cannot list the secrets with it: the token is wrong or revoked, it belongs to another server, or this machine cannot reach the server")
	}
	var secrets []struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	if err := json.Unmarshal(out, &secrets); err != nil {
		return nil, errors.New("the answer of bws has another form than nodkey knows") // never the error: it can hold a part of the answer
	}
	list := make([]string, len(secrets))
	for i, s := range secrets {
		list[i] = claim.Line(s.ID, 40) + "  " + claim.Line(s.Key, 100)
	}
	return list, nil
}
