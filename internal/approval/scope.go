package approval

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"sealtap.dev/sealtap/internal/config"
)

// scopeItem says what one name of a grant means: the item in the store, or
// the SSH key.
type scopeItem struct {
	Ref         string // "secret", "project" or "key", and the name
	StoreType   config.StoreType
	Server      string
	Vault       string
	ID          string
	Field       string
	TOTP        bool
	Project     string
	Environment string
	Path        string
	SecretName  string
	Key         string // the SHA-256 fingerprint of the SSH key
	// The parts of a sops and of a command store. They are left out when
	// empty, so the digest of every other grant is the one of older
	// releases.
	File      string   `json:",omitempty"`
	FileKey   string   `json:",omitempty"`
	Store     string   `json:",omitempty"`
	Program   string   `json:",omitempty"`
	Args      []string `json:",omitempty"`
	TokenFile string   `json:",omitempty"`
	TokenEnv  string   `json:",omitempty"`
	CommandID string   `json:",omitempty"`
}

// scopeDigest returns the SHA-256, in hex, of what a grant of client for
// refs means in cfg: the client's TLS key, the store item of each secret,
// the SSH key, and hostKeys, the host keys in SSH wire form. The names in
// the audit log can mean something else after a restart with another config;
// this digest then differs, and the grant does not open again (DESIGN.md
// section 8, "Grants after a restart"). A reload has its own checks
// (keeps). It returns "" when something is not known, such as the
// fingerprint of the SSH key: then the grant does not open again either.
// The digest holds no secret value.
func (c *Core) scopeDigest(cfg *config.Broker, client string, refs []ref, hostKeys []string) string {
	return c.scopeDigestAs(cfg, client, refs, hostKeys, func(p string) string { return p })
}

// The folders where systemd puts the credentials of the broker's unit: of
// sealtap, and of nodkey, its name up to 0.15.x. ${CREDENTIALS_DIRECTORY}
// in the config stands for them.
const (
	unitCredentials    = "/run/credentials/sealtap.service/"
	oldUnitCredentials = "/run/credentials/nodkey.service/"
)

// oldTokenFile returns the path that the credential at path had in the
// unit of nodkey.
func oldTokenFile(path string) string {
	if name, ok := strings.CutPrefix(path, unitCredentials); ok {
		return oldUnitCredentials + name
	}
	return path
}

// scopeDigestAs is scopeDigest with the token file of each command store as
// tokenFile returns it.
func (c *Core) scopeDigestAs(cfg *config.Broker, client string, refs []ref, hostKeys []string,
	tokenFile func(string) string) string {
	cl, ok := cfg.Clients[client]
	if !ok || len(refs) == 0 {
		return ""
	}
	scope := struct {
		Version  int
		Client   string
		Pin      string
		Items    []string // each a scopeItem, sorted: a request in parts has another order
		HostKeys []string
	}{Version: 1, Client: client, Pin: cl.Pin.String()}
	for _, r := range refs {
		it, ok := c.scopeItem(cfg, r)
		if !ok {
			return ""
		}
		it.TokenFile = tokenFile(it.TokenFile)
		b, err := json.Marshal(it)
		if err != nil {
			return ""
		}
		scope.Items = append(scope.Items, string(b))
	}
	for _, hk := range hostKeys {
		scope.HostKeys = append(scope.HostKeys, base64.StdEncoding.EncodeToString([]byte(hk)))
	}
	slices.Sort(scope.Items)
	slices.Sort(scope.HostKeys)
	scope.HostKeys = slices.Compact(scope.HostKeys)
	b, err := json.Marshal(scope)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// scopeItem returns what r means in cfg.
func (c *Core) scopeItem(cfg *config.Broker, r ref) (scopeItem, bool) {
	switch {
	case r.login:
		return scopeItem{}, false // never opened again
	case r.key:
		if _, ok := cfg.Keys[r.name]; !ok || c.keyFingerprint == nil {
			return scopeItem{}, false
		}
		fp := c.keyFingerprint(r.name)
		return scopeItem{Ref: "key " + r.name, Key: fp}, fp != ""
	case r.project:
		section, id := splitProjectRef(r)
		p, ok1 := cfg.Projects[section]
		st, ok2 := cfg.Stores[p.Store]
		return scopeItem{Ref: "project " + section, StoreType: st.Type, Server: st.Server, Vault: st.Vault,
			ID: id, Project: strings.ToLower(p.Project)}, ok1 && ok2
	}
	s, ok1 := cfg.Secrets[r.name]
	st, ok2 := cfg.Stores[s.Store]
	it := scopeItem{Ref: "secret " + r.name, StoreType: st.Type, Server: st.Server, Vault: st.Vault, ID: s.ID, Field: s.Field,
		TOTP: s.TOTP, Project: s.Project, Environment: s.Environment, Path: s.Path, SecretName: s.SecretName,
		File: st.File, FileKey: s.FileKey, CommandID: s.CommandID}
	if st.Type == config.StoreCommand {
		// The id means nothing alone: the program, its arguments, its home
		// (by the name of the store) and its token say which secret it is.
		it.Store, it.Program, it.Args, it.TokenFile, it.TokenEnv = s.Store, st.Program, st.Args, st.TokenFile, st.TokenEnv
	}
	return it, ok1 && ok2
}

// sameScope reports whether each approval of lg has the digest of g, the
// grant rebuilt from it with the config of now. An approval from before the
// host was moved from nodkey has the digest with the credentials of the old
// unit: the token file of a command store is the same credential in both,
// only the name of the unit in its path is another one.
func (c *Core) sameScope(lg *logGrant, g *grant) bool {
	now := c.scopeDigest(c.conf(), g.client, g.refs, g.hostKeys)
	if now == "" {
		return false
	}
	before := c.scopeDigestAs(c.conf(), g.client, g.refs, g.hostKeys, oldTokenFile)
	for _, d := range lg.approvals {
		if d.ScopeSHA256 != now && d.ScopeSHA256 != before {
			return false
		}
	}
	return len(lg.approvals) > 0
}
