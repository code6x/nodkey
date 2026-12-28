package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	urlpath "path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"sealtap.dev/sealtap/internal/pause"
)

// Limits of the [telegram] timeouts.
const (
	defaultTimeout    = 120 * time.Second
	defaultSSHTimeout = 90 * time.Second
	minTimeout        = 15 * time.Second
)

// MaxSSHTimeout is the longest timeout of an SSH request that the broker
// config allows (ssh_timeout in [telegram]). sshd drops a login that does
// not finish within LoginGraceTime, 120 seconds by default (DESIGN.md
// section 6). sealtap ssh-agent does not know the broker's own setting, so
// it waits this long, and a short margin.
const MaxSSHTimeout = 110 * time.Second

// MaxTimeout is the longest timeout of a request for secrets that the
// broker config allows (timeout in [telegram]). sealtap run does not know
// the broker's own setting, so it waits this long, and a margin.
const MaxTimeout = 10 * time.Minute

// Broker is the broker config, such as /etc/sealtap/broker.toml. All paths
// in it are expanded with ExpandPath and absolute.
type Broker struct {
	Path string // the config file it was loaded from
	// Sum is the SHA-256 of the bytes of the config file that were read,
	// in hex. sealtap broker reload compares it (DESIGN.md section 14).
	Sum string
	// Listen is the address to listen on: one IP address, never 0.0.0.0 or
	// ::, never a multicast or broadcast address, never an IPv6 link-local
	// address, with no zone, and a port from 1 to 65535.
	Listen         netip.AddrPort
	TLSKey         string // the broker's TLS private key
	AuditLog       string
	KnownHostsFile string
	KnownHosts     *KnownHosts
	// Telegram is the [telegram] section. It is the zero value when the
	// config has [ntfy] instead: exactly one of them is set (see Ntfy).
	Telegram Telegram
	// Ntfy is the [ntfy] section, or nil when the channel is Telegram.
	Ntfy       *Ntfy
	Updates    Updates
	Preapprove PreapproveLimits
	Standing   StandingLimits
	Clients    map[string]Client // by name
	Stores     map[string]Store  // by name
	Secrets    map[string]Secret // by name
	Keys       map[string]Key    // by name
	Logins     map[string]Logins // by name: the [logins.*] sections (DESIGN.md section 21)
	// Projects are the [project.*] sections, by name (DESIGN.md section
	// 14, "Projects").
	Projects map[string]Project
	// Access are the [access.*] blocks, by name (DESIGN.md section 8,
	// "Access blocks"). Each section that lists a block has its own copy
	// of it, so a section holds all of its rows.
	Access map[string]Access
}

// Telegram is the [telegram] section.
type Telegram struct {
	TokenFile    string // the file that holds the bot token
	UserID       int64  // the approver, or with user_ids the first of them; only the approvers' taps count
	NoticeChatID int64  // where notices about "never" uses go; the default is UserID
	// List is the approvers of user_ids, and their names. It is nil when
	// the file has user_id: then UserID is the one approver.
	// A pointer keeps Telegram comparable; nothing may change the list.
	// Use Approvers and ApproverName, which cover both forms.
	List       *ApproverList
	Timeout    time.Duration // how long a request for secrets waits; default 120s
	SSHTimeout time.Duration // how long an SSH request waits; default 90s
	// MergeSSHLogins lets SSH logins of one client with one key that arrive
	// together share one message; default false.
	MergeSSHLogins bool
}

// ApproverList is the approvers of [telegram] user_ids, and their names.
type ApproverList struct {
	// UserIDs are the approvers, in the order of the file; UserIDs[0] is
	// Telegram.UserID.
	UserIDs []int64
	// Names are the names that a message shows for the approvers
	// ("approved by NAME"), by user ID: [telegram] names, a list in the
	// order of user_ids. An approver without a name is
	// shown by the user ID. Never Telegram's own display name: the user
	// chooses that.
	Names map[int64]string
}

// MaxMergedLogins is the most SSH logins in one message
// (merge_ssh_logins).
const MaxMergedLogins = 5

// MaxApprovers is the most user IDs in [telegram] user_ids.
const MaxApprovers = 10

// Approvers returns the user IDs of the approvers: user_ids, or the one
// user_id. Only their taps count, each in the private chat with that user.
func (t Telegram) Approvers() []int64 {
	if t.List != nil && len(t.List.UserIDs) > 0 {
		return slices.Clone(t.List.UserIDs)
	}
	if t.UserID > 0 {
		return []int64{t.UserID}
	}
	return nil
}

// ApproverName returns the name that a message shows for the approver id:
// the name from [telegram] names, or the user ID.
func (t Telegram) ApproverName(id int64) string {
	if t.List != nil && t.List.Names[id] != "" {
		return t.List.Names[id]
	}
	return strconv.FormatInt(id, 10)
}

// Ntfy is the [ntfy] section: the approval channel through an ntfy server
// (DESIGN.md section 7). A broker has one channel, [telegram] or [ntfy].
type Ntfy struct {
	Server       string        // the base URL: https, no user info, no query or fragment
	RequestTopic string        // the broker publishes requests and notices here
	AnswerTopic  string        // the buttons answer here; only the broker reads it
	TokenFile    string        // the file that holds the access token
	Timeout      time.Duration // how long a request for secrets waits; default 120s
	SSHTimeout   time.Duration // how long an SSH request waits; default 90s
}

// Timeouts returns how long a request for secrets waits and how long an
// SSH request waits, from the channel that the config has.
func (b *Broker) Timeouts() (timeout, sshTimeout time.Duration) {
	if b.Ntfy != nil {
		return b.Ntfy.Timeout, b.Ntfy.SSHTimeout
	}
	return b.Telegram.Timeout, b.Telegram.SSHTimeout
}

// ApproverTokenFile returns the token file of the channel that the config
// has.
func (b *Broker) ApproverTokenFile() string {
	if b.Ntfy != nil {
		return b.Ntfy.TokenFile
	}
	return b.Telegram.TokenFile
}

// Updates is the [updates] section. Without it, each key has its
// default.
type Updates struct {
	// Check turns on the broker's check for a newer release of sealtap
	// (DESIGN.md section 15). The default is true.
	Check bool
}

// PreapproveLimits is the [preapprove] section: the limits of scheduled
// grants (DESIGN.md section 8). Without the section, each key has its
// default. Code that makes a Broker by hand must set them: the zero
// value allows no scheduled grant at all.
type PreapproveLimits struct {
	// MaxAhead is how far in the future a grant may start.
	MaxAhead time.Duration
	// MaxOpen is the longest time from the start to the end of a grant.
	MaxOpen time.Duration
	// MaxUses is the most uses of one grant.
	MaxUses int
	// MaxGrants is the most scheduled grants of one client: those that
	// are approved and not ended, and the requests that wait for a tap.
	MaxGrants int
}

// The defaults and the bounds of the [preapprove] section.
const (
	defaultMaxAhead  = 7 * 24 * time.Hour
	defaultMaxOpen   = 8 * time.Hour
	defaultMaxUses   = 10
	defaultMaxGrants = 5
	maxMaxAhead      = 31 * 24 * time.Hour
	maxMaxOpen       = 24 * time.Hour
	maxMaxUses       = 1000
	maxMaxGrants     = 100
)

// DefaultPreapprove returns the limits that apply without a [preapprove]
// section.
func DefaultPreapprove() PreapproveLimits {
	return PreapproveLimits{
		MaxAhead: defaultMaxAhead, MaxOpen: defaultMaxOpen, MaxUses: defaultMaxUses, MaxGrants: defaultMaxGrants,
	}
}

// StandingLimits is the [standing] section: the limits of standing grants
// (DESIGN.md section 8). A config without the section allows no standing
// grant: Enabled is false and the other fields are zero. A section, also
// an empty one, sets Enabled and fills each missing key with its default.
// Code that makes a Broker by hand must set them: the zero value allows
// no standing grant at all.
type StandingLimits struct {
	// Enabled is true when the config has a [standing] section.
	Enabled bool
	// MaxDays is the most days from now to the end of a grant.
	MaxDays int
	// MaxWindow is the longest single window.
	MaxWindow time.Duration
	// MaxUses is the most uses in one window.
	MaxUses int
	// MaxGrants is the most standing grants of one client.
	MaxGrants int
	// WarnDays is how many days before the end the warning comes. It is
	// 1 or more and less than MaxDays.
	WarnDays int
	// SummaryDay and SummaryMinute are the time of the weekly list, in the
	// broker's local time. SummaryMinute is the minute of the day, 0 to
	// 1439.
	SummaryDay    time.Weekday
	SummaryMinute int
}

// The defaults and the ceilings of the [standing] section.
const (
	defaultStandingDays     = 90
	defaultStandingWindow   = 8 * time.Hour
	defaultStandingUses     = 1
	defaultStandingGrants   = 3
	defaultStandingWarnDays = 7
	defaultStandingSummary  = "mon 09:00"
	maxStandingDays         = 366
	maxStandingWindow       = 8 * time.Hour
	maxStandingUses         = 10
	maxStandingGrants       = 20
)

// DefaultStanding returns the limits that apply with an empty [standing]
// section. They have Enabled set.
func DefaultStanding() StandingLimits {
	day, minute, _ := parseSummary(defaultStandingSummary)
	return StandingLimits{
		Enabled: true, MaxDays: defaultStandingDays, MaxWindow: defaultStandingWindow,
		MaxUses: defaultStandingUses, MaxGrants: defaultStandingGrants, WarnDays: defaultStandingWarnDays,
		SummaryDay: day, SummaryMinute: minute,
	}
}

// Client is a [client.NAME] section: a machine that may ask.
type Client struct {
	Name string
	Pin  Pin // the client's TLS key; the client name comes only from it
}

// StoreType is the program a store runs.
type StoreType string

// The values of StoreType.
const (
	StoreBWS StoreType = "bws" // Bitwarden Secrets Manager; uses Store.TokenFile
	StoreBW  StoreType = "bw"  // Bitwarden Password Manager; uses Store.PasswordFile
	// StoreOnePassword is 1Password with a service account, through the
	// 1Password SDK; uses Store.TokenFile and Store.Vault, and no program.
	StoreOnePassword StoreType = "1password"
	// StoreInfisical is Infisical with a machine identity and Universal
	// Auth, through the Infisical Go SDK; uses Store.Server,
	// Store.ClientID and Store.ClientSecretFile, and no program.
	StoreInfisical StoreType = "infisical"
	// StoreSOPS is a file that sops encrypted to an age key; uses
	// Store.File and Store.AgeKeyFile.
	StoreSOPS StoreType = "sops"
	// StoreCommand is a program of the owner's choice, which prints one
	// value; uses Store.Args, and Store.TokenFile with Store.TokenEnv.
	StoreCommand StoreType = "command"
)

// Store is a [store.NAME] section: where secret values live.
type Store struct {
	Name         string
	Type         StoreType
	Program      string // the bws, bw or sops program, or the one of StoreCommand; empty for StoreOnePassword and StoreInfisical
	TokenFile    string // StoreBWS: the machine account token; StoreOnePassword: the service account token; StoreCommand: its token, or empty
	PasswordFile string // StoreBW only: the master password
	Vault        string // StoreOnePassword only: the vault's ID
	// Server is the Infisical server, an https URL without a "/" at the
	// end: StoreInfisical only.
	Server string
	// ClientID is the client ID of the machine identity, a UUID:
	// StoreInfisical only.
	ClientID string
	// ClientSecretFile holds the client secret of the machine identity:
	// StoreInfisical only.
	ClientSecretFile string
	// File is the encrypted file, and AgeKeyFile holds the age identity
	// that opens it: StoreSOPS only.
	File       string
	AgeKeyFile string
	// Args are the arguments of the program, with IDArg once, for the id of
	// the secret: StoreCommand only.
	Args []string
	// TokenEnv is the variable in which the program gets the content of
	// TokenFile, or empty: StoreCommand only.
	TokenEnv string
}

// Secret is a [secret.NAME] section.
type Secret struct {
	Name  string
	Store string // a name in Broker.Stores
	ID    string // the item's ID in the store: a UUID, or for 1password a 1Password ID
	Field string // 1password only: the field's ID or title; "password" when the config has none
	// TOTP is true when the secret is the current TOTP code of a bw login
	// item, made on the broker from its login.totp field, not the
	// item's password (key "totp"; DESIGN.md section 5, "TOTP codes").
	TOTP bool
	// The secret in Infisical: infisical only. ID is empty then.
	Project     string // the project's ID
	Environment string // the environment's slug, such as "prod"
	Path        string // the folder, such as "/" or "/ci"
	SecretName  string // the secret's name (its key in Infisical), from the key "name"
	// FileKey is the place of the value in the file of a sops store, such
	// as "db/password", from the key "key". ID is empty then.
	FileKey string
	// CommandID is the id of a secret of a command store. ID is empty then:
	// it is not an ID of an item that another store knows.
	CommandID string
	// Clients and Rule are the old form (deprecated): clients and the rule
	// keys on the section. Access is the new form: the blocks of access =
	// [...]. A section has one of them; use Row, never the fields alone.
	Clients []string // the names in Broker.Clients that may ask for it
	Rule    Rule
	Access  []Access
}

// Key is a [key.NAME] section: an SSH key the broker signs with.
type Key struct {
	Name    string
	File    string   // the SSH private key
	Clients []string // the names in Broker.Clients that may use it
	// Hosts are the names in KnownHosts it may log in to. Empty means any
	// known host. LoadBroker refuses an empty list with ask = "never", and
	// code that uses a "never" rule must deny when it is empty (see Rule).
	Hosts []string
	Rule  Rule
	// Access are the blocks of access = [...], in place of Clients and
	// Rule (see Secret). Use Row.
	Access []Access
}

// The broker config as it is written. A nil pointer means the key is not
// in the file.
type (
	brokerFile struct {
		Listen     string                    `toml:"listen"`
		TLSKey     string                    `toml:"tls_key"`
		AuditLog   string                    `toml:"audit_log"`
		KnownHosts string                    `toml:"known_hosts"`
		Telegram   *telegramSection          `toml:"telegram"`
		Ntfy       *ntfySection              `toml:"ntfy"`
		Updates    updatesSection            `toml:"updates"`
		Preapprove preapproveSection         `toml:"preapprove"`
		Standing   *standingSection          `toml:"standing"`
		Client     map[string]clientSection  `toml:"client"`
		Store      map[string]storeSection   `toml:"store"`
		Secret     map[string]secretSection  `toml:"secret"`
		Key        map[string]keySection     `toml:"key"`
		Logins     map[string]loginsSection  `toml:"logins"`
		Project    map[string]projectSection `toml:"project"`
		Access     map[string]accessSection  `toml:"access"`
	}
	telegramSection struct {
		TokenFile    string    `toml:"token_file"`
		UserID       *int64    `toml:"user_id"`
		UserIDs      *[]int64  `toml:"user_ids"`
		Names        *[]string `toml:"names"`
		NoticeChatID *int64    `toml:"notice_chat_id"`
		Timeout      *string   `toml:"timeout"`
		SSHTimeout   *string   `toml:"ssh_timeout"`
		MergeSSH     bool      `toml:"merge_ssh_logins"`
	}
	ntfySection struct {
		Server       string  `toml:"server"`
		RequestTopic string  `toml:"request_topic"`
		AnswerTopic  string  `toml:"answer_topic"`
		TokenFile    string  `toml:"token_file"`
		Timeout      *string `toml:"timeout"`
		SSHTimeout   *string `toml:"ssh_timeout"`
	}
	updatesSection struct {
		Check *bool `toml:"check"`
	}
	preapproveSection struct {
		MaxAhead  *string `toml:"max_ahead"`
		MaxOpen   *string `toml:"max_open"`
		MaxUses   *int    `toml:"max_uses"`
		MaxGrants *int    `toml:"max_grants"`
	}
	standingSection struct {
		MaxDays   *int    `toml:"max_days"`
		MaxWindow *string `toml:"max_window"`
		MaxUses   *int    `toml:"max_uses"`
		MaxGrants *int    `toml:"max_grants"`
		WarnDays  *int    `toml:"warn_days"`
		Summary   *string `toml:"summary"`
	}
	clientSection struct {
		Pin string `toml:"pin"`
	}
	storeSection struct {
		Type         string  `toml:"type"`
		Program      string  `toml:"program"`
		TokenFile    *string `toml:"token_file"`
		PasswordFile *string `toml:"password_file"`
		Vault        *string `toml:"vault"`
		Server       *string `toml:"server"`
		ClientID     *string `toml:"client_id"`
		ClientSecret *string `toml:"client_secret_file"`
		// The keys of a sops and of a command store.
		File       *string   `toml:"file"`
		AgeKeyFile *string   `toml:"age_key_file"`
		Args       *[]string `toml:"args"`
		TokenEnv   *string   `toml:"token_env"`
	}
	secretSection struct {
		Store string  `toml:"store"`
		ID    string  `toml:"id"`
		Field *string `toml:"field"`
		TOTP  *bool   `toml:"totp"`
		// The keys of a secret of an infisical store.
		Project     *string   `toml:"project"`
		Environment *string   `toml:"environment"`
		Path        *string   `toml:"path"`
		SecretName  *string   `toml:"name"`
		Key         *string   `toml:"key"` // of a secret of a sops store
		Clients     []string  `toml:"clients"`
		Access      *[]string `toml:"access"`
		ruleKeys
	}
	keySection struct {
		File    string    `toml:"file"`
		Clients []string  `toml:"clients"`
		Access  *[]string `toml:"access"`
		Hosts   []string  `toml:"hosts"`
		ruleKeys
	}
)

// uuidPattern is the form of an item ID in bws and bw. An exact ID also
// keeps "bw get" from searching items by name.
var uuidPattern = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

// opIDPattern is the form of a vault ID and an item ID in 1Password. An
// ID, never a name, names the item, as for bws and bw.
var opIDPattern = regexp.MustCompile(`^[a-z0-9]{26}$`)

// maxFieldLen is the longest field of a [secret.*] section of a 1password
// store, in bytes.
const maxFieldLen = 128

// validField reports whether f can name a field of a 1Password item: 1 to
// maxFieldLen bytes of valid UTF-8, with no control character.
func validField(f string) bool {
	if f == "" || len(f) > maxFieldLen || !utf8.ValidString(f) {
		return false
	}
	for _, r := range f {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// LoadBroker reads the broker config file at path and checks it. It reads
// the known_hosts file that the config names, and checks the other files
// that it names with CheckFiles. The config file and known_hosts are read
// with ReadConfigFile. A config that LoadBroker returns has passed all
// these checks; on any error it returns no config.
func LoadBroker(path string) (*Broker, error) {
	b, err := loadBroker(path, "")
	if err != nil {
		return nil, err
	}
	if err := b.CheckFiles(); err != nil {
		return nil, err // the error names the config file
	}
	return b, nil
}

// ReadBroker is LoadBroker without CheckFiles: sealtap doctor broker
// checks the files itself, with CheckFilesAs.
func ReadBroker(path string) (*Broker, error) { return loadBroker(path, "") }

// ReadBrokerFiles is ReadBroker, but it reads known_hosts from the
// directory dir, by the base name of the known_hosts path in the config,
// and not from that path (sealtap broker check --files). So a new config is
// checked with its own new known_hosts. The config keeps the path that it
// names in KnownHostsFile. An empty dir is ReadBroker.
func ReadBrokerFiles(path, dir string) (*Broker, error) { return loadBroker(path, dir) }

// brokerSections are the sections of the broker config with names below them.
var brokerSections = []string{"client", "store", "secret", "key", "logins", "project", "access"}

// PeekBroker returns two things from the text of a broker config, for sealtap
// setup move (DESIGN.md section 15): the address to listen on, and the keys
// with a path that begins with "~/". It works also when no file is there that
// the config names. When the text is no broker config, it returns nothing:
// ReadBroker says what is wrong.
func PeekBroker(data []byte) (listen netip.AddrPort, home []string) {
	var f brokerFile
	if decode(data, &f, brokerSections...) != nil {
		return netip.AddrPort{}, nil
	}
	look := func(key string, path *string) {
		if path != nil && strings.HasPrefix(*path, "~/") {
			home = append(home, key)
		}
	}
	look("tls_key", &f.TLSKey)
	look("audit_log", &f.AuditLog)
	look("known_hosts", &f.KnownHosts)
	if f.Telegram != nil {
		look("token_file", &f.Telegram.TokenFile)
	}
	if f.Ntfy != nil {
		look("token_file", &f.Ntfy.TokenFile)
	}
	for _, s := range f.Store {
		look("program", &s.Program)
		look("token_file", s.TokenFile)
		look("password_file", s.PasswordFile)
		look("client_secret_file", s.ClientSecret)
		look("file", s.File)
		look("age_key_file", s.AgeKeyFile)
	}
	for _, k := range f.Key {
		look("file", &k.File)
	}
	slices.Sort(home)
	listen, _ = parseListen(f.Listen)
	return listen, slices.Compact(home)
}

// loadBroker is LoadBroker without CheckFiles. When filesDir is not
// empty, known_hosts is read from it (see ReadBrokerFiles). The start,
// a reload, sealtap doctor broker and sealtap broker check all parse the
// config here, so they make the same checks.
func loadBroker(path, filesDir string) (*Broker, error) {
	data, err := ReadConfigFile(path)
	if err != nil {
		// The error can name a directory on the way, so name the file too.
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	var f brokerFile
	if err := decode(data, &f, brokerSections...); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	b, err := newBroker(&f, filesDir)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	b.Path = path
	sum := sha256.Sum256(data)
	b.Sum = hex.EncodeToString(sum[:])
	return b, nil
}

func newBroker(f *brokerFile, filesDir string) (*Broker, error) {
	b := &Broker{
		Clients:  make(map[string]Client),
		Stores:   make(map[string]Store),
		Secrets:  make(map[string]Secret),
		Logins:   make(map[string]Logins),
		Projects: make(map[string]Project),
		Keys:     make(map[string]Key),
		Access:   make(map[string]Access),
	}
	var err error
	if b.Listen, err = parseListen(f.Listen); err != nil {
		return nil, err
	}
	if b.TLSKey, err = parsePath("", "tls_key", f.TLSKey); err != nil {
		return nil, err
	}
	if b.AuditLog, err = parsePath("", "audit_log", f.AuditLog); err != nil {
		return nil, err
	}
	if b.KnownHostsFile, err = parsePath("", "known_hosts", f.KnownHosts); err != nil {
		return nil, err
	}
	switch {
	case f.Telegram != nil && f.Ntfy != nil:
		return nil, errors.New("[telegram] and [ntfy]: a broker has one approval channel; remove one of them")
	case f.Ntfy != nil:
		n, err := parseNtfy(f.Ntfy)
		if err != nil {
			return nil, err
		}
		b.Ntfy = &n
	default:
		// Without any section, the error is the one of a missing [telegram] key.
		ts := f.Telegram
		if ts == nil {
			ts = &telegramSection{}
		}
		if b.Telegram, err = parseTelegram(ts); err != nil {
			return nil, err
		}
	}
	b.Updates.Check = f.Updates.Check == nil || *f.Updates.Check
	if b.Preapprove, err = parsePreapprove(&f.Preapprove); err != nil {
		return nil, err
	}
	if b.Standing, err = parseStanding(f.Standing); err != nil {
		return nil, err
	}
	if b.Standing.Enabled && b.Ntfy != nil {
		// The ntfy channel cannot send the alarm, the warning or the summary
		// of a standing grant (DESIGN.md section 8), so it allows none.
		return nil, errors.New("[standing] and [ntfy]: standing grants need the [telegram] channel; remove [standing]")
	}
	if err := b.addClients(f.Client); err != nil {
		return nil, err
	}
	if err := b.addAccess(f.Access); err != nil {
		return nil, err
	}
	if err := b.addStores(f.Store); err != nil {
		return nil, err
	}
	if err := b.addSecrets(f.Secret); err != nil {
		return nil, err
	}
	if err := b.addLogins(f.Logins); err != nil {
		return nil, err
	}
	if err := b.addProjects(f.Project); err != nil {
		return nil, err
	}
	knownHosts := b.KnownHostsFile
	if filesDir != "" {
		knownHosts = filepath.Join(filesDir, filepath.Base(knownHosts))
	}
	if b.KnownHosts, err = LoadKnownHosts(knownHosts); err != nil {
		return nil, fmt.Errorf("known_hosts: %w", err)
	}
	if err := b.addKeys(f.Key); err != nil {
		return nil, err
	}
	if err := b.spreadStrong(); err != nil {
		return nil, err
	}
	return b, nil
}

// listenRule says what parseListen allows, for error messages.
const listenRule = `must be an IP address and a port, such as "192.0.2.10:7743" or "[2001:db8::10]:7743"`

// ipv4Broadcast is the IPv4 broadcast address, 255.255.255.255.
var ipv4Broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// parseListen parses the listen key: one IP address and a port from 1 to
// 65535. It refuses a host name, an empty address and the unspecified
// address (0.0.0.0 or ::), because the broker must listen on the private
// network only (DESIGN.md section 10). It also refuses a multicast address
// (link-local multicast too) and the IPv4 broadcast address: neither is an
// address of one machine. It refuses an IPv6 zone, such as "%eth0", and an
// IPv6 link-local address (fe80::/10), which works only with a zone: a zone
// is the name of a network interface, and sealtap does not check those
// names. An IPv4 link-local address (169.254.0.0/16) is allowed. An IPv4
// address written in IPv6 form, such as ::ffff:192.0.2.10, is taken as the
// IPv4 address. Errors do not repeat the text.
func parseListen(s string) (netip.AddrPort, error) {
	if s == "" {
		return netip.AddrPort{}, errors.New("listen: is missing")
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return netip.AddrPort{}, errors.New("listen: " + listenRule)
	}
	if host == "" {
		return netip.AddrPort{}, errors.New("listen: the IP address is missing; " +
			"without it, the broker would listen on every network")
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, errors.New("listen: " + listenRule + "; a host name is not allowed")
	}
	// Unmap drops the zone of an IPv4 address in IPv6 form
	// (::ffff:192.0.2.10%eth0), so take the zone first.
	zone := addr.Zone()
	addr = addr.Unmap().WithZone("")
	// The zone does not change the address: "::%eth0" listens on every
	// network too. Say that first; it is the bigger problem.
	if addr.IsUnspecified() {
		return netip.AddrPort{}, errors.New("listen: 0.0.0.0 and :: are not allowed, because the broker would " +
			"listen on every network; use one address on your private network")
	}
	if zone != "" {
		return netip.AddrPort{}, errors.New("listen: an IPv6 zone (the part after %) is not allowed; " +
			"use one address on your private network, without a zone")
	}
	// IsMulticast covers every multicast address (224.0.0.0/4, ff00::/8),
	// so link-local multicast (224.0.0.0/24, ff02::/16) too.
	if addr.IsMulticast() || addr == ipv4Broadcast {
		return netip.AddrPort{}, errors.New("listen: a multicast or broadcast address is not allowed; " +
			"use one address of this machine on your private network")
	}
	if addr.Is6() && addr.IsLinkLocalUnicast() {
		return netip.AddrPort{}, errors.New("listen: an IPv6 link-local address (fe80::/10) is not allowed; " +
			"use one address on your private network")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return netip.AddrPort{}, errors.New("listen: the port must be a number from 1 to 65535")
	}
	return netip.AddrPortFrom(addr, uint16(n)), nil
}

func parseTelegram(s *telegramSection) (Telegram, error) {
	const sec = "[telegram]"
	var t Telegram
	var err error
	if t.TokenFile, err = parsePath(sec, "token_file", s.TokenFile); err != nil {
		return Telegram{}, err
	}
	if err = parseApprovers(&t, s); err != nil {
		return Telegram{}, err
	}
	t.NoticeChatID = t.UserID
	switch {
	case s.NoticeChatID != nil && *s.NoticeChatID == 0:
		return Telegram{}, fmt.Errorf("%s: must not be 0", place(sec, "notice_chat_id"))
	case s.NoticeChatID != nil:
		t.NoticeChatID = *s.NoticeChatID
	case len(t.Approvers()) > 1:
		// With one notice chat, a notice is one message, and the
		// approvers see the same notices.
		return Telegram{}, fmt.Errorf("%s: is missing; with two or more approvers in user_ids, set it to the chat ID "+
			"of a group or channel that the approvers read, so that each notice is one message (docs/setup.md, "+
			"\"More than one approver\")", place(sec, "notice_chat_id"))
	}
	if t.Timeout, t.SSHTimeout, err = parseTimeouts(sec, s.Timeout, s.SSHTimeout); err != nil {
		return Telegram{}, err
	}
	t.MergeSSHLogins = s.MergeSSH
	return t, nil
}

// approverNamePattern is the rule for a name in [telegram] names: letters,
// digits, spaces, ".", "_" and "-", at most 16, starting and ending with
// a letter or digit. A message shows it. validApproverName adds the rest.
var approverNamePattern = regexp.MustCompile(`^[\p{L}\p{N}]([\p{L}\p{N} ._-]{0,14}[\p{L}\p{N}])?$`)

// validApproverName reports whether name may be the name of an approver:
// approverNamePattern, at least one letter, so that it cannot look like
// another approver's user ID, each character in one UTF-16 unit, so that
// it fits the room of the last line of a message, and not "you".
func validApproverName(name string) bool {
	if !approverNamePattern.MatchString(name) || strings.EqualFold(name, "you") {
		return false
	}
	letter := false
	for _, r := range name {
		if r > 0xFFFF {
			return false
		}
		letter = letter || unicode.IsLetter(r)
	}
	return letter
}

// parseApprovers parses user_id or user_ids, and names, into t.
func parseApprovers(t *Telegram, s *telegramSection) error {
	const sec = "[telegram]"
	switch {
	case s.UserID != nil && s.UserIDs != nil:
		return fmt.Errorf("%s: is set, and so is user_id; set only one of them: user_id for one approver, "+
			"user_ids for a list", place(sec, "user_ids"))
	case s.UserIDs == nil && s.UserID == nil:
		return fmt.Errorf("%s: is missing; it is the approver's Telegram user ID (or list the approvers in user_ids)",
			place(sec, "user_id"))
	case s.UserID != nil:
		if *s.UserID <= 0 {
			return fmt.Errorf("%s: must be more than 0", place(sec, "user_id"))
		}
		t.UserID = *s.UserID
	default:
		ids := *s.UserIDs
		switch {
		case len(ids) == 0:
			return fmt.Errorf("%s: is empty; list the Telegram user ID of each approver, or use user_id for one",
				place(sec, "user_ids"))
		case len(ids) > MaxApprovers:
			return fmt.Errorf("%s: has %d user IDs; at most %d are allowed", place(sec, "user_ids"), len(ids), MaxApprovers)
		}
		for i, id := range ids {
			if id <= 0 {
				return fmt.Errorf("%s: item %d must be more than 0; it is a Telegram user ID", place(sec, "user_ids"), i+1)
			}
			if slices.Index(ids, id) != i {
				return fmt.Errorf("%s: user ID %d is listed twice; remove one", place(sec, "user_ids"), id)
			}
		}
		t.List = &ApproverList{UserIDs: slices.Clone(ids)}
		t.UserID = ids[0]
	}
	if s.Names == nil {
		return nil
	}
	names := *s.Names
	if t.List == nil {
		return fmt.Errorf("%s: needs user_ids; with one approver in user_id, every message says \"by you\", "+
			"so remove names, or write the approver as user_ids = [ID]", place(sec, "names"))
	}
	if len(names) != len(t.List.UserIDs) {
		return fmt.Errorf("%s: has %d names, and user_ids has %d user IDs; give one name for each user ID in "+
			"user_ids, in the same order, or remove names", place(sec, "names"), len(names), len(t.Approvers()))
	}
	t.List.Names = make(map[int64]string, len(names))
	for i, name := range names {
		id := t.List.UserIDs[i]
		if !validApproverName(name) {
			return fmt.Errorf("%s: item %d (the name of user ID %d) must be 1 to 16 letters, digits, spaces, \".\", "+
				"\"_\" or \"-\", with at least one letter, starting and ending with a letter or digit, and not "+
				"\"you\"", place(sec, "names"), i+1, id)
		}
		for j := range i {
			if strings.EqualFold(names[j], name) {
				return fmt.Errorf("%s: items %d and %d are the same name; give each approver a name of its own",
					place(sec, "names"), j+1, i+1)
			}
		}
		t.List.Names[id] = name
	}
	return nil
}

// parseTimeouts parses the timeout and ssh_timeout keys that [telegram]
// and [ntfy] share, with their defaults and limits.
func parseTimeouts(sec string, timeout, ssh *string) (time.Duration, time.Duration, error) {
	t, err := parseTimeout(sec, "timeout", timeout, defaultTimeout, MaxTimeout)
	if err != nil {
		return 0, 0, err
	}
	st, err := parseTimeout(sec, "ssh_timeout", ssh, defaultSSHTimeout, MaxSSHTimeout)
	if err != nil {
		return 0, 0, err
	}
	return t, st, nil
}

// topicPattern is the rule for the names of ntfy topics.
var topicPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func parseNtfy(s *ntfySection) (Ntfy, error) {
	const sec = "[ntfy]"
	var n Ntfy
	var err error
	if s.Server == "" {
		return Ntfy{}, fmt.Errorf("%s: is missing", place(sec, "server"))
	}
	if len(s.Server) > maxServerLen {
		return Ntfy{}, fmt.Errorf("%s: has %d bytes; at most %d are allowed: write only the base URL of the "+
			"server, such as \"https://ntfy.example.com\"", place(sec, "server"), len(s.Server), maxServerLen)
	}
	u, err := url.Parse(s.Server)
	switch {
	case err != nil:
		return Ntfy{}, fmt.Errorf("%s: must be a URL such as \"https://ntfy.example.com\"", place(sec, "server"))
	case u.Scheme != "https":
		return Ntfy{}, fmt.Errorf("%s: must start with https://", place(sec, "server"))
	case u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.ForceQuery || strings.Contains(s.Server, "#"):
		return Ntfy{}, fmt.Errorf("%s: must be only https://, a host, and an optional path: no user name, query or fragment", place(sec, "server"))
	}
	n.Server = s.Server
	for _, t := range []struct{ key, v string }{{"request_topic", s.RequestTopic}, {"answer_topic", s.AnswerTopic}} {
		if t.v == "" {
			return Ntfy{}, fmt.Errorf("%s: is missing", place(sec, t.key))
		}
		if !topicPattern.MatchString(t.v) {
			return Ntfy{}, fmt.Errorf("%s: must be 1 to 64 letters, digits, \"_\" or \"-\"", place(sec, t.key))
		}
	}
	if s.RequestTopic == s.AnswerTopic {
		return Ntfy{}, fmt.Errorf("%s: must not be the same as request_topic", place(sec, "answer_topic"))
	}
	n.RequestTopic, n.AnswerTopic = s.RequestTopic, s.AnswerTopic
	if n.TokenFile, err = parsePath(sec, "token_file", s.TokenFile); err != nil {
		return Ntfy{}, err
	}
	if n.Timeout, n.SSHTimeout, err = parseTimeouts(sec, s.Timeout, s.SSHTimeout); err != nil {
		return Ntfy{}, err
	}
	return n, nil
}

// parsePreapprove checks the [preapprove] section and fills in the
// defaults.
func parsePreapprove(s *preapproveSection) (PreapproveLimits, error) {
	const sec = "[preapprove]"
	l := DefaultPreapprove()
	span := func(key string, v *string, most time.Duration, into *time.Duration) error {
		if v == nil {
			return nil
		}
		d, err := parseDuration(sec, key, *v)
		if err != nil {
			return err
		}
		if d < time.Minute || d > most {
			return fmt.Errorf("%s: must be from %s to %s", place(sec, key), formatDuration(time.Minute), formatDuration(most))
		}
		*into = d
		return nil
	}
	count := func(key string, v *int, most int, into *int) error {
		if v == nil {
			return nil
		}
		if *v < 1 || *v > most {
			return fmt.Errorf("%s: must be from 1 to %d", place(sec, key), most)
		}
		*into = *v
		return nil
	}
	for _, err := range []error{
		span("max_ahead", s.MaxAhead, maxMaxAhead, &l.MaxAhead),
		span("max_open", s.MaxOpen, maxMaxOpen, &l.MaxOpen),
		count("max_uses", s.MaxUses, maxMaxUses, &l.MaxUses),
		count("max_grants", s.MaxGrants, maxMaxGrants, &l.MaxGrants),
	} {
		if err != nil {
			return PreapproveLimits{}, err
		}
	}
	return l, nil
}

// parseStanding checks the [standing] section. A nil section means no
// standing grant is allowed.
func parseStanding(s *standingSection) (StandingLimits, error) {
	if s == nil {
		return StandingLimits{}, nil
	}
	const sec = "[standing]"
	l := DefaultStanding()
	count := func(key string, v *int, most int, into *int) error {
		if v == nil {
			return nil
		}
		if *v < 1 || *v > most {
			return fmt.Errorf("%s: must be from 1 to %d", place(sec, key), most)
		}
		*into = *v
		return nil
	}
	if err := count("max_days", s.MaxDays, maxStandingDays, &l.MaxDays); err != nil {
		return StandingLimits{}, err
	}
	if s.MaxWindow != nil {
		d, err := parseDuration(sec, "max_window", *s.MaxWindow)
		if err != nil {
			return StandingLimits{}, err
		}
		if d < time.Minute || d > maxStandingWindow {
			return StandingLimits{}, fmt.Errorf("%s: must be from %s to %s", place(sec, "max_window"),
				formatDuration(time.Minute), formatDuration(maxStandingWindow))
		}
		l.MaxWindow = d
	}
	if err := count("max_uses", s.MaxUses, maxStandingUses, &l.MaxUses); err != nil {
		return StandingLimits{}, err
	}
	if err := count("max_grants", s.MaxGrants, maxStandingGrants, &l.MaxGrants); err != nil {
		return StandingLimits{}, err
	}
	if s.WarnDays != nil {
		if *s.WarnDays < 1 {
			return StandingLimits{}, fmt.Errorf("%s: must be 1 or more", place(sec, "warn_days"))
		}
		l.WarnDays = *s.WarnDays
	}
	if l.WarnDays >= l.MaxDays {
		return StandingLimits{}, fmt.Errorf("%s: must be less than max_days (%d)", place(sec, "warn_days"), l.MaxDays)
	}
	if s.Summary != nil {
		day, minute, err := parseSummary(*s.Summary)
		if err != nil {
			return StandingLimits{}, fmt.Errorf("%s: must be a day name and a time, such as \"mon 09:00\"", place(sec, "summary"))
		}
		l.SummaryDay, l.SummaryMinute = day, minute
	}
	return l, nil
}

var weekdays = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

// parseSummary reads "mon 09:00": a lower-case three-letter day name, one
// space, and HH:MM from 00:00 to 23:59. Nothing else is accepted.
func parseSummary(s string) (time.Weekday, int, error) {
	bad := errors.New("bad summary")
	name, clock, ok := strings.Cut(s, " ")
	if !ok || len(clock) != 5 || clock[2] != ':' {
		return 0, 0, bad
	}
	day, ok := weekdays[name]
	if !ok {
		return 0, 0, bad
	}
	for _, i := range []int{0, 1, 3, 4} {
		if clock[i] < '0' || clock[i] > '9' {
			return 0, 0, bad
		}
	}
	h := int(clock[0]-'0')*10 + int(clock[1]-'0')
	m := int(clock[3]-'0')*10 + int(clock[4]-'0')
	if h > 23 || m > 59 {
		return 0, 0, bad
	}
	return day, h*60 + m, nil
}

// parseTimeout parses an optional timeout from minTimeout to most.
func parseTimeout(section, key string, s *string, def, most time.Duration) (time.Duration, error) {
	if s == nil {
		return def, nil
	}
	d, err := parseDuration(section, key, *s)
	if err != nil {
		return 0, err
	}
	if d < minTimeout || d > most {
		return 0, fmt.Errorf("%s: must be from %s to %s", place(section, key),
			formatDuration(minTimeout), formatDuration(most))
	}
	return d, nil
}

// checkName checks the name of a [kind.NAME] section. A name that breaks
// the rule may be pasted text, so the error does not show it.
func checkName(kind, name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("[%s.*]: the name of a section %s; the name is not shown here", kind, nameRule)
	}
	return nil
}

// CheckKeyName checks the name of a [key.NAME] section, as the config does.
func CheckKeyName(name string) error { return checkName("key", name) }

func (b *Broker) addClients(m map[string]clientSection) error {
	byPin := make(map[Pin]string)
	for _, name := range slices.Sorted(maps.Keys(m)) {
		if err := checkName("client", name); err != nil {
			return err
		}
		sec := sectionName("client", name)
		if m[name].Pin == "" {
			return fmt.Errorf("%s: is missing", place(sec, "pin"))
		}
		pin, err := ParsePin(m[name].Pin)
		if err != nil {
			return fmt.Errorf("%s: %w", place(sec, "pin"), err)
		}
		if other, ok := byPin[pin]; ok {
			return fmt.Errorf("%s: is the same as the pin of %s; each client needs its own TLS key",
				place(sec, "pin"), sectionName("client", other))
		}
		byPin[pin] = name
		b.Clients[name] = Client{Name: name, Pin: pin}
	}
	return nil
}

func (b *Broker) addStores(m map[string]storeSection) error {
	for _, name := range slices.Sorted(maps.Keys(m)) {
		if err := checkName("store", name); err != nil {
			return err
		}
		sec := sectionName("store", name)
		s := m[name]
		st := Store{Name: name, Type: StoreType(s.Type)}
		var err error
		switch st.Type {
		case StoreBWS:
			st.TokenFile, err = storeFile(sec, st.Type, "token_file", s.TokenFile, "password_file", s.PasswordFile)
		case StoreBW:
			st.PasswordFile, err = storeFile(sec, st.Type, "password_file", s.PasswordFile, "token_file", s.TokenFile)
		case StoreOnePassword:
			st.TokenFile, err = storeFile(sec, st.Type, "token_file", s.TokenFile, "password_file", s.PasswordFile)
		case StoreInfisical:
			st.ClientSecretFile, err = storeFile(sec, st.Type, "client_secret_file", s.ClientSecret, "token_file", s.TokenFile)
		case StoreSOPS:
			err = sopsStore(sec, s, &st)
		case StoreCommand:
			err = commandStore(sec, s, &st)
		case "":
			err = fmt.Errorf(`%s: is missing; use "bws", "bw", "1password", "infisical", "sops" or "command"`, place(sec, "type"))
		default:
			err = fmt.Errorf(`%s: must be "bws", "bw", "1password", "infisical", "sops" or "command"`, place(sec, "type"))
		}
		if err != nil {
			return err
		}
		if err := checkToolKeys(sec, s, st.Type); err != nil {
			return err
		}
		if st.Type != StoreInfisical {
			for _, k := range []struct {
				key string
				v   *string
			}{{"server", s.Server}, {"client_id", s.ClientID}, {"client_secret_file", s.ClientSecret}} {
				if k.v != nil {
					return fmt.Errorf("%s: is not allowed with type = %q", place(sec, k.key), st.Type)
				}
			}
		}
		if st.Type == StoreInfisical {
			if err := infisicalStore(sec, s, &st); err != nil {
				return err
			}
			b.Stores[name] = st
			continue
		}
		if st.Type == StoreOnePassword {
			// The 1Password SDK runs in the broker: there is no program.
			if s.Program != "" {
				return fmt.Errorf(`%s: is not allowed with type = "1password"`, place(sec, "program"))
			}
			if s.Vault == nil {
				return fmt.Errorf(`%s: is missing; type = "1password" needs it`, place(sec, "vault"))
			}
			if !opIDPattern.MatchString(*s.Vault) {
				return fmt.Errorf(`%s: must be the vault's ID, 26 small letters and digits`, place(sec, "vault"))
			}
			st.Vault = *s.Vault
			b.Stores[name] = st
			continue
		}
		if s.Vault != nil {
			return fmt.Errorf("%s: is not allowed with type = %q", place(sec, "vault"), st.Type)
		}
		if st.Program, err = parsePath(sec, "program", s.Program); err != nil {
			return err
		}
		if err := checkToolPaths(sec, st); err != nil {
			return err
		}
		b.Stores[name] = st
	}
	return nil
}

// infisicalStore checks the keys of a [store.*] section of type
// "infisical", and sets them in st. The Infisical SDK runs in the broker:
// there is no program.
func infisicalStore(sec string, s storeSection, st *Store) error {
	for _, k := range []struct {
		key string
		set bool
	}{{"program", s.Program != ""}, {"password_file", s.PasswordFile != nil}, {"vault", s.Vault != nil}} {
		if k.set {
			return fmt.Errorf(`%s: is not allowed with type = "infisical"`, place(sec, k.key))
		}
	}
	if s.Server == nil {
		return fmt.Errorf(`%s: is missing; type = "infisical" needs it`, place(sec, "server"))
	}
	server, ok := InfisicalServer(*s.Server)
	if !ok {
		return fmt.Errorf(`%s: must be an https URL such as "https://app.infisical.com", `+
			`with no user, query or fragment`, place(sec, "server"))
	}
	if s.ClientID == nil {
		return fmt.Errorf(`%s: is missing; type = "infisical" needs it`, place(sec, "client_id"))
	}
	if !uuidPattern.MatchString(*s.ClientID) {
		return fmt.Errorf(`%s: must be the client ID of the machine identity, a UUID`, place(sec, "client_id"))
	}
	st.Server, st.ClientID = server, *s.ClientID
	return nil
}

// maxServerLen is the most characters of a server URL, of [ntfy] and of
// an infisical store.
const maxServerLen = 256

// Limits of the keys of an infisical store and its secrets.
const (
	maxInfisicalNameLen  = 256
	maxInfisicalPathLen  = 256
	maxInfisicalSlugLen  = 64
	maxInfisicalSegments = 32
)

// infisicalProjectPattern is the form of a project ID in Infisical: a
// UUID, or 24 hex digits for a project made before Infisical used UUIDs.
// An ID, never a name or a slug, names the project.
var infisicalProjectPattern = regexp.MustCompile(
	`^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{24})$`)

// InfisicalServer checks the server of an infisical store and returns it
// without a "/" at the end. It must be an https URL with a host, and no
// user, query, fragment, or ".." or "." part in its path. The store
// checks it again.
func InfisicalServer(s string) (string, bool) {
	if s == "" || len(s) > maxServerLen || !printableASCII(s) {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return "", false
	}
	p := strings.TrimSuffix(u.Path, "/")
	if p != "" && (urlpath.Clean(p) != p || !strings.HasPrefix(p, "/")) {
		return "", false
	}
	return u.Scheme + "://" + u.Host + p, true
}

// ValidInfisicalProject reports whether s is the ID of a project in
// Infisical.
func ValidInfisicalProject(s string) bool { return infisicalProjectPattern.MatchString(s) }

// ValidInfisicalEnvironment reports whether s is the slug of an
// environment: 1 to 64 letters, digits, "-" and "_", first a letter or a
// digit.
func ValidInfisicalEnvironment(s string) bool { return infisicalWord(s, maxInfisicalSlugLen, false) }

// ValidInfisicalName reports whether s is the name of a secret: 1 to 256
// letters, digits, "_", "-" and ".", first a letter, a digit or "_". The
// name goes into the path of a URL, so it can never hold "/", "?", "%", or
// be "." or "..".
func ValidInfisicalName(s string) bool { return infisicalWord(s, maxInfisicalNameLen, true) }

// ValidInfisicalPath reports whether s is the path of a folder: "/", or
// "/" and folder names separated by "/", with no "/" at the end. A
// folder name is as a slug, so the path has no "." or ".." part and no
// "//".
func ValidInfisicalPath(s string) bool {
	if s == "/" {
		return true
	}
	if len(s) > maxInfisicalPathLen || !strings.HasPrefix(s, "/") {
		return false
	}
	parts := strings.Split(s[1:], "/")
	if len(parts) > maxInfisicalSegments {
		return false
	}
	for _, p := range parts {
		if !infisicalWord(p, maxInfisicalSlugLen, false) {
			return false
		}
	}
	return true
}

// infisicalWord reports whether s has 1 to limit ASCII letters, digits,
// "-" and "_" (and "." when dot is set), and starts with a letter, a
// digit, or "_" when dot is set.
func infisicalWord(s string, limit int, dot bool) bool {
	if s == "" || len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '_' && (i > 0 || dot):
		case c == '-' && i > 0:
		case c == '.' && dot && i > 0:
		default:
			return false
		}
	}
	return true
}

// printableASCII reports whether s has only printable ASCII characters,
// without spaces.
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// storeFile checks the file keys of a store: the type needs the key need
// and must not have the key never.
func storeFile(section string, t StoreType, need string, file *string, never string, other *string) (string, error) {
	if other != nil {
		return "", fmt.Errorf("%s: is not allowed with type = %q", place(section, never), t)
	}
	if file == nil {
		return "", fmt.Errorf("%s: is missing; type = %q needs it", place(section, need), t)
	}
	return parsePath(section, need, *file)
}

func (b *Broker) addSecrets(m map[string]secretSection) error {
	// never holds the item IDs of "never" secrets: a second "never" secret
	// for one item would give it to a second client without asking. The
	// store does not count: an ID is a UUID, and two [store.*] sections can
	// reach one account.
	never := make(map[string]string)
	for _, name := range slices.Sorted(maps.Keys(m)) {
		if err := checkName("secret", name); err != nil {
			return err
		}
		sec := sectionName("secret", name)
		s := m[name]
		if s.Store == "" {
			return fmt.Errorf("%s: is missing", place(sec, "store"))
		}
		if _, ok := b.Stores[s.Store]; !ok {
			return fmt.Errorf("%s: no [store.*] section has this name", place(sec, "store"))
		}
		if s.TOTP != nil && b.Stores[s.Store].Type != StoreBW {
			return fmt.Errorf(`%s: is allowed only with a store of type = "bw"`, place(sec, "totp"))
		}
		if s.Key != nil && b.Stores[s.Store].Type != StoreSOPS {
			return fmt.Errorf(`%s: is allowed only with a store of type = "sops"`, place(sec, "key"))
		}
		if b.Stores[s.Store].Type == StoreInfisical {
			inf, err := infisicalSecret(sec, s)
			if err != nil {
				return err
			}
			if err := b.addSecret(name, sec, s, inf, never, infisicalKey(inf)); err != nil {
				return err
			}
			continue
		}
		for _, k := range []struct {
			key string
			v   *string
		}{{"project", s.Project}, {"environment", s.Environment}, {"path", s.Path}, {"name", s.SecretName}} {
			if k.v != nil {
				return fmt.Errorf(`%s: is allowed only with a store of type = "infisical"`, place(sec, k.key))
			}
		}
		if st := b.Stores[s.Store]; st.Type == StoreSOPS || st.Type == StoreCommand {
			tool, err := toolSecret(sec, s, st)
			if err != nil {
				return err
			}
			if err := b.addSecret(name, sec, s, tool, never, toolItem(tool, st)); err != nil {
				return err
			}
			continue
		}
		if s.ID == "" {
			return fmt.Errorf("%s: is missing", place(sec, "id"))
		}
		var field string
		if b.Stores[s.Store].Type == StoreOnePassword {
			if !opIDPattern.MatchString(s.ID) {
				return fmt.Errorf(`%s: must be the item's ID in 1Password, 26 small letters and digits`, place(sec, "id"))
			}
			field = "password"
			if s.Field != nil {
				field = *s.Field
			}
			if !validField(field) {
				return fmt.Errorf("%s: must be a field's ID or title: 1 to %d characters, with no control character",
					place(sec, "field"), maxFieldLen)
			}
		} else {
			if s.Field != nil {
				return fmt.Errorf("%s: is allowed only with a store of type = \"1password\"", place(sec, "field"))
			}
			if !uuidPattern.MatchString(s.ID) {
				return fmt.Errorf(`%s: must be the item's ID in the store, a UUID such as "00000000-0000-0000-0000-000000000000"`,
					place(sec, "id"))
			}
		}
		secret := Secret{ID: s.ID, Field: field, TOTP: s.TOTP != nil && *s.TOTP}
		if err := b.addSecret(name, sec, s, secret, never, strings.ToLower(s.ID)); err != nil {
			return err
		}
	}
	return nil
}

// addSecret checks the clients and the rule of the secret section s, and
// adds secret to b.Secrets with them. item names the item in the store,
// for the check of "never" rules.
func (b *Broker) addSecret(name, sec string, s secretSection, secret Secret, never map[string]string, item string) error {
	clients, rule, blocks, err := b.sectionRows(sec, s.Clients, s.ruleKeys, s.Access)
	if err != nil {
		return err
	}
	if secret.TOTP {
		// One tap per code: a code works for any write of its account
		// (DESIGN.md section 5, "TOTP codes"). A scheduled grant is a tap
		// with a number of uses, so preapprove = true is allowed.
		for _, r := range rowsOf(clients, rule, blocks) {
			if r.Rule.Ask == AskAlways && !r.Rule.Standing {
				continue
			}
			key, has := "ask", fmt.Sprintf("ask = %q", r.Rule.Ask)
			if r.Rule.Standing {
				key, has = "standing", "standing = true"
			}
			if r.FromBlock() {
				return fmt.Errorf(`%s: %s has %s; a secret with totp = true takes only blocks with ask = "always" `+
					`and no standing grants; use "sealtap preapprove" for a batch (DESIGN.md section 5, "TOTP codes")`,
					place(sec, "access"), sectionName("access", r.Access), has)
			}
			return fmt.Errorf(`%s: a secret with totp = true needs ask = "always" and no standing grants; `+
				`use "sealtap preapprove" for a batch (DESIGN.md section 5, "TOTP codes")`, place(sec, key))
		}
	}
	if rule.Ask == AskNever && len(clients) != 1 {
		return fmt.Errorf(`%s: ask = "never" needs exactly one client`, place(sec, "clients"))
	}
	// Decision 3 on the rows: one "never" row for one item, in all
	// sections (DESIGN.md section 12).
	nevers := 0
	for _, r := range rowsOf(clients, rule, blocks) {
		if r.Rule.Ask == AskNever {
			nevers++
		}
	}
	if nevers > 0 {
		key, what := "id", "item ID"
		switch {
		case secret.FileKey != "":
			key, what = "key", "value in the file"
		case secret.CommandID != "":
			what = "id of the program"
		case secret.ID == "":
			key, what = "name", "secret in Infisical"
		}
		if other, ok := never[item]; ok {
			if len(blocks) > 0 {
				key = "access"
			}
			return fmt.Errorf(`%s: %s also has ask = "never" for this %s; `+
				`one item may have one "never" rule, for one client`, place(sec, key), sectionName("secret", other), what)
		}
		if nevers > 1 {
			return fmt.Errorf(`%s: two blocks with ask = "never"; one item may have one "never" rule, for one client`,
				place(sec, "access"))
		}
		never[item] = name
	}
	secret.Name, secret.Store, secret.Clients, secret.Rule, secret.Access = name, s.Store, clients, rule, blocks
	b.Secrets[name] = secret
	return nil
}

// infisicalSecret checks the keys of a [secret.*] section of an infisical
// store. Every key is needed, path too: "/" is the usual folder, but a
// default would let a secret of the same name in another folder be the one
// that the config means without saying so. The config names the folder;
// the tap shows only the name of the [secret.*] section.
func infisicalSecret(sec string, s secretSection) (Secret, error) {
	if s.ID != "" {
		return Secret{}, fmt.Errorf(`%s: is not allowed with a store of type = "infisical"; use project, `+
			`environment, path and name`, place(sec, "id"))
	}
	if s.Field != nil {
		return Secret{}, fmt.Errorf(`%s: is allowed only with a store of type = "1password"`, place(sec, "field"))
	}
	keys := []struct {
		key  string
		v    *string
		ok   func(string) bool
		rule string
	}{
		{"project", s.Project, ValidInfisicalProject, "must be the project's ID, a UUID"},
		{"environment", s.Environment, ValidInfisicalEnvironment,
			`must be the environment's slug, such as "prod": 1 to 64 letters, digits, "-" and "_"`},
		{"path", s.Path, ValidInfisicalPath,
			`must be a folder such as "/" or "/ci": "/" and folder names of letters, digits, "-" and "_", ` +
				`with no "/" at the end`},
		{"name", s.SecretName, ValidInfisicalName,
			`must be the secret's name: 1 to 256 letters, digits, "_", "-" and "."`},
	}
	for _, k := range keys {
		if k.v == nil {
			return Secret{}, fmt.Errorf(`%s: is missing; a store of type = "infisical" needs it`, place(sec, k.key))
		}
		if !k.ok(*k.v) {
			return Secret{}, fmt.Errorf("%s: %s", place(sec, k.key), k.rule)
		}
	}
	return Secret{Project: *s.Project, Environment: *s.Environment, Path: *s.Path, SecretName: *s.SecretName}, nil
}

// infisicalKey names a secret in Infisical for the check of "never"
// rules. The parts cannot hold the separators.
func infisicalKey(s Secret) string {
	return "infisical:" + strings.ToLower(s.Project) + ":" + s.Environment + ":" + s.Path + ":" + s.SecretName
}

func (b *Broker) addKeys(m map[string]keySection) error {
	// files holds the key files: two sections for one key would let its
	// rules and clients add up. CheckFiles also finds one file with two
	// paths. A copy of a key in a second file passes both checks; the
	// broker refuses two sections with the same public key when it loads
	// the keys.
	files := make(map[string]string)
	for _, name := range slices.Sorted(maps.Keys(m)) {
		if err := checkName("key", name); err != nil {
			return err
		}
		sec := sectionName("key", name)
		k := m[name]
		file, err := parsePath(sec, "file", k.File)
		if err != nil {
			return err
		}
		if other, ok := files[filepath.Clean(file)]; ok {
			return fmt.Errorf("%s: %s uses the same file; each key may have one section", place(sec, "file"),
				sectionName("key", other))
		}
		files[filepath.Clean(file)] = name
		if k.Access == nil {
			// The old form checks clients, then hosts, then the rule, as before.
			if _, err := b.clientList(sec, k.Clients); err != nil {
				return err
			}
		}
		if err := checkList(sec, "hosts", k.Hosts, "is not a host in known_hosts", func(h string) bool {
			return len(b.KnownHosts.KeysFor(h)) > 0
		}); err != nil {
			return err
		}
		clients, rule, blocks, err := b.sectionRows(sec, k.Clients, k.ruleKeys, k.Access)
		if err != nil {
			return err
		}
		if rule.Ask == AskNever {
			if len(clients) != 1 {
				return fmt.Errorf(`%s: ask = "never" needs exactly one client`, place(sec, "clients"))
			}
			if len(k.Hosts) == 0 {
				return fmt.Errorf(`%s: is missing; ask = "never" needs a list of hosts`, place(sec, "hosts"))
			}
		}
		if a, ok := neverBlock(blocks); ok && len(k.Hosts) == 0 {
			return fmt.Errorf(`%s: is missing; %s has ask = "never", which needs a list of hosts`,
				place(sec, "hosts"), sectionName("access", a.Name))
		}
		// Decision 3 on the rows: a key has at most one "never" row, as in
		// the old form, where "never" names exactly one client.
		nevers := 0
		for _, a := range blocks {
			if a.Rule.Ask == AskNever {
				nevers++
			}
		}
		if nevers > 1 {
			return fmt.Errorf(`%s: two blocks with ask = "never"; a key may have one "never" rule, for one client`,
				place(sec, "access"))
		}
		b.Keys[name] = Key{Name: name, File: file, Clients: clients, Hosts: slices.Clone(k.Hosts), Rule: rule,
			Access: blocks}
	}
	return nil
}

// clientList checks the clients key of a section: at least one client,
// each defined in a [client.NAME] section, none twice.
func (b *Broker) clientList(section string, names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, fmt.Errorf("%s: is missing or empty; list the clients that may use it", place(section, "clients"))
	}
	err := checkList(section, "clients", names, "is not a [client.*] section", func(n string) bool {
		_, ok := b.Clients[n]
		return ok
	})
	if err != nil {
		return nil, err
	}
	return slices.Clone(names), nil
}

// checkList checks that each item of a list is known and appears once.
// Errors give the item's position, not its text.
func checkList(section, key string, items []string, unknown string, known func(string) bool) error {
	seen := make(map[string]bool, len(items))
	for i, item := range items {
		if !known(item) {
			return fmt.Errorf("%s: item %d %s", place(section, key), i+1, unknown)
		}
		if seen[item] {
			return fmt.Errorf("%s: item %d is listed twice", place(section, key), i+1)
		}
		seen[item] = true
	}
	return nil
}

// CheckFiles checks the files that the config names, except the config
// file and known_hosts, which ReadConfigFile checks; it only finds those
// two again, to compare them with the audit log. LoadBroker calls it, so
// the checks cannot be skipped; the broker may call it again later.
//
//   - Files that hold a key, a token or a password must pass
//     CheckPrivateFile: tls_key, the [telegram] token_file, each store's
//     token_file or password_file, and each key's file. Read them later
//     with ReadPrivateFile, never by path.
//   - Two [key.*] sections must not name one file, also not through two
//     paths (a hard link or a linked directory). A copy of a key in a second
//     file passes this check; the broker refuses two [key.*] sections with
//     the same public key when it loads the keys.
//   - Each store's program gets a token from the broker. It must be a
//     regular file owned by root or by the user that runs sealtap, and group
//     and others must not be able to write to it. Every directory on the
//     way to it must pass the checks of CheckPrivateFile.
//   - The directories on the way to audit_log must pass CheckParentDirs.
//     The audit log may be missing. If it is there, it must be a regular
//     file, not a symbolic link, owned by the user that runs sealtap, and
//     its mode may give only read and write to its owner, such as 0600. It
//     must not be another file that the broker reads or runs: a file above
//     that holds a key, a token or a password, a store's program, the
//     config file or known_hosts. That holds also through a hard link or a
//     linked directory.
func (b *Broker) CheckFiles() error {
	self, err := currentUser()
	if err != nil {
		return fmt.Errorf("config %s: %w", b.Path, err)
	}
	return b.CheckFilesAs(self, nil)
}

func (b *Broker) approverTokenPlace() string {
	if b.Ntfy != nil {
		return place("[ntfy]", "token_file")
	}
	return place("[telegram]", "token_file")
}

// PrivateFile is a file that holds a key, a token or a password, as the
// config names it.
type PrivateFile struct {
	Where string // the place in the config, such as "[store.main] token_file"
	Path  string // the expanded path
	Key   bool   // the file of a [key.*] section
}

// PrivateFiles returns the files of the config that hold a key, a token or
// a password, in the order in which CheckFilesAs checks them: tls_key, the
// approver's token_file, the stores by name, and the keys by name.
func (b *Broker) PrivateFiles() ([]PrivateFile, error) {
	private := []PrivateFile{
		{Where: "tls_key", Path: b.TLSKey},
		{Where: b.approverTokenPlace(), Path: b.ApproverTokenFile()},
	}
	for _, name := range slices.Sorted(maps.Keys(b.Stores)) {
		s := b.Stores[name]
		sec := sectionName("store", name)
		switch s.Type {
		case StoreBWS, StoreOnePassword:
			private = append(private, PrivateFile{Where: place(sec, "token_file"), Path: s.TokenFile})
		case StoreBW:
			private = append(private, PrivateFile{Where: place(sec, "password_file"), Path: s.PasswordFile})
		case StoreInfisical:
			private = append(private, PrivateFile{Where: place(sec, "client_secret_file"), Path: s.ClientSecretFile})
		case StoreSOPS:
			private = append(private, PrivateFile{Where: place(sec, "age_key_file"), Path: s.AgeKeyFile})
		case StoreCommand:
			if s.TokenFile != "" {
				private = append(private, PrivateFile{Where: place(sec, "token_file"), Path: s.TokenFile})
			}
		default:
			return nil, fmt.Errorf("config %s: %s: unknown store type", b.Path, sec)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(b.Keys)) {
		private = append(private, PrivateFile{Where: place(sectionName("key", name), "file"), Path: b.Keys[name].File, Key: true})
	}
	return private, nil
}

// CheckFilesAs is CheckFiles for the user ID self, the user that runs the
// broker, such as when root runs sealtap doctor broker. It skips each file
// that holds a key, a token or a password, and the config file and
// known_hosts, when skip reports true for its path: the credentials of
// the unit are there only while the service runs.
func (b *Broker) CheckFilesAs(self uint32, skip func(path string) bool) error {
	if skip == nil {
		skip = func(string) bool { return false }
	}
	private, err := b.PrivateFiles()
	if err != nil {
		return err
	}
	// checked holds every file that the broker reads or runs, to compare
	// it with the audit log.
	type checkedFile struct {
		where string
		fi    fs.FileInfo
		key   bool
	}
	var checked []checkedFile
	for _, f := range private {
		if skip(f.Path) {
			continue
		}
		fi, err := checkPrivateFileAs(f.Path, self)
		if err != nil {
			return fmt.Errorf("config %s: %s: %w", b.Path, f.Where, err)
		}
		for _, c := range checked {
			if f.Key && c.key && os.SameFile(c.fi, fi) {
				return fmt.Errorf("config %s: %s: is the same file as %s; each key may have one section",
					b.Path, f.Where, c.where)
			}
		}
		checked = append(checked, checkedFile{f.Where, fi, f.Key})
	}
	for _, name := range slices.Sorted(maps.Keys(b.Stores)) {
		if t := b.Stores[name].Type; t == StoreOnePassword || t == StoreInfisical {
			continue // no program: the SDK is part of sealtap
		}
		where := place(sectionName("store", name), "program")
		fi, err := checkProgramAs(b.Stores[name].Program, self)
		if err != nil {
			return fmt.Errorf("config %s: %s: %w", b.Path, where, err)
		}
		checked = append(checked, checkedFile{where: where, fi: fi})
	}
	// ReadConfigFile checked the config file and known_hosts when they were
	// read. Here they are only found again, the same way.
	open := []struct{ where, path string }{{"the config file", b.Path}, {"known_hosts", b.KnownHostsFile}}
	type sopsFile struct {
		where, path string
		fi          fs.FileInfo
	}
	var sopsFiles []sopsFile
	for _, name := range slices.Sorted(maps.Keys(b.Stores)) {
		s := b.Stores[name]
		if s.Type != StoreSOPS || skip(s.File) {
			continue
		}
		where := place(sectionName("store", name), "file")
		if err := checkConfigFileAs(s.File, self); err != nil {
			return fmt.Errorf("config %s: %s: %w", b.Path, where, err)
		}
		// Two paths of one file, such as a link, would hide from the checks
		// of "never" and strong rules that two sections reach one value. So
		// would two credentials: a commit can make one a copy of the other.
		target, err := filepath.EvalSymlinks(s.File)
		if err == nil && inCredentials(target) {
			err = errSOPSCredential
		}
		if err != nil {
			return fmt.Errorf("config %s: %s: %w", b.Path, where, err)
		}
		fi, err := os.Stat(s.File)
		if err != nil {
			return fmt.Errorf("config %s: %s: %w", b.Path, where, err)
		}
		for _, o := range sopsFiles {
			if o.path != s.File && os.SameFile(o.fi, fi) {
				return fmt.Errorf("config %s: %s: is the same file as %s, by another path; write the same path in both",
					b.Path, where, o.where)
			}
		}
		sopsFiles = append(sopsFiles, sopsFile{where, s.File, fi})
		open = append(open, struct{ where, path string }{where, s.File})
	}
	for _, f := range open {
		if skip(f.path) {
			continue
		}
		_, fi, err := walkPath(f.path, self, lastFollow)
		if err != nil {
			return fmt.Errorf("config %s: %s: %w", b.Path, f.where, err)
		}
		checked = append(checked, checkedFile{where: f.where, fi: fi})
	}
	audit, err := checkAuditLog(b.AuditLog, self)
	if err != nil {
		return fmt.Errorf("config %s: audit_log: %w", b.Path, err)
	}
	// The broker adds a line to the audit log for each request, and people
	// read and copy the log. A key or a token in the same file would go
	// with it, and a line added to a file that the broker reads or runs
	// would change it.
	for _, c := range checked {
		if audit != nil && os.SameFile(c.fi, audit) {
			return fmt.Errorf("config %s: audit_log: is the same file as %s; the audit log must be a file of its own",
				b.Path, c.where)
		}
	}
	// /pause and /resume write and remove these files.
	for _, path := range pause.Paths(b.AuditLog) {
		fi, err := os.Lstat(path)
		if err != nil {
			continue
		}
		for _, c := range checked {
			if os.SameFile(c.fi, fi) {
				return fmt.Errorf("config %s: %s: is the file %s, which the broker uses for its pause (DESIGN.md section 8, "+
					"\"The pause\"); give the file another name", b.Path, c.where, path)
			}
		}
	}
	return nil
}
