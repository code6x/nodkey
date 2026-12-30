// Package api is the protocol between the clients (sealtap run, sealtap
// ssh-agent and sealtap ssh-grant) and the broker (DESIGN.md section 10).
// Both sides use these types, so they agree on every field and every
// limit.
//
// Every request is a POST with a JSON object as its body, on one of the
// paths below. The broker answers 200 with one JSON object, or an error
// status with {"error": "<status text>"} and nothing more. While a request
// waits for the approver, the broker first sends an informational answer,
// 102 Processing, with the short code in the header ShortCodeHeader.
// Each request has the client's version in the header VersionHeader, and
// each answer the broker's.
//
// The decoding is strict, on both sides: every field must be there, no
// field may be null, and no other field may be there. Keys must match
// exactly, in lower case. Lists and values have caps (the Max constants);
// a request over a cap is refused.
package api

import (
	"errors"
	"net/http"
	"net/textproto"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/version"
)

// The paths of the broker. Each takes POST only.
const (
	// PathKeys lists the public keys that the client may use (KeysRequest,
	// KeysAnswer). sealtap ssh-agent asks it when ssh asks for the keys.
	PathKeys = "/v1/keys"
	// PathSecrets asks for secrets for one command (SecretsRequest,
	// SecretsAnswer). sealtap run asks it.
	PathSecrets = "/v1/secrets"
	// PathSign asks for one SSH login signature (SignRequest, SignAnswer).
	// sealtap ssh-agent asks it.
	PathSign = "/v1/sign"
	// PathSSHGrant asks for SSH grants for a list of hosts (GrantRequest,
	// GrantAnswer). sealtap ssh-grant asks it.
	PathSSHGrant = "/v1/ssh-grant"
	// PathPreapprove asks for a scheduled grant (PreapproveRequest,
	// PreapproveAnswer). sealtap preapprove asks it.
	PathPreapprove = "/v1/preapprove"
	// PathPreapproveCancel cancels a scheduled grant of the same client
	// (PreapproveCancelRequest, PreapproveCancelAnswer). sealtap preapprove
	// --cancel asks it.
	PathPreapproveCancel = "/v1/preapprove/cancel"
)

// ContentType is the content type of every request and answer body.
const ContentType = "application/json"

// ShortCodeHeader holds the short code of a request, such as "7qd2", in
// the informational answer (102 Processing) that the broker sends when the
// request starts to wait for the approver. The client prints it, so a
// person at the terminal can match it with the message on the phone
// (DESIGN.md section 5). Read it with ShortCode.
const ShortCodeHeader = "Nodkey-Short-Code"

// VersionHeader holds the version of sealtap of the side that sends it,
// such as "1.2.0" or "dev": the client's in each request, and the
// broker's in each answer, with every status (DESIGN.md section 10). It
// is a header, not a field of the JSON body, so that versions with other
// fields can still read it. The client's version is a claim: the broker
// decides nothing with it. Read it with Version.
const VersionHeader = "Nodkey-Version"

// SecurityUpdateHeader holds a release version, such as "0.3.1", in the
// answers of the broker: the newest security release that the broker's
// check found, when it is newer than the release that the client claims
// in VersionHeader (DESIGN.md section 10). It is a hint from GitHub's
// answer, not checked. The client takes it only when
// version.ParseRelease accepts it and it is newer than the client's own
// release, and then prints one fixed line; it ignores any other value.
const SecurityUpdateHeader = "Nodkey-Security-Update"

// WindowHeader holds the window of a key, in whole seconds as a decimal
// number such as "1800", in the 403 answer to a request for SSH grants
// whose --for is longer than that window (DESIGN.md section 13). The
// broker sends it only when the key may be used by the client and has
// the "window" rule, so it tells the client nothing about a key that the
// client may not use. Read it with KeyWindow.
const WindowHeader = "Nodkey-Window"

// KeyWindow returns the window in the header WindowHeader of an answer. ok is
// false when there is no such header, more than one, or a value that is
// not a decimal number of seconds from config.MinWindow to
// config.MaxWindow.
func KeyWindow(h http.Header) (window time.Duration, ok bool) {
	values := h.Values(WindowHeader)
	if len(values) != 1 {
		return 0, false
	}
	v := values[0]
	if len(v) == 0 || len(v) > 5 || strings.Trim(v, "0123456789") != "" || v[0] == '0' {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, false
	}
	window = time.Duration(n) * time.Second
	if window < config.MinWindow || window > config.MaxWindow {
		return 0, false
	}
	return window, true
}

// DeniedHeader says in a 403 answer how a request ended that waited for a
// person (DESIGN.md section 10): DeniedByApprover or DeniedExpired. The
// broker sends it only after the short code (ShortCodeHeader). Every other
// 403, such as for a name that the client may not use, has no such header.
// Read it with DeniedWhy.
const DeniedHeader = "Nodkey-Denied"

// The values of DeniedHeader. They are names of the protocol, and not the
// causes of the audit log, which may change on their own.
const (
	// DeniedByApprover: an approver tapped Deny.
	DeniedByApprover = "approver"
	// DeniedExpired: the request was not approved in time. It does not say
	// that nobody answered: with N of M approvals, some may have come. Nor
	// does it say that a person saw the request: its time can be over just
	// before its message goes out.
	DeniedExpired = "expired"
)

// DeniedWhy returns the value in the header DeniedHeader of an answer:
// DeniedByApprover, DeniedExpired, or "" when there is no such header, more
// than one, or another value. Another value counts as none, and is never
// printed or logged.
func DeniedWhy(h http.Header) string {
	values := h.Values(DeniedHeader)
	if len(values) != 1 {
		return ""
	}
	switch values[0] {
	case DeniedByApprover:
		return DeniedByApprover
	case DeniedExpired:
		return DeniedExpired
	}
	return ""
}

// GrantTokenHeader holds the token of a standing grant (DESIGN.md
// sections 8 and 10). sealtap run sends it with the request for secrets. The
// value is a secret: never print or log it.
const GrantTokenHeader = "Nodkey-Grant-Token" //nolint:gosec // G101: a header name, not a credential.

// NoTapHeader, with the value NoTapValue, asks the broker not to ask
// the person for a request for a website login (PathLogin). When no grant
// and no pre-approval covers the login, the broker answers 428 Precondition
// Required at once, and sends no message (DESIGN.md section 21.10). The
// agent-browser plugin sends it: agent-browser waits only 15 seconds, too
// short for a tap. The broker refuses another value; other paths ignore
// the header.
const NoTapHeader = "Nodkey-No-Tap"

// NoTapValue is the only value of NoTapHeader.
const NoTapValue = "1"

// Version returns the version in the header VersionHeader of a request or
// an answer. It returns "" when there is no such header, more than one,
// or a value that version.Valid refuses. Such a value counts as no
// version, and is never printed or logged.
func Version(h http.Header) string {
	values := h.Values(VersionHeader)
	if len(values) != 1 || !version.Valid(values[0]) {
		return ""
	}
	return values[0]
}

// Caps on a request (DESIGN.md section 10). With them, every valid request
// fits in the 2 MiB that the broker reads (transport.MaxRequestBody); a
// test checks it.
const (
	// MaxText is the most bytes of a claimed text field, such as the
	// reason, that the broker shows (claim.MaxInput). A longer field is
	// not refused, but it is shown and logged only as "[hidden: too long]".
	// The client replaces it with that text before it sends the request.
	MaxText = 64 << 10
	// MaxArgs is the most arguments of one command line. The client
	// replaces a longer command line with one argument "[hidden: too
	// long]". The broker refuses more.
	MaxArgs = 4096
	// MaxCommands is the most command lines of a SignRequest: the command
	// line of ssh and of at most 3 of its parent processes.
	MaxCommands = 4
	// MaxSecrets is the most variables of a SecretsRequest.
	MaxSecrets = 32
	// MaxName is the most bytes of a name: a variable, a secret, a key, a
	// host or a remote user. Valid names are shorter.
	MaxName = 64
	// MaxSecretName is the most bytes of a secret name: a name, or
	// SECTION/KEY of a project, two names and a "/" (DESIGN.md section
	// 14, "Projects"). Each part is at most MaxName.
	MaxSecretName = 2*MaxName + 1
	// MaxKey is the most bytes of an SSH public key in SSH wire form. An
	// RSA key of 16384 bits, the largest that OpenSSH accepts, has about
	// 2 KiB.
	MaxKey = 4 << 10
	// MaxData is the most bytes of the data to sign (sshauth.MaxDataLen).
	MaxData = 8 << 10
	// MaxBinds is the most session-bind messages of a SignRequest. The
	// broker accepts exactly one; it refuses two, as for agent
	// forwarding, after it has looked at them.
	MaxBinds = 2
	// MaxBind is the most bytes of one session-bind message
	// (sshauth.MaxBindLen).
	MaxBind = 8 << 10
	// MaxGrantHosts is the most hosts of a GrantRequest
	// (approval.MaxGrantHosts). A host that is listed twice counts twice
	// here.
	MaxGrantHosts = 20
	// MaxTime is the most bytes of a time in a PreapproveRequest. Valid
	// times are shorter.
	MaxTime = 64
	// MaxWindows is the most windows of a standing grant.
	MaxWindows = 7
	// MaxKeys is the most keys that one client may use, so that a
	// KeysAnswer stays small. The broker refuses to start with more.
	MaxKeys = 256
)

// Caps on an answer.
const (
	// MaxValue is the most bytes of one secret value that the broker
	// hands out. A longer value is refused, as is a value that the
	// environment of a command cannot hold.
	MaxValue = 64 << 10
	// MaxValues is the most bytes of all the values of one answer
	// together. Linux allows about 2 MiB for the arguments and the
	// environment of a command, so this leaves room for the rest.
	MaxValues = 1 << 20
	// MaxAnswer is the most bytes of an answer body. It holds every valid
	// answer: the values in base64 take 4/3 of MaxValues. A client reads
	// at most this much.
	MaxAnswer = 2 << 20
)

// varPattern is the form of an environment variable name (DESIGN.md
// section 5).
var varPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// ValidVar reports whether name is an environment variable name that the
// broker accepts: it matches [A-Za-z_][A-Za-z0-9_]{0,63}. Lower case is
// allowed for tools such as Terraform (TF_VAR_db_password). The client checks it
// to give a quick error; the broker checks it again. The broker also
// refuses the names of the deny list (DeniedVar).
func ValidVar(name string) bool { return varPattern.MatchString(name) }

// The deny list of variable names (DESIGN.md section 5). The variable
// name decides what the command does with the value. With these names,
// common programs print the value, write it into a file or a file name,
// send it to a server, or run it: as a command, as code or as options. A
// name is refused when it is in deniedVars, or starts with a prefix in
// deniedVarPrefixes; for a file, also when it is in deniedFileVars.
// DESIGN.md section 5 gives the reason for each entry; a test checks that
// it lists exactly these.
var (
	deniedVarPrefixes = []string{
		"DYLD_",        // the dynamic loader of macOS
		"GCONV_",       // glibc loads character set modules, which are code, from GCONV_PATH
		"GIT_",         // git runs, prints or stores the value of most of its GIT_ names
		"HOMEBREW_",    // brew config prints its settings, and brew runs some; not the names of homebrewSecret
		"LC_",          // bash and perl print a locale that is not valid; ssh sends LC_ names to the server
		"LD_",          // the dynamic loader prints LD_PRELOAD, LD_AUDIT and LD_DEBUG, and loads code
		"NPM_CONFIG_",  // npm runs NPM_CONFIG_SCRIPT_SHELL, and makes or prints its other settings
		"NODKEY_",      // the old name of sealtap: sealtap still reads NODKEY_CONFIG and NODKEY_REASON, and a nodkey does too
		"SEALTAP_",     // sealtap itself: a nested call reads SEALTAP_CONFIG and SEALTAP_REASON, and prints them in errors
		"RESOLV_",      // the glibc resolver prints a RESOLV_MULTI or RESOLV_REORDER that is not valid
		"TF_CLI_ARGS_", // terraform adds TF_CLI_ARGS_plan and the like to the options of one command
	}
	deniedVars = []string{
		// The C library, the terminal, and names that many programs use.
		"BROWSER", "EDITOR", "EMAIL", "GLIBC_TUNABLES", "HOME", "LANG", "LANGUAGE", "MANPAGER", "PAGER",
		"PATH", "SHELL", "SSLKEYLOGFILE", "TEMP", "TERM", "TMP", "TMPDIR", "TZ", "VISUAL",
		// CA files of curl and Python requests, and the config of wget.
		"CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "WGETRC",
		// sh, dash, bash and zsh.
		"BASH_COMPAT", "BASH_ENV", "BASH_XTRACEFD", "ENV", "HISTFILE", "PROMPT_COMMAND",
		"PROMPT", "PROMPT2", "PROMPT3", "PROMPT4", "PS0", "PS1", "PS2", "PS3", "PS4", "SHELLOPTS", "TIMEFORMAT",
		// ssh, sudo, gpg, rsync, ls, and the compression programs that tar
		// runs.
		"SSH_ASKPASS", "SSH_SK_HELPER", "SSH_SK_PROVIDER", "SUDO_ASKPASS", "GNUPGHOME", "RSYNC_CONNECT_PROG",
		"RSYNC_RSH", "QUOTING_STYLE", "TIME_STYLE", "BZIP", "BZIP2", "GZIP", "ZSTD_CLEVEL",
		// make, and C and C++ builds.
		"CC", "CFLAGS", "CPATH", "CPPFLAGS", "CXX", "CXXFLAGS", "GNUMAKEFLAGS", "LDFLAGS", "LDLIBS", "LIBRARY_PATH", "MAKEFLAGS",
		"C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH", "OBJCPLUS_INCLUDE_PATH", "SOURCE_DATE_EPOCH", "TARGET_ARCH",
		// The developer tools of macOS.
		"CCC_OVERRIDE_OPTIONS", "DEVELOPER_DIR", "DRIVERKIT_DEPLOYMENT_TARGET", "IPHONEOS_DEPLOYMENT_TARGET",
		"MACOSX_DEPLOYMENT_TARGET", "SDKROOT", "TVOS_DEPLOYMENT_TARGET", "WATCHOS_DEPLOYMENT_TARGET", "XROS_DEPLOYMENT_TARGET",
		// gh, docker and terraform.
		"GH_BROWSER", "GH_EDITOR", "GH_HOST", "GH_PAGER", "GH_REPO",
		"COMPOSE_ENV_FILES", "COMPOSE_FILE", "DOCKER_API_VERSION", "DOCKER_CONTEXT", "DOCKER_HOST",
		"TF_CLI_ARGS", "TF_CLI_CONFIG_FILE", "TF_LOG", "TF_LOG_CORE", "TF_LOG_PATH", "TF_PLUGIN_CACHE_DIR", "TF_WORKSPACE",
		// The runtimes and build tools of Go, Java, Node.js, Perl, Python,
		// Ruby and Rust.
		"CGO_CFLAGS", "CGO_CPPFLAGS", "CGO_LDFLAGS", "GO111MODULE", "GOARCH", "GOCACHEPROG",
		"GOEXPERIMENT", "GOFLAGS", "GOMEMLIMIT", "GOOS", "GOPATH", "GOROOT", "GOTMPDIR", "GOTOOLCHAIN",
		"GRADLE_OPTS", "JAVA_HOME", "JAVA_OPTS", "JAVA_TOOL_OPTIONS", "JDK_ALTERNATE_VM",
		"JDK_JAVA_OPTIONS", "MAVEN_OPTS", "_JAVA_OPTIONS",
		"NODE_COMPILE_CACHE", "NODE_EXTRA_CA_CERTS", "NODE_OPTIONS", "NODE_REDIRECT_WARNINGS",
		"NODE_REPL_EXTERNAL_MODULE", "NODE_V8_COVERAGE",
		"PERL5LIB", "PERL5OPT", "PERLIO", "PERLLIB", "PERL_PERTURB_KEYS", "PERL_SIGNALS",
		"PYTHONEXECUTABLE", "PYTHONHOME", "PYTHONIOENCODING", "PYTHONPLATLIBDIR",
		"PYTHONPYCACHEPREFIX", "PYTHONSTARTUP", "PYTHONWARNINGS",
		"RUBYOPT",
		"CARGO_TARGET_DIR", "RUSTC_WRAPPER", "RUSTFLAGS", "RUSTUP_TOOLCHAIN",
	}
	// deniedFileVars are refused only for KindFile: they name a file, and
	// their program runs it, or prints parts of it when it cannot read it.
	deniedFileVars = []string{
		// Programs with readline, such as bash; less; make, configure and
		// cmake; go; Ruby's bundler and irb; psql, file and rg.
		"INPUTRC", "LESSKEYIN", "LESSKEYIN_SYSTEM", "MAKEFILES", "CONFIG_SITE", "CMAKE_TOOLCHAIN_FILE",
		"GOWORK", "BUNDLE_GEMFILE", "IRBRC", "PSQLRC", "MAGIC", "RIPGREP_CONFIG_PATH",
	}
)

// homebrewSecret matches the HOMEBREW_ names that pass: Homebrew has settings
// for secrets, such as HOMEBREW_GITHUB_API_TOKEN, and hides the value of a
// setting whose name has one of these words.
var homebrewSecret = regexp.MustCompile(`^HOMEBREW_.*(AUTH|COOKIE|KEY|PASSPHRASE|PASSWORD|TOKEN)`)

// DeniedVar reports whether the broker refuses the variable name because
// of the deny list of DESIGN.md section 5: the name is on the list, or
// starts with a prefix on it, such as "LD_". prefix is that prefix, or ""
// when the name itself is on the list. The match ignores case, because
// some programs read a name in lower case too (npm reads npm_config_*):
// "ld_preload" and "npm_config_cache" are refused. Apart from case it is
// exact: "LD_" does not match "LDAP_PASSWORD". The names of homebrewSecret
// pass. A request is checked with
// SecretRef.DeniedVar, which also knows the names for a file.
func DeniedVar(name string) (prefix string, denied bool) {
	name = strings.ToUpper(name)
	for _, p := range deniedVarPrefixes {
		if strings.HasPrefix(name, p) && !homebrewSecret.MatchString(name) {
			return p, true
		}
	}
	return "", slices.Contains(deniedVars, name)
}

// DeniedVar reports whether the broker refuses the variable of s: as the
// function DeniedVar, and for KindFile also a name in deniedFileVars, in
// any case too. The client checks it to give a clear error; the broker
// checks it again.
func (s SecretRef) DeniedVar() (prefix string, denied bool) {
	prefix, denied = DeniedVar(s.Var)
	return prefix, denied || s.Kind == KindFile && slices.Contains(deniedFileVars, strings.ToUpper(s.Var))
}

// DenyList returns the deny list of DeniedVar: the names and the
// prefixes, in new slices.
func DenyList() (names, prefixes []string) {
	return slices.Clone(deniedVars), slices.Clone(deniedVarPrefixes)
}

// FileDenyList returns the names that are refused only for KindFile, in a
// new slice.
func FileDenyList() []string { return slices.Clone(deniedFileVars) }

// shortCodePattern is the form of a short code: 4 characters from
// 23456789abcdefghjkmnpqrstuvwxyz (DESIGN.md section 7).
var shortCodePattern = regexp.MustCompile(`^[2-9a-hjkmnp-z]{4}$`)

// ValidShortCode reports whether code has the form of a short code, such
// as "7qd2".
func ValidShortCode(code string) bool { return shortCodePattern.MatchString(code) }

// ShortCode returns the short code of an informational answer of the
// broker, with its status and headers, as an HTTP client sees them (for
// example in httptrace.ClientTrace.Got1xxResponse). ok is false for any
// other answer, or a code that does not have the form of a short code.
func ShortCode(status int, h textproto.MIMEHeader) (code string, ok bool) {
	if status != http.StatusProcessing {
		return "", false
	}
	values := h.Values(ShortCodeHeader)
	if len(values) != 1 || !ValidShortCode(values[0]) {
		return "", false
	}
	return values[0], true
}

// The forms of a time in a PreapproveRequest (DESIGN.md section 15): RFC
// 3339 with a UTC offset, or the same without an offset, which is read as
// the broker's local time. The seconds may be left out.
var (
	zonedLayouts = []string{"2006-01-02T15:04:05Z07:00", "2006-01-02T15:04Z07:00"}
	localLayouts = []string{"2006-01-02T15:04:05", "2006-01-02T15:04"}
)

// ErrBadTime says that a text is not a time of the forms above.
var ErrBadTime = errors.New("api: the time is not in RFC 3339 form")

// ParseTime reads a time of the forms above. A text without an offset is
// read in loc. It refuses a part of a second, and a local time that does
// not exist in loc (the hour that summer time skips) or that exists twice
// (the hour that comes back): for these, give an offset. The error never
// holds the text.
func ParseTime(s string, loc *time.Location) (time.Time, error) {
	if len(s) > MaxTime {
		return time.Time{}, ErrBadTime
	}
	for _, layout := range zonedLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			if t.Nanosecond() != 0 {
				return time.Time{}, ErrBadTime
			}
			return t, nil
		}
	}
	for _, layout := range localLayouts {
		t, err := time.ParseInLocation(layout, s, loc)
		if err != nil {
			continue
		}
		if t.Format(layout) != s {
			return time.Time{}, ErrBadTime // the clock skips this time
		}
		for _, d := range []time.Duration{-time.Hour, -30 * time.Minute, 30 * time.Minute, time.Hour} {
			if t.Add(d).Format(layout) == s {
				return time.Time{}, ErrBadTime // the clock shows this time twice: give an offset
			}
		}
		return t, nil
	}
	return time.Time{}, ErrBadTime
}
