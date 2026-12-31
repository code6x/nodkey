package client

import (
	"bytes"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"sealtap.dev/sealtap/internal/api"
	"sealtap.dev/sealtap/internal/transport"
)

// The texts of a 403 that came after the short code, with the header
// api.DeniedHeader (DESIGN.md section 15, #402). They are written out here:
// a change of one is a change for callers.
const (
	byApprover = "denied by an approver"
	notInTime  = "denied: not approved in time; tell the approver before you ask again"
)

// deniedAnswer is a test handler that sends the short code code, unless it
// is "", and then status with values in the header api.DeniedHeader.
func deniedAnswer(code string, status int, values ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if code != "" {
			if transport.WriteProcessing(w, http.Header{api.ShortCodeHeader: {code}}) != nil {
				return
			}
		}
		for _, v := range values {
			w.Header().Add(api.DeniedHeader, v)
		}
		transport.WriteError(w, status)
	}
}

// deniedCases are answers of a broker, and what the client says for a 403.
// Only one header with a known value, after a short code, changes the text;
// a value that the client does not know is never shown.
var deniedCases = []struct {
	name   string
	code   string
	values []string
	want   string
}{
	{"an approver denied it", "7qd2", []string{"approver"}, byApprover},
	{"not in time", "7qd2", []string{"expired"}, notInTime},
	{"no header, as an older broker", "7qd2", nil, "denied"},
	{"no header and no short code", "", nil, "denied"},
	{"an approver, but no short code", "", []string{"approver"}, "denied"},
	{"not in time, but no short code", "", []string{"expired"}, "denied"},
	{"a short code that is not valid", "PEER", []string{"approver"}, "denied"},
	{"an unknown value", "7qd2", []string{"PEER text"}, "denied"},
	{"a cause of the audit log", "7qd2", []string{"not_allowed"}, "denied"},
	{"an empty value", "7qd2", []string{""}, "denied"},
	{"another case", "7qd2", []string{"Approver"}, "denied"},
	{"two values in one header", "7qd2", []string{"approver, expired"}, "denied"},
	{"two headers", "7qd2", []string{"approver", "expired"}, "denied"},
	{"the same header twice", "7qd2", []string{"expired", "expired"}, "denied"},
	{"a known and an unknown header", "7qd2", []string{"approver", "PEER"}, "denied"},
}

// TestDeniedText: each command says how the request ended, with the same
// text and the same exit code, and never shows text of the broker.
func TestDeniedText(t *testing.T) {
	t.Parallel()
	for _, tt := range deniedCases {
		// check checks the lines of a command that ends with the last line
		// want, after one waiting line when a valid short code came.
		check := func(t *testing.T, code int, stdout, stderr, want string) {
			t.Helper()
			lines := []string{want}
			if api.ValidShortCode(tt.code) {
				lines = []string{"sealtap: waiting for approval (request " + tt.code + ")", want}
			}
			if code != exitDenied || stdout != "" || !slices.Equal(linesOf(stderr), lines) {
				t.Errorf("exit code %d, stdout %q, stderr %q; want 77 and %q", code, stdout, stderr, lines)
			}
			if strings.Contains(stderr, "PEER") {
				t.Errorf("stderr shows text of the broker: %q", stderr)
			}
		}
		handler := deniedAnswer(tt.code, http.StatusForbidden, tt.values...)
		t.Run("run/"+tt.name, func(t *testing.T) {
			t.Parallel()
			fx := &fakeExec{}
			code, stderr := runIn(t.Context(), testRunner(newFakeBroker(t, handler).b, nil, fx),
				"--secret", "GH_TOKEN=github-token", "--", self(t))
			check(t, code, "", stderr, "sealtap: "+tt.want+" (exit 77)")
			if len(fx.ran()) != 0 {
				t.Error("the command ran")
			}
		})
		t.Run("ssh-grant/"+tt.name, func(t *testing.T) {
			t.Parallel()
			code, stderr := grantIn(t.Context(), testGranter(newFakeBroker(t, handler).b, nil), grantArgs()...)
			want := tt.want
			if !api.ValidShortCode(tt.code) {
				want = "denied by a rule of the broker; no prompt was sent" // nobody was asked
			}
			check(t, code, "", stderr, "sealtap: "+want+" (exit 77)")
		})
		t.Run("preapprove/"+tt.name, func(t *testing.T) {
			t.Parallel()
			code, stdout, stderr := preIn(t.Context(), testGranter(newFakeBroker(t, handler).b, nil), preArgs()...)
			check(t, code, stdout, stderr, "sealtap: "+tt.want+" (exit 77)")
		})
		t.Run("ssh-agent/"+tt.name, func(t *testing.T) {
			t.Parallel()
			deploy, _ := newSSHKey(t)
			fb := newFakeSSHBroker(t, map[string]ssh.PublicKey{"deploy": deploy.PublicKey()},
				func(w http.ResponseWriter, _ *api.SignRequest) { handler(w, nil) })
			au := startAgent(t, fb.b, agentOptions{})
			if sig := signOnce(t, au, deploy.PublicKey(), []byte("data"), 0); sig != nil {
				t.Fatal("the agent gave ssh a signature")
			}
			want := []string{"sealtap: no signature: " + tt.want}
			if api.ValidShortCode(tt.code) {
				want = []string{"sealtap: waiting for approval (request " + tt.code + ")",
					"sealtap: no signature (request " + tt.code + "): " + tt.want}
			}
			if got := au.lines(); !slices.Equal(got, want) {
				t.Errorf("the agent wrote %q, want %q", got, want)
			}
		})
		// The broker of today never lets the plugin wait (api.NoTapHeader),
		// but the plugin says it as the others when a broker does. Its
		// protocol stays: one answer, and exit code 0.
		t.Run("agent-browser-plugin/"+tt.name, func(t *testing.T) {
			t.Parallel()
			code, out, errText := runPlugin(t, newFakeBroker(t, handler).b, recorded(t, "credential-resolve.json"))
			a := readAnswer(t, out)
			if code != exitOK || a.Success || a.Credential != nil || a.Error != "sealtap: login: "+tt.want {
				t.Errorf("exit code %d, answer %q; want the error %q", code, out, "sealtap: login: "+tt.want)
			}
			if strings.Count(errText, "\n") != 1 || !strings.Contains(errText, tt.want) || strings.Contains(out+errText, "PEER") {
				t.Errorf("stderr %q", errText)
			}
		})
	}
}

// TestDeniedHeaderOtherStatus: the header counts only on a 403. On another
// status it changes nothing, also after a short code.
func TestDeniedHeaderOtherStatus(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusUnauthorized, http.StatusLocked, http.StatusPreconditionRequired,
		http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		var with, without *Error
		for e, values := range map[**Error][]string{&with: {"approver"}, &without: nil} {
			fb := newFakeBroker(t, deniedAnswer("7qd2", status, values...))
			_, err := Post[api.SecretsAnswer](t.Context(), fb.b, api.PathSecrets, []byte("{}"), nil)
			if !errors.As(err, e) {
				t.Fatalf("%d: %v, want an *Error", status, err)
			}
		}
		if with.Error() != without.Error() || with.Denied() != without.Denied() || with.Status != status {
			t.Errorf("%d: %q with the header, %q without it", status, with, without)
		}
	}
	// A 200 with the header is an answer as any other.
	fb := newFakeBroker(t, func(w http.ResponseWriter, _ *http.Request) {
		if transport.WriteProcessing(w, http.Header{api.ShortCodeHeader: {"7qd2"}}) != nil {
			return
		}
		w.Header().Set(api.DeniedHeader, "approver")
		_ = transport.WriteJSONBody(w, http.StatusOK, []byte(`{"minutes":15}`))
	})
	if _, err := Post[api.GrantAnswer](t.Context(), fb.b, api.PathSSHGrant, []byte("{}"), nil); err != nil {
		t.Errorf("a 200 with the header: %v", err)
	}
}

// TestDeniedHeaderInProcessing: the header in the informational answer
// counts as none: only the final answer says how the request ended.
func TestDeniedHeaderInProcessing(t *testing.T) {
	t.Parallel()
	fb := newFakeBroker(t, func(w http.ResponseWriter, _ *http.Request) {
		h := http.Header{api.ShortCodeHeader: {"7qd2"}, api.DeniedHeader: {"approver"}}
		if transport.WriteProcessing(w, h) != nil {
			return
		}
		w.Header().Del(api.DeniedHeader)
		transport.WriteError(w, http.StatusForbidden)
	})
	var codes []string
	_, err := Post[api.SecretsAnswer](t.Context(), fb.b, api.PathSecrets, []byte("{}"), func(c string) { codes = append(codes, c) })
	var e *Error
	if !errors.As(err, &e) || e.Error() != "denied" || !e.Denied() || !slices.Equal(codes, []string{"7qd2"}) {
		t.Errorf("%v, short codes %q; want denied", err, codes)
	}
}

// TestDeniedKeepsItsMeaning: the two texts change nothing else of the
// Error: it is a denied 403, and no other kind.
func TestDeniedKeepsItsMeaning(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{"approver": byApprover, "expired": notInTime} {
		for name, onCode := range map[string]func(string){"with a callback": func(string) {}, "without one": nil} {
			fb := newFakeBroker(t, deniedAnswer("7qd2", http.StatusForbidden, value))
			_, err := Post[api.SecretsAnswer](t.Context(), fb.b, api.PathSecrets, []byte("{}"), onCode)
			var e *Error
			if !errors.As(err, &e) || e.Error() != want || !e.Denied() || e.NeedsTap() || e.Status != http.StatusForbidden {
				t.Errorf("%s, %s: %v; want %q", value, name, err, want)
			}
		}
	}
}

// TestPreapproveLoginDeniedText: the tap of a website login is that of
// sealtap preapprove --login, so it says how the request ended.
func TestPreapproveLoginDeniedText(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{"approver": byApprover, "expired": notInTime} {
		fb := newFakeBroker(t, deniedAnswer("7qd2", http.StatusForbidden, value))
		var stdout, stderr bytes.Buffer
		code := testGranter(fb.b, nil).runPreapprove(t.Context(), []string{"--login", recItem, "--url", recPage}, &stdout, &stderr)
		if code != exitDenied || stdout.Len() != 0 || lastLine(stderr.String()) != "sealtap: "+want+" (exit 77)" {
			t.Errorf("%s: exit code %d, stdout %q, stderr %q; want %q", value, code, stdout.String(), stderr.String(), want)
		}
	}
}
