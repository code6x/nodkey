package api

import "testing"

// TestWireNames: the names that the clients and the broker send each
// other, and the prefix of the variables that the broker refuses.
//
// Old and new versions must work together, and old data must stay valid:
// never change these values. The name is written in parts, so that a
// search and replace over the repository cannot change it here.
func TestWireNames(t *testing.T) {
	const h = "Nod" + "key-"
	for got, want := range map[string]string{
		ShortCodeHeader:      h + "Short-Code",
		VersionHeader:        h + "Version",
		SecurityUpdateHeader: h + "Security-Update",
		WindowHeader:         h + "Window",
		DeniedHeader:         h + "Denied",
		DeniedByApprover:     "approver",
		DeniedExpired:        "expired",
		GrantTokenHeader:     h + "Grant-Token",
		NoTapHeader:          h + "No-Tap",
		NoTapValue:           "1",
		PathKeys:             "/v1/keys",
		PathSecrets:          "/v1/secrets",
		PathSign:             "/v1/sign",
		PathSSHGrant:         "/v1/ssh-grant",
		PathPreapprove:       "/v1/preapprove",
		PathPreapproveCancel: "/v1/preapprove/cancel",
		PathLoginList:        "/v1/logins/list",
		PathLogin:            "/v1/logins/login",
		PathLoginTOTP:        "/v1/logins/totp",
	} {
		if got != want {
			t.Errorf("got %q, want %q: a released name must not change", got, want)
		}
	}
	if _, denied := DeniedVar("NOD" + "KEY_CONFIG"); !denied {
		t.Error("the broker does not refuse the config variable of the client")
	}
}
