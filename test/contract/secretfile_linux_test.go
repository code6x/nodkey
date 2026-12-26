package contract

import (
	"testing"
)

// --secret-file: the command gets the path of a file with the value, on
// pipes and on a terminal, and a program that the command starts can read
// it. The file holds exactly the bytes that --secret puts into the
// environment.
func TestSecretFileHoldsValue(t *testing.T) {
	const script = `test -f "$CONTRACT_FILE" &&
test "$(sh -c 'cat "$CONTRACT_FILE"')" = "$` + secretVar + `" &&
test "$(wc -c <"$CONTRACT_FILE")" -eq "${#` + secretVar + `}"`
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			m.flags = append([]string{"--secret-file", "CONTRACT_FILE=" + approvedSecret}, m.flags...)
			run(t, call{mode: m, argv: []string{"/bin/sh", "-c", script}}).wantExit(0)
		})
	}
}
