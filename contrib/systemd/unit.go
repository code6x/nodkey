// Package systemd builds the example unit of the broker into the binary,
// so that sealtap setup broker always has the unit of its own version
// (DESIGN.md section 15).
package systemd

import _ "embed" // for go:embed

// BrokerUnit is the text of sealtap.service, byte for byte.
//
//go:embed sealtap.service
var BrokerUnit string

// FirewallUnit is the text of sealtap-firewall.service, byte for byte. It
// loads the rules that sealtap setup broker writes (docs/setup.md section 9).
//
//go:embed sealtap-firewall.service
var FirewallUnit string
