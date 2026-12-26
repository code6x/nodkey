// Package systemd builds the example unit of the broker into the binary,
// so that nodkey setup broker always has the unit of its own version
// (DESIGN.md section 15).
package systemd

import _ "embed" // for go:embed

// BrokerUnit is the text of nodkey.service, byte for byte.
//
//go:embed nodkey.service
var BrokerUnit string
