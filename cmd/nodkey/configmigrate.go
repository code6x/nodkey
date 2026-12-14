package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/code6x/nodkey/internal/claim"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/doctor"
)

const configMigrateUsage = `Usage: nodkey broker config-migrate [--config FILE]

Print the broker config with [access.*] blocks (DESIGN.md section 8,
"Access blocks"). Each [secret.*], [key.*], [project.*] and [logins.*]
section, and each logins item, that has clients and the rule keys (the
old form, which is deprecated) gets access = [...] in their place. One
block is made for each set of clients and rule that is the same in
several sections. The new config gives the same rows (client, section,
rule) as the old one.

It changes no file: it prints the new config to stdout. The comments and
the order of the old file are not kept. Check the result with "nodkey
broker config-diff OLD NEW", which must list no line with ⚠ (each row
only moves to a block: "now through access ..."), and with "nodkey
broker check" (docs/setup.md, "Move to access blocks").
It reads no credential, needs no root, and uses no network.

  --config FILE  the broker config (default /etc/nodkey/broker.toml)

Exit codes: 0 printed, 1 the config cannot be read or is not valid, 64
wrong usage.
`

// runConfigMigrate runs nodkey broker config-migrate (issue #264).
func runConfigMigrate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nodkey broker config-migrate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", defaultBrokerConfig, "the broker config")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stdout, configMigrateUsage)
			return exitOK
		}
		return parseErrorCode(stderr, "broker config-migrate", err)
	}
	if fs.NArg() != 0 {
		return usageFail(stderr, "broker config-migrate", "give the config with --config FILE; it takes no other argument")
	}
	// ${CREDENTIALS_DIRECTORY} stands for the directory of the unit, as in
	// config-diff. No file in it is read, and the output keeps the text of
	// the old file.
	if os.Getenv("CREDENTIALS_DIRECTORY") == "" {
		if err := os.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/"+doctor.Unit); err != nil {
			_, _ = fmt.Fprintf(stderr, "nodkey broker config-migrate: cannot set CREDENTIALS_DIRECTORY: %s\n", err)
			return exitFailure
		}
	}
	out, err := config.Migrate(*path)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "nodkey broker config-migrate: %s; fix the config, and check it with "+
			"nodkey broker check --config %q (docs/setup.md section 7)\n", claim.Line(err.Error(), checkLineMax), *path)
		return exitFailure
	}
	_, _ = stdout.Write(out)
	return exitOK
}

// logConfigWarnings logs the warnings of cfg (config.Broker.Warnings), at
// the start and at each reload: each section in the old form, which is
// deprecated, and each [access.*] block that no section lists.
func logConfigWarnings(log *slog.Logger, cfg *config.Broker) {
	for _, w := range cfg.Warnings() {
		log.Warn("nodkey broker: warning: " + w)
	}
}
