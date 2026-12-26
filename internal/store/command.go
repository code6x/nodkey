package store

import (
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/code6x/nodkey/internal/config"
)

// stepCommand names the one step of a command store in errors. The program
// and its arguments are in the config; an error does not repeat them.
const stepCommand = "the program of the store"

// commandStore gets a value from the stdout of a program of the owner's
// choice.
type commandStore struct {
	run      runner
	args     []string // with config.IDArg once
	tokenEnv string   // the variable of the token, or ""
	slots    chan struct{}
	closed   atomic.Bool

	mu    sync.Mutex
	token Value // the content of the token file
}

// newCommand returns the store of a [store.*] section of type "command".
// It reads the token file, if there is one.
func newCommand(cfg config.Store, r runner, d deps) (*commandStore, error) {
	r.check = toolHint
	s := &commandStore{run: r, args: cfg.Args, tokenEnv: cfg.TokenEnv, slots: make(chan struct{}, toolParallel)}
	if n := countID(cfg.Args); n != 1 {
		return nil, fmt.Errorf("store %q: args: must have the argument %q exactly once", cfg.Name, config.IDArg)
	}
	if (cfg.TokenFile == "") != (cfg.TokenEnv == "") || (cfg.TokenEnv != "" && !config.ValidTokenEnv(cfg.TokenEnv)) {
		return nil, fmt.Errorf("store %q: token_file and token_env go together, and token_env must be the name of "+
			"a variable for a token", cfg.Name)
	}
	if cfg.TokenFile == "" {
		return s, nil
	}
	data, err := d.readPrivateFile(cfg.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("store %q: token_file: %w", cfg.Name, err) // the error names the path, never the content
	}
	defer clear(data)
	token, ok := parseKey(data, maxTokenLen)
	if !ok {
		return nil, fmt.Errorf("store %q: token_file %s: it must hold one token, 1 to %d printable ASCII characters "+
			"with no space (the content is not shown here)", cfg.Name, cfg.TokenFile, maxTokenLen)
	}
	s.token = token
	return s, nil
}

func countID(args []string) int {
	n := 0
	for _, a := range args {
		if a == config.IDArg {
			n++
		}
	}
	return n
}

// Start does nothing: the program runs only for a fetch.
func (s *commandStore) Start(context.Context) error {
	if s.closed.Load() {
		return stepError(s.run.store, "start", ErrClosed)
	}
	return nil
}

// Fetch runs the program with its arguments, id in place of config.IDArg,
// and returns what it wrote to stdout, without one line break at the end.
// The program gets HOME, and the token in its variable, and nothing else:
// no PATH.
func (s *commandStore) Fetch(ctx context.Context, id string) (Value, error) {
	if !config.ValidCommandID(id) {
		return Value{}, stepError(s.run.store, stepCommand, errCommandID)
	}
	if err := acquire(ctx, s.slots); err != nil {
		return Value{}, stepError(s.run.store, stepCommand, err)
	}
	defer func() { <-s.slots }()
	env, err := s.env()
	if err != nil {
		return Value{}, stepError(s.run.store, stepCommand, err)
	}
	args := make([]string, len(s.args))
	for i, a := range s.args {
		if args[i] = a; a == config.IDArg {
			args[i] = id
		}
	}
	out, err := s.run.run(ctx, stepCommand, args, env)
	if err != nil {
		return Value{}, err
	}
	v, err := keepValue(trimLine(out), nil)
	if err != nil {
		clear(out)
		return Value{}, stepError(s.run.store, stepCommand, err)
	}
	return v, nil
}

// errCommandID is the error of an id that the config would refuse.
var errCommandID = fmt.Errorf("%w; it has a character that is not allowed", ErrNoValue)

// trimLine cuts one line break, "\n" or "\r\n", from the end of b: most
// programs end their output with one. The bytes that it cuts are no
// secret.
func trimLine(b []byte) []byte {
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
		if n > 1 && b[n-2] == '\r' {
			b = b[:n-2]
		}
	}
	return b
}

// env returns the variable with the token, if there is one. The string is
// a copy that cannot be cleared; so is the copy that os/exec makes for the
// system call.
func (s *commandStore) env() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.closed.Load():
		return nil, ErrClosed
	case s.tokenEnv == "":
		return nil, nil
	}
	return []string{s.tokenEnv + "=" + string(s.token.Bytes())}, nil
}

// Close clears the token.
func (s *commandStore) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token.Clear()
	s.closed.Store(true)
}

// String names the store, without its token.
func (s *commandStore) String() string { return fmt.Sprintf("command store %q", s.run.store) }

// GoString names the store, without its token.
func (s *commandStore) GoString() string { return s.String() }

// Format writes String for every verb.
func (s *commandStore) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }
