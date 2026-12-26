package store

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/code6x/nodkey/internal/config"
)

// toolParallel is the most runs of the program of a sops or a command
// store at the same time for one store, as for bws.
const toolParallel = 4

// stepSOPS names the one step of a sops store in errors.
const stepSOPS = "sops decrypt"

// toolHint is the hint of a failed run of a sops or a command store. It
// never says to run the program by hand: it prints secrets.
const toolHint = "to check the setup, see section 5 of docs/setup.md"

// sopsStore gets values from one file that sops encrypted to an age key.
type sopsStore struct {
	run     runner
	slots   chan struct{} // one place for each run of sops
	closed  atomic.Bool
	file    string
	keyFile string
	// checkFile and checkKeyFile check the two files before each run.
	checkFile, checkKeyFile func(path string) error
}

// newSOPS returns the store of a [store.*] section of type "sops".
func newSOPS(cfg config.Store, r runner, d deps) (*sopsStore, error) {
	r.check = toolHint
	s := &sopsStore{run: r, slots: make(chan struct{}, toolParallel), file: cfg.File, keyFile: cfg.AgeKeyFile,
		checkFile: d.checkConfigFile, checkKeyFile: d.checkPrivateFile}
	if err := s.checkFiles(); err != nil {
		return nil, err
	}
	return s, nil
}

// checkFiles checks the encrypted file and the key file. The errors name
// the paths, never the content.
func (s *sopsStore) checkFiles() error {
	if err := s.checkFile(s.file); err != nil {
		return fmt.Errorf("store %q: file: %w", s.run.store, err)
	}
	if err := s.checkKeyFile(s.keyFile); err != nil {
		return fmt.Errorf("store %q: age_key_file: %w", s.run.store, err)
	}
	return nil
}

// Start does nothing for sops: each fetch reads the file again.
func (s *sopsStore) Start(context.Context) error {
	if s.closed.Load() {
		return stepError(s.run.store, "start", ErrClosed)
	}
	return nil
}

// Fetch runs "sops decrypt --output-type json FILE" with the path of the
// age key in SOPS_AGE_KEY_FILE, and returns the text at key, such as
// "db/password", from the answer. The answer has every value of the file:
// the broker keeps only the one and clears the rest. sops gets no PATH: it
// starts no other program.
//
// The key is not an argument of sops ("--extract"): sops would print a
// whole part of the file, or a number, in a form of its own, and nodkey
// could not tell it from a text.
func (s *sopsStore) Fetch(ctx context.Context, key string) (Value, error) {
	if !config.ValidSOPSKey(key) {
		return Value{}, stepError(s.run.store, stepSOPS, ErrNoKey)
	}
	if err := acquire(ctx, s.slots); err != nil {
		return Value{}, stepError(s.run.store, stepSOPS, err)
	}
	defer func() { <-s.slots }()
	if s.closed.Load() {
		return Value{}, stepError(s.run.store, stepSOPS, ErrClosed)
	}
	if err := s.checkFiles(); err != nil {
		return Value{}, err
	}
	out, err := s.run.run(ctx, stepSOPS, []string{"decrypt", "--output-type", "json", s.file},
		[]string{"SOPS_AGE_KEY_FILE=" + s.keyFile})
	if err != nil {
		return Value{}, err
	}
	defer clear(out)
	v, err := parseSOPS(out, strings.Split(key, "/"))
	if err != nil {
		return Value{}, stepError(s.run.store, stepSOPS, err)
	}
	return v, nil
}

// Close makes Fetch and Start fail. The store holds no secret.
func (s *sopsStore) Close() { s.closed.Store(true) }

// parseSOPS reads the answer of "sops decrypt --output-type json": one
// JSON object. It returns the text at path, a key of the object, then a key
// of the object there, and so on. The other values are skipped. A key that
// is missing is ErrNoKey, and one that holds no text is ErrNotText.
func parseSOPS(data []byte, path []string) (Value, error) {
	var value []byte
	found, isText := false, false
	var member func(path []string) func(r *jsonReader, key string) error
	member = func(path []string) func(r *jsonReader, key string) error {
		return func(r *jsonReader, key string) error {
			switch {
			case key != path[0]:
				return r.skip()
			case len(path) > 1:
				if r.peek() != '{' {
					return r.skip()
				}
				return r.object(member(path[1:]))
			case r.peek() != '"':
				found = true
				return r.skip()
			}
			b, err := r.secret()
			value, found, isText = b, true, true
			return err
		}
	}
	err := readAnswer(data, member(path))
	switch {
	case err != nil:
	case !found:
		err = ErrNoKey
	case !isText:
		err = ErrNotText
	case bytes.ContainsRune(value, utf8.RuneError):
		// sops puts U+FFFD in place of a byte that is not UTF-8: the value
		// is not the one in the file.
		err = ErrNotUTF8
	}
	return keepValue(value, err)
}
