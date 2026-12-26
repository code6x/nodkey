package client

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/code6x/nodkey/internal/api"
)

// secretFiles are the files in memory for the --secret-file options of one
// nodkey run, by the name of the variable (DESIGN.md section 5, "Secrets as
// files"). A file has no name in any directory: it is there only while a
// process holds it open.
type secretFiles map[string]*memFile

// newSecretFiles makes one empty file in memory for each secret of refs
// with the kind api.KindFile. nodkey run calls it before it asks the
// broker, so a system that cannot make such a file never costs a tap.
// There is no other place for the value: on an error, the command does not
// run.
func newSecretFiles(refs []api.SecretRef) (secretFiles, error) {
	files := make(secretFiles)
	for _, r := range refs {
		if r.Kind != api.KindFile {
			continue
		}
		f, err := newMemFile()
		if err != nil {
			files.close()
			return nil, fmt.Errorf("--secret-file %s=...: cannot make a private file in memory: %w; "+
				"nodkey never writes a secret to the disk; --secret-file needs Linux with /proc, "+
				"see docs/setup.md, section 11", r.Var, err)
		}
		files[r.Var] = f
	}
	return files, nil
}

// fill writes each value of ans that belongs in a file into its file, and
// makes the file read-only for good. It returns the answer for the
// environment: the path of the file in place of such a value. The values
// of the other secrets are not copied. commandEnv has checked ans.
func (fs secretFiles) fill(ans *api.SecretsAnswer) (*api.SecretsAnswer, error) {
	out := &api.SecretsAnswer{Secrets: slices.Clone(ans.Secrets)}
	for i, s := range out.Secrets {
		f, ok := fs[s.Var]
		if !ok {
			continue
		}
		if err := f.fill(s.Value); err != nil {
			return nil, fmt.Errorf("--secret-file %s=...: cannot write the private file in memory: %w; "+
				"the command does not run; free some memory and try again", s.Var, err)
		}
		out.Secrets[i].Value = []byte(f.path)
	}
	return out, nil
}

// inherit lets the command that starts next have the files. Until then,
// each file closes on execve.
func (fs secretFiles) inherit() error {
	for _, f := range fs {
		if err := f.inherit(); err != nil {
			return fmt.Errorf("cannot pass the private file in memory to the command: %w; "+
				"the command does not run; try again", err)
		}
	}
	return nil
}

// close closes nodkey's side of the files. When the command has ended too,
// the kernel frees them.
func (fs secretFiles) close() {
	for _, f := range fs {
		f.close()
	}
}

// maskValues returns a copy of each value of ans, to mask in the output. A
// tool often prints a file without its last line break, so the value of a
// file is masked without it too.
func (fs secretFiles) maskValues(ans *api.SecretsAnswer) [][]byte {
	values := make([][]byte, 0, len(ans.Secrets))
	for _, s := range ans.Secrets {
		values = append(values, bytes.Clone(s.Value))
		if _, ok := fs[s.Var]; !ok {
			continue
		}
		if short := bytes.TrimRight(s.Value, "\r\n"); len(short) > 0 && len(short) < len(s.Value) {
			values = append(values, bytes.Clone(short))
		}
	}
	return values
}
