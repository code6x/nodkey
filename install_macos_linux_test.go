package sealtap

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The tests of install.sh on macOS. They run on Linux too, with fakes of the
// programs that differ on macOS: stat of BSD, ls with -e, and shasum.
// scripts/release-check/macos-install.sh is the test for a real macOS, with its
// own programs.

// fakeMacStat takes only the form of BSD: stat -f '%u %Mp%Lp' FILE.
const fakeMacStat = `#!/bin/sh
[ "$#" = 3 ] && [ "$1" = -f ] && [ "$2" = '%u %Mp%Lp' ] || { echo "stat: illegal option" >&2; exit 1; }
PATH=/usr/bin:/bin
set -- "$3" $(stat -c '%u %a' "$3") || exit 1
printf '%s %04d\n' "$2" "$3"
`

// fakeMacLs takes only ls -lde FILE, and prints the lines of the file
// $FAKE_LOGS/acl after the line of $FAKE_ACL_PATH.
const fakeMacLs = `#!/bin/sh
[ "$#" = 2 ] && [ "$1" = -lde ] || { echo "ls: illegal option" >&2; exit 1; }
PATH=/usr/bin:/bin
[ "$2" != "${FAKE_LS_FAILS:-}" ] || exit 1
ls -ld "$2"
if [ "$2" = "${FAKE_ACL_PATH:-}" ]; then
	printf '%s\n' "$FAKE_ACL"
fi
`

// fakeShasum takes only shasum -b -a 256.
const fakeShasum = `#!/bin/sh
[ "$*" = "-b -a 256" ] || { echo "shasum: bad arguments" >&2; exit 1; }
PATH=/usr/bin:/bin
exec sha256sum
`

// fakeMount prints one volume, at $FAKE_MOUNT_DIR with the options
// $FAKE_MOUNT, and another one.
const fakeMount = `#!/bin/sh
echo "/dev/disk1s1 on /other volume (apfs, local, noowners)"
echo "/dev/disk3s5 on ${FAKE_MOUNT_DIR:-/} (${FAKE_MOUNT:-apfs, sealed, local, journaled})"
`

// fakeDf says that each path is on this volume.
const fakeDf = `#!/bin/sh
[ "$#" = 2 ] && [ "$1" = -P ] || exit 1
echo "Filesystem 512-blocks Used Available Capacity Mounted on"
echo "${FAKE_DEV:-/dev/disk3s5} 1 1 1 1% /"
`

// newMacInstaller is newInstaller for a Mac with the CPU machine.
func newMacInstaller(t *testing.T, machine string) *installer {
	t.Helper()
	in := newInstaller(t)
	in.platform = "darwin"
	in.env = append(in.env, "FAKE_UNAME_S=Darwin", "FAKE_UNAME_M="+machine)
	for name, text := range map[string]string{
		"stat": fakeMacStat, "ls": fakeMacLs, "shasum": fakeShasum, "mount": fakeMount, "df": fakeDf,
		// Not on every macOS.
		"sha256sum": "#!/bin/sh\necho 'sha256sum: not found' >&2\nexit 127\n",
	} {
		writeFile(t, filepath.Join(in.fakes, name), []byte(text), 0o700)
	}
	return in
}

// macURLs are the URLs of the files of release 0.17.0 for macOS: SHA256SUMS
// comes first.
func macURLs(arch string) []string {
	base := "https://" + releasePath + "0.17.0/"
	return []string{latestURL, base + "SHA256SUMS", base + "sealtap_0.17.0_darwin_" + arch + ".tar.gz", base + "sealtap_0.17.0.sigstore.json"}
}

// TestInstallOnMac installs a release on both CPUs, with the same checks as
// on Linux, and says what to restart there.
func TestInstallOnMac(t *testing.T) {
	for machine, arch := range map[string]string{"arm64": "arm64", "x86_64": "amd64"} {
		t.Run(arch, func(t *testing.T) {
			in := newMacInstaller(t, machine)
			in.latest("v0.17.0")
			in.release("0.17.0", says("sealtap 0.17.0"))
			in.env = append(in.env, "FAKE_ACL_PATH="+in.dir, "FAKE_ACL= 0: group:everyone deny delete",
				"FAKE_MOUNT_DIR=/Volumes/disk (old)")
			r := in.run("--gh", in.gh)
			if r.code != 0 {
				t.Fatalf("exit code %d\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
			}
			if got := readFile(t, filepath.Join(in.bin, "sealtap")); !bytes.Equal(got, fakeSealtap(arch, "sealtap 0.17.0")) {
				t.Errorf("installed another file: %s", got)
			}
			if got, want := in.urls(), macURLs(arch); !slices.Equal(got, want) {
				t.Errorf("curl got %q, want %q", got, want)
			}
			if !in.ghChecked() {
				t.Error("gh attestation verify did not run")
			}
			if !strings.Contains(r.stdout, "Restart each sealtap ssh-agent") || strings.Contains(r.stdout, "systemctl") {
				t.Errorf("stdout does not say what to restart on a Mac:\n%s", r.stdout)
			}
			in.checkTmpGone()
		})
	}
}

// TestInstallOnMacNextToNodkey: nodkey had no release for macOS, and sealtap
// setup move runs on Linux only. So the script says nothing about a file with
// the name nodkey, and does not change or run it.
func TestInstallOnMacNextToNodkey(t *testing.T) {
	in := newMacInstaller(t, "arm64")
	in.latest("v0.17.0")
	in.release("0.17.0", says("sealtap 0.17.0"))
	old := "#!/bin/sh\necho ran >>\"$FAKE_LOGS/nodkey\"\n"
	writeFile(t, filepath.Join(in.bin, "nodkey"), []byte(old), 0o755)
	r := in.run("--gh", in.gh)
	if r.code != 0 || strings.Contains(r.stdout+r.stderr, "nodkey") || !strings.Contains(r.stdout, "Restart each sealtap ssh-agent") {
		t.Errorf("exit code %d\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
	}
	if got := readFile(t, filepath.Join(in.bin, "nodkey")); string(got) != old || len(in.log("nodkey")) != 0 {
		t.Errorf("the script changed or ran nodkey: %q", got)
	}
}

// TestInstallOnMacDenies: a release with no file for macOS ends the script
// before it downloads anything else, and what the mode does not show on macOS
// is refused.
func TestInstallOnMacDenies(t *testing.T) {
	const noFile = "sealtap 0.17.0 has no file for macOS on arm64; use a newer release"
	env := func(line string) func(in *installer) {
		return func(in *installer) { in.env = append(in.env, line) }
	}
	const acl = "has an access control list (ACL) that gives someone access; see it with ls -lde, and remove it with chmod -N"
	entry := func(lines ...string) func(in *installer) {
		return func(in *installer) {
			in.env = append(in.env, "FAKE_ACL_PATH="+in.bin, "FAKE_ACL="+strings.Join(lines, "\n"))
		}
	}
	for _, tt := range []struct {
		name  string
		setup func(in *installer)
		args  []string
		want  string
		urls  []string
	}{
		{"a release without files for macOS", func(in *installer) {
			in.platform = "linux"
			in.release("0.17.0", says("sealtap 0.17.0"))
		}, nil, noFile, macURLs("")[:2]},
		{"0.16.0, the last release without files for macOS", func(in *installer) {
			in.platform = "linux"
			in.release("0.16.0", says("sealtap 0.16.0"))
		}, []string{"--version", "0.16.0"}, "sealtap 0.16.0 has no file for macOS on arm64; use a newer release", []string{"https://" + releasePath + "0.16.0/SHA256SUMS"}},
		{"a version from before the name sealtap", func(*installer) {}, []string{"--version", "0.15.1"},
			"there is no sealtap 0.15.1: before 0.16.0, sealtap was nodkey, which had no release for macOS; leave out --version to install the newest release", nil},
		{"the same, with --notes", func(in *installer) {
			in.platform = "linux"
			in.release("0.17.0", says("sealtap 0.17.0"))
			in.installed(fakeSealtap("installed", "sealtap 0.16.0"))
		}, []string{"--notes"}, noFile, macURLs("")[:2]},
		{"another SHA-256", func(in *installer) {
			in.serve(releasePath+"0.17.0/sealtap_0.17.0_darwin_arm64.tar.gz", []byte("x"))
		}, nil, "is not the one in SHA256SUMS", macURLs("arm64")},
		{"no valid attestation", func(in *installer) { in.env = append(in.env, "FAKE_GH_EXIT=1") }, nil,
			"gh attestation verify failed", macURLs("arm64")},
		{"an entry that allows", entry(" 0: user:guest allow add_file"), nil, acl, nil},
		{"an inherited entry that allows", entry(" 0: group:everyone deny delete", " 1: user:guest inherited allow write"), nil, acl, nil},
		{"a name with deny in it", entry(" 0: group:a deny b allow write"), nil, acl, nil},
		{"another line", entry("something else"), nil, acl, nil},
		{"an entry of another kind", entry(" 0: user:guest audit write"), nil, acl, nil},
		{"an ACL that cannot be read", func(in *installer) { in.env = append(in.env, "FAKE_LS_FAILS="+in.bin) }, nil,
			"cannot read the access control list (ACL) of", nil},
		{"a bin directory that a group can write to", func(in *installer) {
			in.bin = filepath.Join(in.dir, "brew")
			mkdir(in.t, in.bin, 0o775)
		}, nil, "only root or user", nil},
		{"a volume that ignores owners", env("FAKE_MOUNT=apfs, local, noowners"), nil, "is on a volume that ignores the owners of files", nil},
		{"another file system", env("FAKE_MOUNT=msdos, local"), nil, "is not on a volume of the type apfs or hfs", nil},
		{"another file system, at a directory that looks like the options of apfs", func(in *installer) {
			in.env = append(in.env, "FAKE_MOUNT_DIR=/Volumes/x (apfs, y", "FAKE_MOUNT=smbfs, nodev, nosuid")
		}, nil, "is not on a volume of the type apfs or hfs", nil},
		{"a line break in the path", func(in *installer) {
			in.bin = filepath.Join(in.dir, "x (apfs, y)\n 0: a deny b")
			mkdir(in.t, in.bin, 0o700)
		}, nil, "use a directory without one", nil},
		{"a TMPDIR that others can change", func(in *installer) {
			in.tmp = filepath.Join(in.dir, "user-tmp")
			mkdir(in.t, in.tmp, 0o777)
		}, nil, "; set TMPDIR to a directory that only root can write, such as /var/root", nil},
		{"an unknown volume", env("FAKE_DEV=/dev/disk9"), nil, "is not on a volume of the type apfs or hfs", nil},
		{"a file name that only looks like it", func(in *installer) {
			in.serve(releasePath+"0.17.0/SHA256SUMS", []byte(strings.Repeat("0", 64)+"  sealtap_0X17Y0_darwin_arm64.tar.gz\n"))
		}, nil, noFile, macURLs("")[:2]},
		{"a gh that does not run", func(in *installer) { in.env = append(in.env, "FAKE_GH_VERSION_EXIT=1") }, nil,
			"cannot run", macURLs("arm64")},
		{"no bin directory", func(in *installer) { in.binArg = filepath.Join(in.dir, "missing") }, nil,
			"is not a directory; make it as root with mkdir -p", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in := newMacInstaller(t, "arm64")
			in.latest("v0.17.0")
			in.release("0.17.0", says("sealtap 0.17.0"))
			tt.setup(in)
			before := files(t, in.bin)
			in.checkFailed(in.run(append([]string{"--gh", in.gh}, tt.args...)...), 1, tt.want, before)
			if got := in.urls(); !slices.Equal(got, tt.urls) {
				t.Errorf("curl got %q, want %q", got, tt.urls)
			}
		})
	}
}

// TestInstallMacGh: on macOS, the script takes gh out of the zip file for
// this CPU, after it checked its SHA-256.
func TestInstallMacGh(t *testing.T) {
	const name = "gh_2.102.0_macOS_arm64"
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	h := &zip.FileHeader{Name: name + "/bin/gh", Method: zip.Deflate}
	h.SetMode(0o755)
	w, err := z.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(fakeGh)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	for _, good := range []bool{true, false} {
		in := newMacInstaller(t, "arm64")
		in.latest("v0.17.0")
		in.release("0.17.0", says("sealtap 0.17.0"))
		in.serve(ghPath+"2.102.0/"+name+".zip", buf.Bytes())
		if !good { // the SHA-256 of the script is the one of the real gh
			in.checkFailed(in.run(), 1, "the SHA-256 of "+name+".zip is not the one in this script", map[string]string{})
			continue
		}
		pin := regexp.MustCompile(`(?m)^gh_sha256_macos_arm64=[0-9a-f]{64}$`)
		script := pin.ReplaceAllString(string(readFile(t, in.script)), fmt.Sprintf("gh_sha256_macos_arm64=%x", sha256.Sum256(buf.Bytes())))
		in.script = filepath.Join(in.dir, "install-with-fake-gh.sh")
		writeFile(t, in.script, []byte(script), 0o600)
		if r := in.run(); r.code != 0 || !in.ghChecked() {
			t.Errorf("exit code %d, stderr %q; want an install that gh checked", r.code, r.stderr)
		}
		in.checkTmpGone()
	}
}

// TestInstallMacTmpHint: the hint for a temporary directory where no program
// runs names the home of root on macOS.
func TestInstallMacTmpHint(t *testing.T) {
	in := newMacInstaller(t, "arm64")
	in.latest("v0.17.0")
	in.release("0.17.0", func(string) []byte { return failingSealtap })
	in.installed(fakeSealtap("installed", "sealtap 0.16.0"))
	before := files(t, in.bin)
	in.checkFailed(in.run("--gh", in.gh, "--notes"), 1, "set TMPDIR to a directory that only root can write, such as /var/root", before)
}
