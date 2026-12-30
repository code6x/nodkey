//go:build !linux && !darwin

package client

import (
	"errors"
	"io/fs"
	"net"
	"os"
)

// peerCredentials refuses every connection here: sealtap runs on
// Linux and macOS only (DESIGN.md section 22), and sealtap ssh-agent checks
// the user of each connection.
func peerCredentials(*net.UnixConn) (peer, error) {
	return peer{}, errors.New("client: the user of a connection cannot be checked on this system")
}

// ownerOf cannot tell the owner of a file here, so every check of an
// owner fails.
func ownerOf(fs.FileInfo) (uint32, bool) { return 0, false }

// lockFile cannot lock a file here, so the agent does not start.
func lockFile(*os.File) error {
	return errors.New("client: the socket cannot be locked on this system")
}

// hungUp cannot look at a connection here, so no request gets a signature.
func hungUp(uintptr) (bool, error) {
	return false, errors.New("client: a hang-up cannot be seen on this system")
}

// processRuns cannot tell here; peerCredentials gives no pidfd anyway.
func processRuns(*os.File) bool { return false }

const procSource = "/proc"

const maxSocketPath = 107

// DefaultSocketText is the default socket, for the texts of sealtap.
const DefaultSocketText = xdgSocketText

const homeSocketDir = ""

// hasOldSocket is false: the agent serves no connection here.
const hasOldSocket = false

// oldSocketNote is for the help of --socket.
const oldSocketNote = ""

// realContext reads nothing here: there is no /proc.
func realContext() contextReader { return procFS{root: procDir} }

// refusedAgain is 0: a socket that refuses a connection here has no program
// that serves it.
const refusedAgain = 0

// socketNote is for the help of --socket.
const socketNote = ""
