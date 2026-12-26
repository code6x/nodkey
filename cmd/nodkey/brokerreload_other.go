//go:build !linux

package main

import (
	"errors"
	"os"
)

// noFollow is 0 here: the broker runs only on Linux.
const noFollow = 0

var errReloadLinux = errors.New("nodkey broker reload works only on Linux, where the broker runs")

func readReloadStatus(string) (reloadStatus, uint32, error) {
	return reloadStatus{}, 0, errReloadLinux
}

func statusRuns(reloadStatus, uint32) bool { return false }

func signalBroker(reloadStatus, uint32, brokerSignal) error { return errReloadLinux }

// notifyRevokeAll does nothing here: the broker runs only on Linux.
func notifyRevokeAll(chan<- os.Signal) {}

func ownStart() uint64 { return 0 }
