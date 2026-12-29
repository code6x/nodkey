//go:build !linux

package main

import (
	"errors"

	"github.com/code6x/nodkey/internal/setup"
)

var errNotLinux = errors.New("the broker runs on Linux only")

func runAs(setup.User, string, []string, string, []string) ([]byte, error) { return nil, errNotLinux }
