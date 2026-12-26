//go:build !linux

package main

import (
	"errors"
	"os"

	"github.com/code6x/nodkey/internal/setup"
)

var errNotLinux = errors.New("the broker runs on Linux only")

func runAs(setup.User, string, []string, string, []string) ([]byte, error) { return nil, errNotLinux }

type console struct{}

func openConsole(*os.File, func(int)) (*console, error) { return nil, errNotLinux }

func (*console) close() {}

func (*console) ask(string, bool) ([]byte, error) { return nil, errNotLinux }
