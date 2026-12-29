//go:build !linux && !darwin

package main

import (
	"errors"
	"os"
)

var errNoConsole = errors.New("sealtap cannot hide the input of a terminal on this system")

type console struct{}

func openConsole(*os.File, func(int)) (*console, error) { return nil, errNoConsole }

func (*console) close() {}

func (*console) ask(string, bool) ([]byte, error) { return nil, errNoConsole }
