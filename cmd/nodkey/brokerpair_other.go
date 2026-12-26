//go:build !linux

package main

import (
	"context"
	"net"
	"os"

	"github.com/code6x/nodkey/internal/transport"
)

func (b *brokerParts) startPairSocket(context.Context, *transport.Server) {}

func dialPairSocket(string, uint32) (net.Conn, error) { return nil, errReloadLinux }

func copyOwner(*os.File, os.FileInfo) error { return errReloadLinux }
