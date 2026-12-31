//go:build !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris && !zos

package main

import "golang.org/x/term"

func readHiddenPassword(fd int) ([]byte, error) {
	return term.ReadPassword(fd)
}
