//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || zos

package main

import (
	"errors"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

type passwordReadResult struct {
	password []byte
	err      error
}

// inBackgroundPgrp reports whether fd is a controlling terminal whose
// foreground process group differs from ours (for example after Ctrl-Z).
func inBackgroundPgrp(fd int) bool {
	fg, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	return err == nil && fg > 0 && fg != unix.Getpgrp()
}

// restoreTerminalIfNeeded restores orig on fd unless another foreground
// process group now owns the terminal and already has echo enabled.
func restoreTerminalIfNeeded(fd int, orig *unix.Termios) {
	if inBackgroundPgrp(fd) {
		if cur, err := unix.IoctlGetTermios(fd, ioctlReadTermios); err == nil {
			if (orig.Lflag&unix.ECHO) == 0 || (cur.Lflag&unix.ECHO) != 0 {
				return
			}
		}
	}
	_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, orig)
}

func terminateWithSignal(sig os.Signal) {
	signal.Reset(sig)
	if s, ok := sig.(syscall.Signal); ok {
		_ = syscall.Kill(os.Getpid(), s)
	}
	time.Sleep(200 * time.Millisecond)
	os.Exit(1)
}

func readPasswordLineFromFD(fd int, stop <-chan struct{}) ([]byte, error) {
	var buf [1]byte
	var ret []byte
	for {
		n, err := unix.Read(fd, buf[:])
		if n > 0 {
			switch buf[0] {
			case '\b':
				if len(ret) > 0 {
					ret = ret[:len(ret)-1]
				}
			case '\n':
				return ret, nil
			case '\r':
			default:
				ret = append(ret, buf[0])
			}
			continue
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.EIO) && inBackgroundPgrp(fd) {
			// Woken in a background process group (e.g. kill %1 after Ctrl-Z):
			// wait briefly for the pending termination signal on the main
			// goroutine before re-stopping if resumed via bg alone.
			select {
			case <-stop:
				return nil, err
			case <-time.After(100 * time.Millisecond):
			}
			if inBackgroundPgrp(fd) {
				_ = syscall.Kill(os.Getpid(), syscall.SIGSTOP)
			}
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(ret) > 0 {
				return ret, nil
			}
			return ret, err
		}
		if len(ret) > 0 {
			return ret, nil
		}
		return nil, io.EOF
	}
}

// readHiddenPassword reads a password without echo and restores the terminal
// state before re-raising SIGINT, SIGTERM, SIGQUIT or SIGHUP with its default
// action. Any of those signals inherited as ignored stays ignored.
func readHiddenPassword(fd int) ([]byte, error) {
	orig, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		return term.ReadPassword(fd)
	}

	promptSignals := []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT, syscall.SIGHUP}
	signals := make(chan os.Signal, len(promptSignals))
	for _, sig := range promptSignals {
		if !signal.Ignored(sig) {
			signal.Notify(signals, sig)
		}
	}

	// Disable echo synchronously on this goroutine after signal.Notify and
	// before starting the reader goroutine, so no concurrent goroutine ever
	// touches termios and a signal at any moment leaves echo on.
	noEcho := *orig
	noEcho.Lflag &^= unix.ECHO
	noEcho.Lflag |= unix.ICANON | unix.ISIG
	noEcho.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, &noEcho); err != nil {
		signal.Stop(signals)
		return nil, err
	}

	// Ignore SIGTTIN and SIGTTOU while the prompt is active so a suspended
	// prompt moved to the background by Ctrl-Z does not stop again when
	// woken by SIGTERM+SIGCONT (kill %1).
	ttinWasIgnored := signal.Ignored(syscall.SIGTTIN)
	ttouWasIgnored := signal.Ignored(syscall.SIGTTOU)
	signal.Ignore(syscall.SIGTTIN, syscall.SIGTTOU)
	restoreJobSignals := func() {
		if !ttinWasIgnored {
			signal.Reset(syscall.SIGTTIN)
		}
		if !ttouWasIgnored {
			signal.Reset(syscall.SIGTTOU)
		}
	}

	stopRead := make(chan struct{})
	dieOnSignal := func(sig os.Signal) {
		close(stopRead)
		restoreTerminalIfNeeded(fd, orig)
		signal.Stop(signals)
		terminateWithSignal(sig)
	}

	select {
	case sig := <-signals:
		dieOnSignal(sig)
	default:
	}

	result := make(chan passwordReadResult, 1)
	go func() {
		password, rerr := readPasswordLineFromFD(fd, stopRead)
		result <- passwordReadResult{password: password, err: rerr}
	}()

	select {
	case sig := <-signals:
		dieOnSignal(sig)
		return nil, nil
	case res := <-result:
		restoreTerminalIfNeeded(fd, orig)
		signal.Stop(signals)
		// A signal delivered just before Stop is still buffered. It was caught
		// while the prompt was active, so it must end the command before the
		// caller has a chance to print a hash or write a config file.
		select {
		case sig := <-signals:
			terminateWithSignal(sig)
		default:
		}
		restoreJobSignals()
		return res.password, res.err
	}
}
