package main

import (
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"
)

// passwordPromptExitCode maps an interrupt signal to the conventional shell
// exit code, so callers can still tell how the command ended.
func passwordPromptExitCode(sig os.Signal) int {
	if sig == syscall.SIGTERM {
		return 143
	}
	return 130
}

type passwordReadResult struct {
	password []byte
	err      error
}

// readHiddenPassword reads a password without echo and restores the terminal
// state before exiting if SIGINT or SIGTERM interrupts the prompt. An SIGINT
// inherited as ignored stays ignored.
func readHiddenPassword(fd int, readPass func() ([]byte, error)) ([]byte, error) {
	state, err := term.GetState(fd)
	if err != nil {
		return readPass()
	}

	signals := make(chan os.Signal, 2)
	watched := false
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		if !signal.Ignored(sig) {
			signal.Notify(signals, sig)
			watched = true
		}
	}
	if !watched {
		return readPass()
	}

	result := make(chan passwordReadResult, 1)
	go func() {
		password, err := readPass()
		result <- passwordReadResult{password: password, err: err}
	}()

	select {
	case sig := <-signals:
		_ = term.Restore(fd, state)
		signal.Stop(signals)
		os.Exit(passwordPromptExitCode(sig))
	case res := <-result:
		_ = term.Restore(fd, state)
		signal.Stop(signals)
		// A signal delivered just before Stop is still buffered. It was caught
		// while the prompt was active, so it must end the command before the
		// caller has a chance to print a hash or write a config file.
		select {
		case sig := <-signals:
			os.Exit(passwordPromptExitCode(sig))
		default:
		}
		return res.password, res.err
	}
	return nil, nil
}
