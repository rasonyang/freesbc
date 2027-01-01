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

// ttyHungUpOrNotControlling reports whether fd has hung up or is not an active
// controlling terminal, distinguishing a real terminal hangup EIO from an EIO
// caused by reading in a background process group while SIGTTIN is ignored.
func ttyHungUpOrNotControlling(fd int) bool {
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if _, err := unix.Poll(pfd, 0); err != nil {
		if !errors.Is(err, syscall.EINTR) {
			return true
		}
	} else if pfd[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
		return true
	}
	fg, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	return err != nil || fg <= 0
}

// restoreTerminalIfNeeded restores orig on fd unless another foreground
// process group now owns the terminal and has already modified termios away
// from the exact noEcho state this prompt set (for example bash readline's
// non-canonical no-echo mode). Shells such as dash that leave the terminal in
// noEcho after Ctrl-Z still get orig restored.
func restoreTerminalIfNeeded(fd int, orig *unix.Termios, noEcho unix.Termios) {
	if inBackgroundPgrp(fd) {
		cur, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
		if err != nil || *cur != noEcho {
			return
		}
	}
	_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, orig)
}

func makeNoEchoTermios(base unix.Termios) unix.Termios {
	noEcho := base
	noEcho.Lflag &^= unix.ECHO
	noEcho.Lflag |= unix.ICANON | unix.ISIG
	noEcho.Iflag |= unix.ICRNL
	return noEcho
}

func terminateWithSignal(sig os.Signal) {
	signal.Reset(sig)
	if s, ok := sig.(syscall.Signal); ok {
		_ = syscall.Kill(os.Getpid(), s)
	}
	time.Sleep(200 * time.Millisecond)
	os.Exit(1)
}

func readPasswordLineFromFD(fd int, stop <-chan struct{}, reapplyNoEcho chan<- chan struct{}) ([]byte, error) {
	notifyForeground := func() bool {
		ack := make(chan struct{})
		select {
		case <-stop:
			return false
		case reapplyNoEcho <- ack:
			select {
			case <-stop:
				return false
			case <-ack:
				return true
			}
		}
	}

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
		if errors.Is(err, syscall.EIO) && !ttyHungUpOrNotControlling(fd) {
			if !inBackgroundPgrp(fd) {
				// Stale background EIO: fg moved our process group back to the
				// foreground between unix.Read returning EIO and now. Ensure
				// echo is off before reading again (fg on an already-running
				// backgrounded job does not send a second SIGCONT).
				if !notifyForeground() {
					return nil, err
				}
				continue
			}
			// Woken in a background process group (e.g. kill %1 or bg after
			// Ctrl-Z): give a pending termination signal time to reach the main
			// goroutine before stopping the whole job process group.
			select {
			case <-stop:
				return nil, err
			case <-time.After(50 * time.Millisecond):
			}
			select {
			case <-stop:
				return nil, err
			default:
			}
			if ttyHungUpOrNotControlling(fd) {
				return ret, err
			}
			if !inBackgroundPgrp(fd) {
				if !notifyForeground() {
					return nil, err
				}
				continue
			}
			// Stop the entire job process group (0), just as default SIGTTIN
			// stops the whole process group, so parent script subshells in the
			// job also stop and `fg` sees a stopped job.
			_ = syscall.Kill(0, syscall.SIGSTOP)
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
	contSignals := make(chan os.Signal, 1)
	signal.Notify(contSignals, syscall.SIGCONT)

	// Disable echo synchronously on this goroutine after signal.Notify and
	// before starting the reader goroutine, so no concurrent goroutine ever
	// touches termios and a signal at any moment leaves echo on.
	noEcho := makeNoEchoTermios(*orig)
	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, &noEcho); err != nil {
		signal.Stop(signals)
		signal.Stop(contSignals)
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

	applyForegroundNoEcho := func() {
		if !inBackgroundPgrp(fd) {
			if cur, gerr := unix.IoctlGetTermios(fd, ioctlReadTermios); gerr == nil {
				noEcho = makeNoEchoTermios(*cur)
				_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, &noEcho)
			}
		}
	}

	stopRead := make(chan struct{})
	var fgPoll *time.Ticker
	var fgPollC <-chan time.Time
	fgPollLeft := 0
	stopFgPoll := func() {
		if fgPoll != nil {
			fgPoll.Stop()
			fgPoll = nil
			fgPollC = nil
			fgPollLeft = 0
		}
	}

	dieOnSignal := func(sig os.Signal) {
		stopFgPoll()
		close(stopRead)
		restoreTerminalIfNeeded(fd, orig, noEcho)
		signal.Stop(signals)
		signal.Stop(contSignals)
		terminateWithSignal(sig)
	}

	select {
	case sig := <-signals:
		dieOnSignal(sig)
	default:
	}

	reapplyNoEcho := make(chan chan struct{})
	result := make(chan passwordReadResult, 1)
	go func() {
		password, rerr := readPasswordLineFromFD(fd, stopRead, reapplyNoEcho)
		result <- passwordReadResult{password: password, err: rerr}
	}()

	for {
		select {
		case sig := <-signals:
			dieOnSignal(sig)
			return nil, nil
		case ack := <-reapplyNoEcho:
			stopFgPoll()
			applyForegroundNoEcho()
			close(ack)
		case <-contSignals:
			select {
			case sig := <-signals:
				dieOnSignal(sig)
				return nil, nil
			default:
			}
			// Shells such as bash restore cooked echo mode before resuming a
			// stopped job with fg; re-apply noEcho when in the foreground. If
			// woken in the background (e.g. `bg` followed immediately by `fg`,
			// where `fg` does not send a second SIGCONT to an already-running
			// job), watch briefly for a foreground handoff.
			if !inBackgroundPgrp(fd) {
				stopFgPoll()
				applyForegroundNoEcho()
			} else if fgPoll == nil {
				fgPoll = time.NewTicker(time.Millisecond)
				fgPollC = fgPoll.C
				fgPollLeft = 100
			} else {
				fgPollLeft = 100
			}
		case <-fgPollC:
			if !inBackgroundPgrp(fd) {
				stopFgPoll()
				applyForegroundNoEcho()
			} else if fgPollLeft--; fgPollLeft <= 0 {
				stopFgPoll()
			}
		case res := <-result:
			stopFgPoll()
			restoreTerminalIfNeeded(fd, orig, noEcho)
			signal.Stop(signals)
			signal.Stop(contSignals)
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
}
