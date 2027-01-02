//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || zos

package main

import (
	"errors"
	"io"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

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

// restoreTerminalIfNeeded restores orig on fd unless we are in a background
// process group where SIGTTOU is active or where another foreground process
// group has already modified termios away from the exact noEcho state this
// prompt set (for example bash readline's non-canonical no-echo mode). Shells
// such as dash that leave the terminal in noEcho after Ctrl-Z still get orig
// restored when dieOnSignal ignores SIGTTOU right before terminating.
func restoreTerminalIfNeeded(fd int, orig *unix.Termios, noEcho unix.Termios) {
	if inBackgroundPgrp(fd) {
		if !signal.Ignored(syscall.SIGTTOU) {
			return
		}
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

func waitBeforeBackgroundRetry(fd int, stop <-chan struct{}, notifyForeground func() bool) bool {
	for i := 0; i < 50; i++ {
		select {
		case <-stop:
			return false
		case <-time.After(time.Millisecond):
		}
		if !inBackgroundPgrp(fd) {
			return notifyForeground()
		}
	}
	select {
	case <-stop:
		return false
	default:
		return true
	}
}

func readPasswordLineFromFD(
	fd int,
	stop <-chan struct{},
	wakeR int,
	contSeq *atomic.Uint64,
	reapplyNoEcho chan<- chan struct{},
) ([]byte, error) {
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
	drainWake := func() {
		if wakeR < 0 {
			return
		}
		var tmp [16]byte
		for {
			if _, err := unix.Read(wakeR, tmp[:]); err != nil {
				return
			}
		}
	}

	const fdSetCap = int(unsafe.Sizeof(unix.FdSet{}.Bits)) * 8
	var buf [1]byte
	var ret []byte
	for {
		select {
		case <-stop:
			return nil, syscall.EINTR
		default:
		}

		if inBackgroundPgrp(fd) {
			if !waitBeforeBackgroundRetry(fd, stop, notifyForeground) {
				return nil, syscall.EINTR
			}
			if inBackgroundPgrp(fd) {
				if signal.Ignored(syscall.SIGTTIN) {
					return ret, syscall.EIO
				}
				seqBefore := contSeq.Load()
				_ = syscall.Kill(0, syscall.SIGTTIN)
				resumed := false
				for i := 0; i < 20; i++ {
					select {
					case <-stop:
						return nil, syscall.EINTR
					default:
					}
					if !inBackgroundPgrp(fd) {
						if !notifyForeground() {
							return nil, syscall.EINTR
						}
						resumed = true
						break
					}
					if contSeq.Load() != seqBefore {
						resumed = true
						break
					}
					time.Sleep(time.Millisecond)
				}
				if !resumed && contSeq.Load() == seqBefore && inBackgroundPgrp(fd) {
					// The kernel discarded SIGTTIN without stopping us because
					// our process group is orphaned.
					return ret, syscall.EIO
				}
				continue
			}
		}

		// Wait in select(2) before calling unix.Read so a prompt suspended with
		// Ctrl-Z is not blocked inside kernel tty read (where Go's SA_RESTART on
		// SIGCONT would otherwise re-trigger SIGTTIN before a pending SIGTERM is
		// handled in userspace).
		if fd >= 0 && fd < fdSetCap && wakeR >= 0 && wakeR < fdSetCap {
			var rfds unix.FdSet
			rfds.Zero()
			rfds.Set(fd)
			rfds.Set(wakeR)
			maxFD := fd
			if wakeR > maxFD {
				maxFD = wakeR
			}
			tv := unix.NsecToTimeval((20 * time.Millisecond).Nanoseconds())
			_, serr := unix.Select(maxFD+1, &rfds, nil, nil, &tv)
			if rfds.IsSet(wakeR) {
				drainWake()
			}
			select {
			case <-stop:
				return nil, syscall.EINTR
			default:
			}
			if serr != nil || !rfds.IsSet(fd) {
				continue
			}
			if inBackgroundPgrp(fd) {
				continue
			}
		}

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
			select {
			case <-stop:
				return nil, err
			default:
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
// action. Any of those signals inherited as ignored stays ignored, and SIGTTIN
// and SIGTTOU keep their caller dispositions across prompts.
func readHiddenPassword(fd int) ([]byte, error) {
	if _, err := unix.IoctlGetTermios(fd, ioctlReadTermios); err != nil {
		return term.ReadPassword(fd)
	}

	promptSignals := []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT, syscall.SIGHUP}
	signals := make(chan os.Signal, len(promptSignals))
	for _, sig := range promptSignals {
		if !signal.Ignored(sig) {
			signal.Notify(signals, sig)
		}
	}
	contSignals := make(chan os.Signal, 4)
	signal.Notify(contSignals, syscall.SIGCONT)

	cleanupSignals := func() {
		signal.Stop(signals)
		signal.Stop(contSignals)
	}
	dieBeforeTermios := func(sig os.Signal) {
		cleanupSignals()
		terminateWithSignal(sig)
	}

	// If the prompt starts in a background process group, do not capture a
	// foreground shell's line-editing termios into orig and do not modify the
	// terminal from the background. Wait briefly for a foreground handoff or
	// termination signal, otherwise trigger default job-control stop (or return
	// EIO if the process group is orphaned or job-control signals are ignored).
	var orig *unix.Termios
	for {
		if !inBackgroundPgrp(fd) {
			cur, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
			if err != nil {
				cleanupSignals()
				return nil, err
			}
			if !inBackgroundPgrp(fd) {
				orig = cur
				break
			}
		}

		for i := 0; i < 50; i++ {
			select {
			case sig := <-signals:
				dieBeforeTermios(sig)
				return nil, nil
			case <-time.After(time.Millisecond):
			}
			if !inBackgroundPgrp(fd) {
				break
			}
		}
		if !inBackgroundPgrp(fd) {
			continue
		}
		select {
		case sig := <-signals:
			dieBeforeTermios(sig)
			return nil, nil
		default:
		}

		var stopSig syscall.Signal
		switch {
		case !signal.Ignored(syscall.SIGTTOU):
			stopSig = syscall.SIGTTOU
		case !signal.Ignored(syscall.SIGTTIN):
			stopSig = syscall.SIGTTIN
		default:
			cleanupSignals()
			return nil, syscall.EIO
		}

		for len(contSignals) > 0 {
			select {
			case <-contSignals:
			default:
			}
		}
		_ = syscall.Kill(0, stopSig)

		resumed := false
		for i := 0; i < 20; i++ {
			select {
			case sig := <-signals:
				dieBeforeTermios(sig)
				return nil, nil
			case <-contSignals:
				resumed = true
			default:
			}
			if resumed || !inBackgroundPgrp(fd) {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if !resumed && inBackgroundPgrp(fd) {
			cleanupSignals()
			return nil, syscall.EIO
		}
	}

	// Disable echo synchronously on this goroutine after signal.Notify and
	// before starting the reader goroutine, so no concurrent goroutine ever
	// touches termios and a signal at any moment leaves echo on.
	noEcho := makeNoEchoTermios(*orig)
	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, &noEcho); err != nil {
		cleanupSignals()
		return nil, err
	}

	wakePipe := [2]int{-1, -1}
	if err := unix.Pipe(wakePipe[:]); err == nil {
		unix.CloseOnExec(wakePipe[0])
		unix.CloseOnExec(wakePipe[1])
		_ = unix.SetNonblock(wakePipe[0], true)
		_ = unix.SetNonblock(wakePipe[1], true)
	}
	pulseWake := func() {
		if wakePipe[1] >= 0 {
			_, _ = unix.Write(wakePipe[1], []byte{1})
		}
	}
	closeWakePipe := func() {
		if wakePipe[0] >= 0 {
			_ = unix.Close(wakePipe[0])
			wakePipe[0] = -1
		}
		if wakePipe[1] >= 0 {
			_ = unix.Close(wakePipe[1])
			wakePipe[1] = -1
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
	var contSeq atomic.Uint64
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
		pulseWake()
		// Ignore SIGTTOU/SIGTTIN only now while the process is terminating so
		// restoring echo for a non-restoring shell (e.g. dash) from a
		// backgrounded job cannot stop the dying process.
		signal.Ignore(syscall.SIGTTIN, syscall.SIGTTOU)
		restoreTerminalIfNeeded(fd, orig, noEcho)
		cleanupSignals()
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
		password, rerr := readPasswordLineFromFD(fd, stopRead, wakePipe[0], &contSeq, reapplyNoEcho)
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
			contSeq.Add(1)
			pulseWake()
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
			closeWakePipe()
			restoreTerminalIfNeeded(fd, orig, noEcho)
			cleanupSignals()
			// A signal delivered just before Stop is still buffered. It was caught
			// while the prompt was active, so it must end the command before the
			// caller has a chance to print a hash or write a config file.
			select {
			case sig := <-signals:
				terminateWithSignal(sig)
			default:
			}
			return res.password, res.err
		}
	}
}
