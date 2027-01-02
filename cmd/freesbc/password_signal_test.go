//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

var (
	ptyBinOnce sync.Once
	ptyBinPath string
	ptyBinDir  string
	ptyBinErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if ptyBinDir != "" {
		_ = os.RemoveAll(ptyBinDir)
	}
	os.Exit(code)
}

func freesbcTestBinary(t *testing.T) string {
	t.Helper()
	ptyBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "freesbc-pty-")
		if err != nil {
			ptyBinErr = err
			return
		}
		ptyBinDir = dir
		out := filepath.Join(dir, "freesbc")
		build := exec.Command("go", "build", "-o", out, ".")
		if b, err := build.CombinedOutput(); err != nil {
			ptyBinErr = fmt.Errorf("go build: %v\n%s", err, b)
			return
		}
		ptyBinPath = out
	})
	if ptyBinErr != nil {
		t.Fatal(ptyBinErr)
	}
	return ptyBinPath
}

// openTestPTY returns a master/slave pseudo-terminal pair with echo enabled,
// like a normal interactive terminal.
func openTestPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		master.Close()
		t.Fatal(err)
	}
	n, err := unix.IoctlGetUint32(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		master.Close()
		t.Fatal(err)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		t.Fatal(err)
	}
	termios, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		master.Close()
		slave.Close()
		t.Fatal(err)
	}
	termios.Lflag |= unix.ECHO
	if err := unix.IoctlSetTermios(int(slave.Fd()), unix.TCSETS, termios); err != nil {
		master.Close()
		slave.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		master.Close()
		slave.Close()
	})
	return master, slave
}

func ptyEchoOn(t *testing.T, slave *os.File) bool {
	t.Helper()
	termios, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return termios.Lflag&unix.ECHO != 0
}

func waitPTYEchoOff(t *testing.T, slave *os.File) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for ptyEchoOn(t, slave) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if ptyEchoOn(t, slave) {
		t.Fatal("terminal echo never turned off at the password prompt")
	}
}

func waitProcessInForeground(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err == nil {
			if r := bytes.LastIndexByte(b, ')'); r >= 0 && len(b) > r+2 {
				var state byte
				var ppid, pgrp, session, ttyNr, tpgid int
				if n, serr := fmt.Sscanf(string(b[r+2:]), "%c %d %d %d %d %d",
					&state, &ppid, &pgrp, &session, &ttyNr, &tpgid); serr == nil && n == 6 && pgrp > 0 && tpgid == pgrp {
					return
				}
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("pid %d never entered the terminal foreground process group", pid)
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitForText(t *testing.T, buf *syncBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if strings.Contains(buf.String(), want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %q; output so far: %q", want, buf.String())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func waitPTYWaitStatus(t *testing.T, cmd *exec.Cmd) syscall.WaitStatus {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if cmd.ProcessState == nil {
			t.Fatalf("wait without process state: %v", err)
		}
		ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if !ok {
			t.Fatalf("unexpected ProcessState.Sys() %T", cmd.ProcessState.Sys())
		}
		return ws
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatal("process did not exit after signal")
	}
	return 0
}

func startPTYProcess(t *testing.T, bin string, args []string) (*exec.Cmd, *os.File, *os.File, *syncBuffer, *syncBuffer) {
	t.Helper()
	master, slave := openTestPTY(t)
	cmd := exec.Command(bin, args...)
	cmd.Stdin = slave
	// Put the child in its own process group so signals do not reach the test binary.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout := &syncBuffer{}
	stderr := &syncBuffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd, master, slave, stdout, stderr
}

// A signal at either prompt must restore terminal echo, end the command with
// the signal's default action (killed by SIGINT, SIGTERM or SIGHUP; non-zero
// quit exit on SIGQUIT), and stop before printing a hash or writing a config.
func TestPasswordPromptsRestoreEchoOnSignal(t *testing.T) {
	bin := freesbcTestBinary(t)
	for _, tc := range []struct {
		name        string
		args        func(t *testing.T) ([]string, string)
		promptsOn   string // "stdout" or "stderr"
		firstPrompt string
		confirm     string
	}{
		{
			name:        "hash-password",
			args:        func(*testing.T) ([]string, string) { return []string{"hash-password"}, "" },
			promptsOn:   "stderr",
			firstPrompt: "Password: ",
			confirm:     "Confirm password: ",
		},
		{
			name: "init",
			args: func(t *testing.T) ([]string, string) {
				path := filepath.Join(t.TempDir(), "freesbc.yaml")
				return []string{
					"init", "-c", path,
					"--switch", "10.77.0.10:5060",
					"--private-ip", "10.77.0.2",
					"--public-bind", "192.0.2.10",
					"--public-ip", "203.0.113.7",
					"--udp-port", "5060",
				}, path
			},
			promptsOn:   "stdout",
			firstPrompt: "admin password (Enter = no admin section): ",
			confirm:     "confirm admin password: ",
		},
	} {
		for _, sig := range []struct {
			name         string
			sig          syscall.Signal
			wantSignaled bool
		}{
			{"SIGINT", syscall.SIGINT, true},
			{"SIGTERM", syscall.SIGTERM, true},
			{"SIGHUP", syscall.SIGHUP, true},
			{"SIGQUIT", syscall.SIGQUIT, false},
		} {
			for _, atConfirm := range []bool{false, true} {
				where := "first-prompt"
				if atConfirm {
					where = "confirm-prompt"
				}
				t.Run(tc.name+"/"+sig.name+"/"+where, func(t *testing.T) {
					args, cfgPath := tc.args(t)
					cmd, master, slave, stdout, stderr := startPTYProcess(t, bin, args)
					prompts := stdout
					if tc.promptsOn == "stderr" {
						prompts = stderr
					}
					waitForText(t, prompts, tc.firstPrompt)
					if atConfirm {
						if _, err := master.Write([]byte("secret-password\n")); err != nil {
							t.Fatal(err)
						}
						waitForText(t, prompts, tc.confirm)
					}
					waitPTYEchoOff(t, slave)
					if err := cmd.Process.Signal(sig.sig); err != nil {
						t.Fatal(err)
					}
					ws := waitPTYWaitStatus(t, cmd)
					if sig.wantSignaled {
						if !ws.Signaled() || ws.Signal() != sig.sig {
							t.Errorf("wait status: signaled=%v signal=%v exit=%d, want killed by %v",
								ws.Signaled(), ws.Signal(), ws.ExitStatus(), sig.sig)
						}
					} else if !ws.Signaled() && ws.ExitStatus() == 0 {
						t.Errorf("SIGQUIT exited 0, want non-zero termination")
					}
					if !ptyEchoOn(t, slave) {
						t.Error("terminal echo is still off after the signal")
					}
					if tc.name == "hash-password" && strings.TrimSpace(stdout.String()) != "" {
						t.Errorf("hash-password wrote to stdout: %q", stdout.String())
					}
					if cfgPath != "" {
						if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
							t.Errorf("init wrote config %s: err=%v", cfgPath, err)
						}
					}
				})
			}
		}
	}
}

// Pressing Ctrl-C at a hidden password prompt inside a bash script must kill
// the child with SIGINT so bash aborts the script instead of running the next
// command.
func TestPasswordPromptCtrlCStopsBashScript(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	bin := freesbcTestBinary(t)

	for _, tc := range []struct {
		name       string
		scriptArgs func(t *testing.T, marker string) ([]string, string)
		wantPrompt string
	}{
		{
			name: "hash-password",
			scriptArgs: func(_ *testing.T, marker string) ([]string, string) {
				return []string{"--norc", "--noprofile", "-c", `"$1" hash-password; touch "$2"`, "bash", bin, marker}, ""
			},
			wantPrompt: "Password: ",
		},
		{
			name: "init",
			scriptArgs: func(t *testing.T, marker string) ([]string, string) {
				cfgPath := filepath.Join(t.TempDir(), "freesbc.yaml")
				script := `"$1" init -c "$3" --switch 10.77.0.10:5060 --private-ip 10.77.0.2 --public-bind 192.0.2.10 --public-ip 203.0.113.7 --udp-port 5060; touch "$2"`
				return []string{"--norc", "--noprofile", "-c", script, "bash", bin, marker, cfgPath}, cfgPath
			},
			wantPrompt: "admin password (Enter = no admin section): ",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master, slave := openTestPTY(t)
			marker := filepath.Join(t.TempDir(), "next-command-ran")
			args, cfgPath := tc.scriptArgs(t, marker)

			cmd := exec.Command(bashPath, args...)
			cmd.Stdin = slave
			cmd.Stdout = slave
			cmd.Stderr = slave
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}

			ptyOut := &syncBuffer{}
			go func() {
				buf := make([]byte, 1024)
				for {
					n, rerr := master.Read(buf)
					if n > 0 {
						_, _ = ptyOut.Write(buf[:n])
					}
					if rerr != nil {
						return
					}
				}
			}()

			waitForText(t, ptyOut, tc.wantPrompt)
			waitPTYEchoOff(t, slave)

			// Write Ctrl-C to the PTY master so the line discipline sends SIGINT.
			if _, err := master.Write([]byte{0x03}); err != nil {
				t.Fatal(err)
			}

			ws := waitPTYWaitStatus(t, cmd)
			if !ws.Signaled() || ws.Signal() != syscall.SIGINT {
				if ws.ExitStatus() == 0 {
					t.Errorf("bash exited 0 after Ctrl-C; output=%q", ptyOut.String())
				}
			}
			if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("bash ran the next command after Ctrl-C (marker exists, err=%v)", err)
			}
			if cfgPath != "" {
				if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("init wrote config %s: err=%v", cfgPath, err)
				}
			}
			if !ptyEchoOn(t, slave) {
				t.Error("terminal echo is off after Ctrl-C")
			}
		})
	}
}

// SIGTERM followed by SIGCONT must end a suspended prompt (both directly and
// after Ctrl-Z + `kill %1` in an interactive job-control shell, where the
// stopped process is in a background process group).
func TestPasswordPromptSuspendedSIGTERMAndSIGCONT(t *testing.T) {
	bin := freesbcTestBinary(t)

	t.Run("direct-stop-term-cont", func(t *testing.T) {
		cmd, _, slave, stdout, stderr := startPTYProcess(t, bin, []string{"hash-password"})
		waitForText(t, stderr, "Password: ")
		waitPTYEchoOff(t, slave)

		if err := cmd.Process.Signal(syscall.SIGSTOP); err != nil {
			t.Fatal(err)
		}
		waitProcessStopped(t, cmd.Process.Pid)

		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Process.Signal(syscall.SIGCONT); err != nil {
			t.Fatal(err)
		}

		ws := waitPTYWaitStatus(t, cmd)
		if !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
			t.Errorf("wait status: signaled=%v signal=%v exit=%d, want killed by SIGTERM",
				ws.Signaled(), ws.Signal(), ws.ExitStatus())
		}
		if !ptyEchoOn(t, slave) {
			t.Error("terminal echo is off after SIGTERM+SIGCONT")
		}
		if strings.TrimSpace(stdout.String()) != "" {
			t.Errorf("hash-password wrote to stdout: %q", stdout.String())
		}
	})

	t.Run("bash-ctrl-z-kill-job", func(t *testing.T) {
		bashPath, err := exec.LookPath("bash")
		if err != nil {
			t.Skip("bash not installed")
		}
		master, slave := openTestPTY(t)
		cmd := exec.Command(bashPath, "--norc", "--noprofile", "-i")
		cmd.Stdin = slave
		cmd.Stdout = slave
		cmd.Stderr = slave
		cmd.Env = append(os.Environ(), "PS1=PROMPT> ")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})

		ptyOut := &syncBuffer{}
		go func() {
			buf := make([]byte, 1024)
			for {
				n, rerr := master.Read(buf)
				if n > 0 {
					_, _ = ptyOut.Write(buf[:n])
				}
				if rerr != nil {
					return
				}
			}
		}()

		waitForText(t, ptyOut, "PROMPT> ")
		if _, err := fmt.Fprintf(master, "%q hash-password\n", bin); err != nil {
			t.Fatal(err)
		}
		waitForText(t, ptyOut, "Password: ")
		waitPTYEchoOff(t, slave)
		childPID := waitDescendantCommandPID(t, cmd.Process.Pid, "freesbc")

		// Suspend with Ctrl-Z so bash moves the job to the background, and wait
		// for bash's new prompt after Ctrl-Z before running kill %1.
		beforeCtrlZ := len(ptyOut.String())
		if _, err := master.Write([]byte{0x1a}); err != nil {
			t.Fatal(err)
		}
		waitProcessStopped(t, childPID)
		waitForTextAfter(t, ptyOut, beforeCtrlZ, "PROMPT> ")

		// kill %1 sends SIGTERM and SIGCONT while the job is in the background.
		// Wait directly on /proc for the child process to die, then nudge bash
		// to reap the zombie before sending exit so bash never races its own
		// async SIGCHLD job-table update.
		beforeKill := len(ptyOut.String())
		if _, err := master.Write([]byte("kill %1\n")); err != nil {
			t.Fatal(err)
		}
		waitForTextAfter(t, ptyOut, beforeKill, "PROMPT> ")
		waitProcessDeadOrZombie(t, childPID)

		reapDeadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(reapDeadline) {
			if _, _, ok := procStateAndComm(childPID); !ok {
				break
			}
			beforeNudge := len(ptyOut.String())
			if _, err := master.Write([]byte("\n")); err != nil {
				t.Fatal(err)
			}
			waitForTextAfter(t, ptyOut, beforeNudge, "PROMPT> ")
		}

		if _, err := master.Write([]byte("exit\n")); err != nil {
			t.Fatal(err)
		}
		waitPTYWaitStatus(t, cmd)
		if !ptyEchoOn(t, slave) {
			t.Error("terminal echo is off after Ctrl-Z and kill %1")
		}
		if strings.Contains(ptyOut.String()[beforeKill:], "$2") {
			t.Errorf("hash-password printed a hash after kill %%1: %q", ptyOut.String()[beforeKill:])
		}
	})
}

// Ending a suspended backgrounded prompt must not overwrite the foreground
// shell's line-editing termios (e.g. bash readline's non-canonical no-echo
// mode), while still restoring echo when the terminal was left in the prompt's
// own noEcho state (e.g. a shell like dash that does not reset termios).
func TestPasswordPromptSuspendedKillPreservesShellTermios(t *testing.T) {
	bin := freesbcTestBinary(t)

	t.Run("bash-readline-termios-preserved", func(t *testing.T) {
		bashPath, err := exec.LookPath("bash")
		if err != nil {
			t.Skip("bash not installed")
		}
		master, slave := openTestPTY(t)
		cmd := exec.Command(bashPath, "--norc", "--noprofile", "-i")
		cmd.Stdin = slave
		cmd.Stdout = slave
		cmd.Stderr = slave
		cmd.Env = append(os.Environ(), "PS1=PROMPT> ", "TERM=xterm")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})

		ptyOut := &syncBuffer{}
		go func() {
			buf := make([]byte, 1024)
			for {
				n, rerr := master.Read(buf)
				if n > 0 {
					_, _ = ptyOut.Write(buf[:n])
				}
				if rerr != nil {
					return
				}
			}
		}()

		waitForText(t, ptyOut, "PROMPT> ")
		if _, err := fmt.Fprintf(master, "%q hash-password\n", bin); err != nil {
			t.Fatal(err)
		}
		waitForText(t, ptyOut, "Password: ")
		waitPTYEchoOff(t, slave)
		childPID := waitDescendantCommandPID(t, cmd.Process.Pid, "freesbc")

		// Suspend with Ctrl-Z and wait until bash readline is back waiting for
		// input (readline disables ICANON and ECHO at its own prompt).
		beforeCtrlZ := len(ptyOut.String())
		if _, err := master.Write([]byte{0x1a}); err != nil {
			t.Fatal(err)
		}
		waitProcessStopped(t, childPID)
		waitForTextAfter(t, ptyOut, beforeCtrlZ, "PROMPT> ")
		deadline := time.Now().Add(5 * time.Second)
		var readlineTermios *unix.Termios
		for time.Now().Before(deadline) {
			cur, gerr := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
			if gerr == nil && (cur.Lflag&unix.ICANON) == 0 {
				readlineTermios = cur
				break
			}
			time.Sleep(time.Millisecond)
		}
		if readlineTermios == nil {
			t.Skip("bash did not enter non-canonical readline mode")
		}

		// Kill the stopped background job from outside (like another terminal),
		// while bash sits inside readline.
		if err := syscall.Kill(childPID, syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Kill(childPID, syscall.SIGCONT); err != nil {
			t.Fatal(err)
		}
		waitProcessDeadOrZombie(t, childPID)

		after, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		if *after != *readlineTermios {
			t.Fatalf("background exit overwrote readline termios: got Lflag=%#x, want Lflag=%#x",
				after.Lflag, readlineTermios.Lflag)
		}
	})

	t.Run("non-restoring-shell-echo-restored", func(t *testing.T) {
		// dash does not restore ECHO when a foreground job stops on Ctrl-Z, so
		// killing the backgrounded prompt must still restore ECHO because the
		// terminal remains in the prompt's own noEcho state.
		dashPath, err := exec.LookPath("dash")
		if err != nil {
			t.Skip("dash not installed")
		}
		dMaster, dSlave := openTestPTY(t)
		dCmd := exec.Command(dashPath, "-m", "-i")
		dCmd.Stdin = dSlave
		dCmd.Stdout = dSlave
		dCmd.Stderr = dSlave
		dCmd.Env = append(os.Environ(), "PS1=DASH> ")
		dCmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if err := dCmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = dCmd.Process.Kill()
			_ = dCmd.Wait()
		})
		dOut := &syncBuffer{}
		go func() {
			buf := make([]byte, 1024)
			for {
				n, rerr := dMaster.Read(buf)
				if n > 0 {
					_, _ = dOut.Write(buf[:n])
				}
				if rerr != nil {
					return
				}
			}
		}()
		waitForText(t, dOut, "DASH> ")
		if _, err := fmt.Fprintf(dMaster, "%q hash-password\n", bin); err != nil {
			t.Fatal(err)
		}
		waitForText(t, dOut, "Password: ")
		waitPTYEchoOff(t, dSlave)
		cPID := waitDescendantCommandPID(t, dCmd.Process.Pid, "freesbc")
		if _, err := dMaster.Write([]byte{0x1a}); err != nil {
			t.Fatal(err)
		}
		waitProcessStopped(t, cPID)
		if err := syscall.Kill(cPID, syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Kill(cPID, syscall.SIGCONT); err != nil {
			t.Fatal(err)
		}
		waitProcessDeadOrZombie(t, cPID)
		if !ptyEchoOn(t, dSlave) {
			t.Fatal("echo stayed off under dash after killing suspended prompt")
		}
	})
}

// A prompt running inside a script (`bash -c 'freesbc hash-password; ...'`)
// that is suspended with Ctrl-Z, put in the background with `bg`, and brought
// back with `fg` must stop the whole job on background read, resume cleanly on
// `fg` with echo off (never failing with a stale background EIO), and run the
// rest of the script.
func TestPasswordPromptSuspendedScriptBgFg(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	bin := freesbcTestBinary(t)

	t.Run("bg-stops-whole-job-and-fg-resumes", func(t *testing.T) {
		master, slave := openTestPTY(t)
		cmd := exec.Command(bashPath, "--norc", "--noprofile", "-i")
		cmd.Stdin = slave
		cmd.Stdout = slave
		cmd.Stderr = slave
		cmd.Env = append(os.Environ(), "PS1=PROMPT> ")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})

		ptyOut := &syncBuffer{}
		go func() {
			buf := make([]byte, 1024)
			for {
				n, rerr := master.Read(buf)
				if n > 0 {
					_, _ = ptyOut.Write(buf[:n])
				}
				if rerr != nil {
					return
				}
			}
		}()

		waitForText(t, ptyOut, "PROMPT> ")
		scriptLine := fmt.Sprintf("%q --norc --noprofile -c '%q hash-password; echo SCRIPT_END:$?'\n", bashPath, bin)
		if _, err := master.Write([]byte(scriptLine)); err != nil {
			t.Fatal(err)
		}
		waitForText(t, ptyOut, "Password: ")
		waitPTYEchoOff(t, slave)

		subshellPID := waitDirectChildPID(t, cmd.Process.Pid)
		freesbcPID := waitDescendantCommandPID(t, cmd.Process.Pid, "freesbc")

		// Ctrl-Z suspends the whole job (both subshell bash and freesbc).
		beforeCtrlZ := len(ptyOut.String())
		if _, err := master.Write([]byte{0x1a}); err != nil {
			t.Fatal(err)
		}
		waitProcessStopped(t, subshellPID)
		waitProcessStopped(t, freesbcPID)
		waitForTextAfter(t, ptyOut, beforeCtrlZ, "PROMPT> ")

		// `bg` resumes the job in the background; wait until bash echoes the
		// backgrounded job line (`&`) so we know `bg` actually sent SIGCONT,
		// then verify freesbc's background read stopped BOTH freesbc and the
		// parent script subshell again.
		beforeBg := len(ptyOut.String())
		if _, err := master.Write([]byte("bg\n")); err != nil {
			t.Fatal(err)
		}
		waitForTextAfter(t, ptyOut, beforeBg, "&")
		waitForTextAfter(t, ptyOut, beforeBg, "PROMPT> ")
		waitProcessStopped(t, freesbcPID)
		waitProcessStopped(t, subshellPID)

		// Send a blank line so interactive bash reaps the stop notification and
		// prints a fresh prompt, then `fg` to resume the prompt.
		beforeLen := len(ptyOut.String())
		if _, err := master.Write([]byte("\n")); err != nil {
			t.Fatal(err)
		}
		waitForTextAfter(t, ptyOut, beforeLen, "PROMPT> ")

		beforeFg := len(ptyOut.String())
		if _, err := master.Write([]byte("fg\n")); err != nil {
			t.Fatal(err)
		}
		waitProcessInForeground(t, freesbcPID)
		waitPTYEchoOff(t, slave)

		const pw = "resumed-secret-pw"
		if _, err := master.Write([]byte(pw + "\n")); err != nil {
			t.Fatal(err)
		}
		waitForTextAfter(t, ptyOut, beforeFg, "Confirm password: ")
		waitPTYEchoOff(t, slave)
		if _, err := master.Write([]byte(pw + "\n")); err != nil {
			t.Fatal(err)
		}
		waitForTextAfter(t, ptyOut, beforeFg, "SCRIPT_END:0")

		afterFgOut := ptyOut.String()[beforeFg:]
		if strings.Contains(afterFgOut, pw) {
			t.Errorf("typed password was echoed after fg: %q", afterFgOut)
		}
		if strings.Contains(afterFgOut, "input/output error") {
			t.Errorf("prompt failed with stale EIO after fg: %q", afterFgOut)
		}
		if !strings.Contains(afterFgOut, "$2") {
			t.Errorf("missing bcrypt hash output after fg: %q", afterFgOut)
		}

		if _, err := master.Write([]byte("exit\n")); err != nil {
			t.Fatal(err)
		}
		waitPTYWaitStatus(t, cmd)
	})

	t.Run("immediate-bg-fg-no-stale-eio", func(t *testing.T) {
		master, slave := openTestPTY(t)
		cmd := exec.Command(bashPath, "--norc", "--noprofile", "-i")
		cmd.Stdin = slave
		cmd.Stdout = slave
		cmd.Stderr = slave
		cmd.Env = append(os.Environ(), "PS1=PROMPT> ")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})

		ptyOut := &syncBuffer{}
		go func() {
			buf := make([]byte, 1024)
			for {
				n, rerr := master.Read(buf)
				if n > 0 {
					_, _ = ptyOut.Write(buf[:n])
				}
				if rerr != nil {
					return
				}
			}
		}()

		waitForText(t, ptyOut, "PROMPT> ")
		scriptLine := fmt.Sprintf("%q --norc --noprofile -c '%q hash-password; echo DIRECT_RC:$?'\n", bashPath, bin)
		if _, err := master.Write([]byte(scriptLine)); err != nil {
			t.Fatal(err)
		}
		waitForText(t, ptyOut, "Password: ")
		waitPTYEchoOff(t, slave)
		freesbcPID := waitDescendantCommandPID(t, cmd.Process.Pid, "freesbc")

		beforeCtrlZ := len(ptyOut.String())
		if _, err := master.Write([]byte{0x1a}); err != nil {
			t.Fatal(err)
		}
		waitProcessStopped(t, freesbcPID)
		waitForTextAfter(t, ptyOut, beforeCtrlZ, "PROMPT> ")

		// Issue `bg; fg` back-to-back so `fg` hands the controlling terminal
		// back right as the background read wakes and returns EIO.
		beforeBgFg := len(ptyOut.String())
		if _, err := master.Write([]byte("bg; fg\n")); err != nil {
			t.Fatal(err)
		}
		waitProcessInForeground(t, freesbcPID)
		waitPTYEchoOff(t, slave)

		const pw = "fast-bg-fg-secret"
		if _, err := master.Write([]byte(pw + "\n")); err != nil {
			t.Fatal(err)
		}
		waitForTextAfter(t, ptyOut, beforeBgFg, "Confirm password: ")
		waitPTYEchoOff(t, slave)
		if _, err := master.Write([]byte(pw + "\n")); err != nil {
			t.Fatal(err)
		}
		waitForTextAfter(t, ptyOut, beforeBgFg, "DIRECT_RC:0")

		afterOut := ptyOut.String()[beforeBgFg:]
		if strings.Contains(afterOut, pw) {
			t.Errorf("typed password was echoed after bg; fg: %q", afterOut)
		}
		if strings.Contains(afterOut, "input/output error") {
			t.Errorf("prompt failed with stale EIO after bg; fg: %q", afterOut)
		}
		if !strings.Contains(afterOut, "$2") {
			t.Errorf("missing bcrypt hash output after bg; fg: %q", afterOut)
		}

		if _, err := master.Write([]byte("exit\n")); err != nil {
			t.Fatal(err)
		}
		waitPTYWaitStatus(t, cmd)
	})
}

// Closing the controlling PTY master while SIGHUP is ignored (like nohup) must
// still surface the real terminal hangup error and end the prompt immediately.
func TestPasswordPromptSuspendedHangupEndsPrompt(t *testing.T) {
	bin := freesbcTestBinary(t)
	master, slave := openTestPTY(t)
	cmd := exec.Command("/bin/sh", "-c", `trap '' HUP; exec "$1" hash-password`, "sh", bin)
	cmd.Stdin = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	stdout := &syncBuffer{}
	stderr := &syncBuffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = slave.Close()

	waitForText(t, stderr, "Password: ")
	_ = master.Close()

	ws := waitPTYWaitStatus(t, cmd)
	if ws.ExitStatus() == 0 {
		t.Fatalf("hash-password succeeded on hung-up PTY; stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	if strings.TrimSpace(stdout.String()) != "" {
		t.Errorf("hash-password wrote to stdout on hangup: %q", stdout.String())
	}
}

// When the parent script subshell dies while freesbc is waiting at a prompt,
// freesbc's process group becomes orphaned in the background. Pressing Enter
// must end the prompt with an EIO error instead of stopping forever in state T.
func TestPasswordPromptSuspendedOrphanedScriptExits(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	bin := freesbcTestBinary(t)

	for _, killSig := range []struct {
		name string
		sig  syscall.Signal
	}{
		{"SIGTERM", syscall.SIGTERM},
		{"SIGKILL", syscall.SIGKILL},
	} {
		t.Run(killSig.name, func(t *testing.T) {
			master, slave := openTestPTY(t)
			cmd := exec.Command(bashPath, "--norc", "--noprofile", "-i")
			cmd.Stdin = slave
			cmd.Stdout = slave
			cmd.Stderr = slave
			cmd.Env = append(os.Environ(), "PS1=PROMPT> ")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			})

			ptyOut := &syncBuffer{}
			go func() {
				buf := make([]byte, 1024)
				for {
					n, rerr := master.Read(buf)
					if n > 0 {
						_, _ = ptyOut.Write(buf[:n])
					}
					if rerr != nil {
						return
					}
				}
			}()

			waitForText(t, ptyOut, "PROMPT> ")
			scriptLine := fmt.Sprintf("%q --norc --noprofile -c '%q hash-password; echo END'\n", bashPath, bin)
			if _, err := master.Write([]byte(scriptLine)); err != nil {
				t.Fatal(err)
			}
			waitForText(t, ptyOut, "Password: ")
			waitPTYEchoOff(t, slave)

			subshellPID := waitDirectChildPID(t, cmd.Process.Pid)
			freesbcPID := waitDescendantCommandPID(t, cmd.Process.Pid, "freesbc")
			t.Cleanup(func() {
				_ = syscall.Kill(freesbcPID, syscall.SIGKILL)
			})

			beforeKill := len(ptyOut.String())
			if err := syscall.Kill(subshellPID, killSig.sig); err != nil {
				t.Fatal(err)
			}
			waitProcessDeadOrZombie(t, subshellPID)
			waitForTextAfter(t, ptyOut, beforeKill, "PROMPT> ")

			// Press Enter on the terminal: the orphaned background prompt must
			// exit with an error instead of stopping in state T.
			if _, err := master.Write([]byte("\n")); err != nil {
				t.Fatal(err)
			}

			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				state, _, ok := procStateAndComm(freesbcPID)
				if !ok || state == 'Z' || state == 'X' {
					break
				}
				if state == 'T' || state == 't' {
					t.Fatalf("orphaned freesbc (pid %d) entered stopped state %q instead of exiting", freesbcPID, state)
				}
				time.Sleep(2 * time.Millisecond)
			}
			if state, _, ok := procStateAndComm(freesbcPID); ok && state != 'Z' && state != 'X' {
				t.Fatalf("orphaned freesbc (pid %d) still alive in state %q; output=%q", freesbcPID, state, ptyOut.String()[beforeKill:])
			}
			waitForTextAfter(t, ptyOut, beforeKill, "read password: input/output error")
			if strings.Contains(ptyOut.String()[beforeKill:], "END") {
				t.Fatalf("killed subshell unexpectedly ran END: %q", ptyOut.String()[beforeKill:])
			}

			if _, err := master.Write([]byte("exit\n")); err != nil {
				t.Fatal(err)
			}
			waitPTYWaitStatus(t, cmd)
		})
	}
}

func procSigIgnMask(t *testing.T, pid int) uint64 {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatalf("read /proc/%d/status: %v", pid, err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "SigIgn:") {
			fields := strings.Fields(line)
			if len(fields) == 2 {
				var mask uint64
				if _, err := fmt.Sscanf(fields[1], "%x", &mask); err == nil {
					return mask
				}
			}
		}
	}
	t.Fatalf("SigIgn not found in /proc/%d/status", pid)
	return 0
}

// SIGTTIN and SIGTTOU must not remain ignored at or after the confirm prompt,
// and a prompt that starts in the background (either directly or after Ctrl-Z
// + bg right after Enter at the first prompt) must never overwrite the
// foreground shell's line-editing termios.
func TestPasswordPromptSuspendedJobSignalsAndBackgroundStart(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	bin := freesbcTestBinary(t)
	const jobSigBits = (uint64(1) << (syscall.SIGTTIN - 1)) | (uint64(1) << (syscall.SIGTTOU - 1))

	t.Run("sigign-zero-at-confirm-prompt", func(t *testing.T) {
		cmd, master, slave, _, stderr := startPTYProcess(t, bin, []string{"hash-password"})
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
		waitForText(t, stderr, "Password: ")
		waitPTYEchoOff(t, slave)

		if _, err := master.Write([]byte("secret-pw\n")); err != nil {
			t.Fatal(err)
		}
		waitForText(t, stderr, "Confirm password: ")
		waitPTYEchoOff(t, slave)

		sigIgn := procSigIgnMask(t, cmd.Process.Pid)
		if sigIgn&jobSigBits != 0 {
			t.Fatalf("SIGTTIN/SIGTTOU ignored at Confirm password: SigIgn=%016x (jobSigBits=%016x)", sigIgn, jobSigBits)
		}

		if _, err := master.Write([]byte("secret-pw\n")); err != nil {
			t.Fatal(err)
		}
		ws := waitPTYWaitStatus(t, cmd)
		if ws.ExitStatus() != 0 {
			t.Fatalf("hash-password exited %d: %q", ws.ExitStatus(), stderr.String())
		}
	})

	t.Run("inherited-ignored-job-signals-preserved", func(t *testing.T) {
		master, slave := openTestPTY(t)
		cmd := exec.Command("/bin/sh", "-c", `trap '' TTOU; exec "$1" hash-password`, "sh", bin)
		cmd.Stdin = slave
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		stdout := &syncBuffer{}
		stderr := &syncBuffer{}
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
		waitForText(t, stderr, "Password: ")
		waitPTYEchoOff(t, slave)

		const ttouBit = uint64(1) << (syscall.SIGTTOU - 1)
		const ttinBit = uint64(1) << (syscall.SIGTTIN - 1)

		if _, err := master.Write([]byte("secret-pw\n")); err != nil {
			t.Fatal(err)
		}
		waitForText(t, stderr, "Confirm password: ")
		waitPTYEchoOff(t, slave)

		sigIgn := procSigIgnMask(t, cmd.Process.Pid)
		if sigIgn&ttouBit == 0 || sigIgn&ttinBit != 0 {
			t.Fatalf("expected SIGTTOU ignored and SIGTTIN default at Confirm password, got SigIgn=%016x", sigIgn)
		}

		if _, err := master.Write([]byte("secret-pw\n")); err != nil {
			t.Fatal(err)
		}
		ws := waitPTYWaitStatus(t, cmd)
		if ws.ExitStatus() != 0 {
			t.Fatalf("hash-password exited %d: %q", ws.ExitStatus(), stderr.String())
		}
	})

	t.Run("ctrl-z-after-first-enter-then-bg-preserves-readline", func(t *testing.T) {
		for _, delay := range []time.Duration{
			0,
			300 * time.Microsecond,
			600 * time.Microsecond,
			1000 * time.Microsecond,
		} {
			master, slave := openTestPTY(t)
			cmd := exec.Command(bashPath, "--norc", "--noprofile", "-i")
			cmd.Stdin = slave
			cmd.Stdout = slave
			cmd.Stderr = slave
			cmd.Env = append(os.Environ(), "PS1=PROMPT> ", "TERM=xterm")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}

			ptyOut := &syncBuffer{}
			go func() {
				buf := make([]byte, 1024)
				for {
					n, rerr := master.Read(buf)
					if n > 0 {
						_, _ = ptyOut.Write(buf[:n])
					}
					if rerr != nil {
						return
					}
				}
			}()

			waitForText(t, ptyOut, "PROMPT> ")
			if _, err := fmt.Fprintf(master, "%q hash-password\n", bin); err != nil {
				t.Fatal(err)
			}
			waitForText(t, ptyOut, "Password: ")
			waitPTYEchoOff(t, slave)
			freesbcPID := waitDescendantCommandPID(t, cmd.Process.Pid, "freesbc")

			// Press Enter at the first prompt, then send Ctrl-Z 0..1ms later
			// to hit the transition into the second prompt before running bg.
			if _, err := master.Write([]byte("first-secret\n")); err != nil {
				t.Fatal(err)
			}
			if delay > 0 {
				time.Sleep(delay)
			}
			beforeCtrlZ := len(ptyOut.String())
			if _, err := master.Write([]byte{0x1a}); err != nil {
				t.Fatal(err)
			}
			waitProcessStopped(t, freesbcPID)
			waitForTextAfter(t, ptyOut, beforeCtrlZ, "PROMPT> ")

			beforeBg := len(ptyOut.String())
			if _, err := master.Write([]byte("bg\n")); err != nil {
				t.Fatal(err)
			}
			waitForTextAfter(t, ptyOut, beforeBg, "PROMPT> ")
			waitProcessStopped(t, freesbcPID)

			// Let bash settle at its readline prompt and verify readline's
			// non-canonical mode (ICANON off) was not overwritten by the
			// backgrounded confirm prompt.
			time.Sleep(25 * time.Millisecond)
			cur, gerr := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
			if gerr != nil {
				t.Fatal(gerr)
			}
			if cur.Lflag&unix.ICANON != 0 {
				_ = syscall.Kill(freesbcPID, syscall.SIGKILL)
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("delay %v: background confirm prompt clobbered bash readline termios (Lflag=%#x has ICANON set)", delay, cur.Lflag)
			}

			_ = syscall.Kill(freesbcPID, syscall.SIGKILL)
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = master.Close()
			_ = slave.Close()
		}
	})

	t.Run("direct-background-start-preserves-readline-and-fg-resumes", func(t *testing.T) {
		master, slave := openTestPTY(t)
		cmd := exec.Command(bashPath, "--norc", "--noprofile", "-i")
		cmd.Stdin = slave
		cmd.Stdout = slave
		cmd.Stderr = slave
		cmd.Env = append(os.Environ(), "PS1=PROMPT> ", "TERM=xterm")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})

		ptyOut := &syncBuffer{}
		go func() {
			buf := make([]byte, 1024)
			for {
				n, rerr := master.Read(buf)
				if n > 0 {
					_, _ = ptyOut.Write(buf[:n])
				}
				if rerr != nil {
					return
				}
			}
		}()

		waitForText(t, ptyOut, "PROMPT> ")
		beforeStart := len(ptyOut.String())
		if _, err := fmt.Fprintf(master, "%q hash-password &\n", bin); err != nil {
			t.Fatal(err)
		}
		freesbcPID := waitDescendantCommandPID(t, cmd.Process.Pid, "freesbc")
		waitProcessStopped(t, freesbcPID)
		waitForTextAfter(t, ptyOut, beforeStart, "PROMPT> ")

		time.Sleep(25 * time.Millisecond)
		cur, gerr := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
		if gerr != nil {
			t.Fatal(gerr)
		}
		if cur.Lflag&unix.ICANON != 0 {
			t.Fatalf("background start clobbered bash readline termios (Lflag=%#x has ICANON set)", cur.Lflag)
		}

		// Bring the stopped background job to the foreground and complete both
		// prompts; verify password is not echoed and terminal echo is restored.
		beforeFg := len(ptyOut.String())
		if _, err := master.Write([]byte("fg\n")); err != nil {
			t.Fatal(err)
		}
		waitProcessInForeground(t, freesbcPID)
		waitPTYEchoOff(t, slave)

		const pw = "bg-start-fg-secret"
		if _, err := master.Write([]byte(pw + "\n")); err != nil {
			t.Fatal(err)
		}
		waitForTextAfter(t, ptyOut, beforeFg, "Confirm password: ")
		waitPTYEchoOff(t, slave)
		if _, err := master.Write([]byte(pw + "\n")); err != nil {
			t.Fatal(err)
		}
		waitForTextAfter(t, ptyOut, beforeFg, "PROMPT> ")
		afterFg := ptyOut.String()[beforeFg:]
		if strings.Contains(afterFg, pw) {
			t.Errorf("typed password was echoed after fg: %q", afterFg)
		}
		if !strings.Contains(afterFg, "$2") {
			t.Errorf("missing bcrypt hash output after fg: %q", afterFg)
		}

		if _, err := master.Write([]byte("exit\n")); err != nil {
			t.Fatal(err)
		}
		waitPTYWaitStatus(t, cmd)
	})
}

func waitForTextAfter(t *testing.T, buf *syncBuffer, offset int, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s := buf.String()
		if len(s) >= offset && strings.Contains(s[offset:], want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %q after offset %d; tail: %q", want, offset, s[min(offset, len(s)):])
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func procStateAndComm(pid int) (byte, string, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, "", false
	}
	l := bytes.IndexByte(b, '(')
	r := bytes.LastIndexByte(b, ')')
	if l < 0 || r < l || len(b) <= r+2 {
		return 0, "", false
	}
	return b[r+2], string(b[l+1 : r]), true
}

func childPIDsOf(ppid int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		var pid int
		if _, err := fmt.Sscanf(e.Name(), "%d", &pid); err != nil || pid <= 0 {
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			continue
		}
		r := bytes.LastIndexByte(b, ')')
		if r < 0 || len(b) <= r+4 {
			continue
		}
		var state byte
		var parent int
		if _, err := fmt.Sscanf(string(b[r+2:]), "%c %d", &state, &parent); err == nil && parent == ppid {
			out = append(out, pid)
		}
	}
	return out
}

func waitDirectChildPID(t *testing.T, ppid int) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if kids := childPIDsOf(ppid); len(kids) > 0 {
			return kids[0]
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("no direct child found for pid %d", ppid)
	return 0
}

func waitDescendantCommandPID(t *testing.T, rootPID int, wantComm string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		queue := []int{rootPID}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, kid := range childPIDsOf(cur) {
				if _, comm, ok := procStateAndComm(kid); ok && comm == wantComm {
					return kid
				}
				queue = append(queue, kid)
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("no descendant %q found under pid %d", wantComm, rootPID)
	return 0
}

func waitProcessDeadOrZombie(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		state, _, ok := procStateAndComm(pid)
		if !ok || state == 'Z' || state == 'X' {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("pid %d did not exit", pid)
}

func waitProcessStopped(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if state, _, ok := procStateAndComm(pid); ok && (state == 'T' || state == 't') {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("pid %d did not enter stopped state", pid)
}

// Sending a signal across the startup window right as the prompt text appears
// must never leave echo off.
func TestPasswordPromptSignalAtStartLeavesEchoOn(t *testing.T) {
	bin := freesbcTestBinary(t)
	for i := 0; i <= 30; i++ {
		delay := time.Duration(i) * 100 * time.Microsecond
		cmd, _, slave, stdout, stderr := startPTYProcess(t, bin, []string{"hash-password"})
		waitForText(t, stderr, "Password: ")
		if delay > 0 {
			time.Sleep(delay)
		}
		if err := cmd.Process.Signal(syscall.SIGINT); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Fatal(err)
		}
		ws := waitPTYWaitStatus(t, cmd)
		if !ws.Signaled() || ws.Signal() != syscall.SIGINT {
			t.Fatalf("run %d (delay=%v): signaled=%v signal=%v exit=%d, want SIGINT",
				i, delay, ws.Signaled(), ws.Signal(), ws.ExitStatus())
		}
		if !ptyEchoOn(t, slave) {
			t.Fatalf("run %d (delay=%v): terminal echo was left off", i, delay)
		}
		if strings.TrimSpace(stdout.String()) != "" {
			t.Fatalf("run %d: hash-password wrote to stdout: %q", i, stdout.String())
		}
	}
}

// A SIGINT or SIGHUP the process inherited as ignored stays ignored at the
// prompt (sent only after echo is off, guaranteeing signal.Notify has run),
// so the command keeps running and finishes normally.
func TestPasswordPromptKeepsInheritedIgnoredSIGINT(t *testing.T) {
	testInheritedIgnoredSignal(t, "INT", syscall.SIGINT)
}

func TestPasswordPromptKeepsInheritedIgnoredSIGHUP(t *testing.T) {
	testInheritedIgnoredSignal(t, "HUP", syscall.SIGHUP)
}

func testInheritedIgnoredSignal(t *testing.T, trapName string, sig syscall.Signal) {
	t.Helper()
	bin := freesbcTestBinary(t)
	master, slave := openTestPTY(t)
	cmd := exec.Command("/bin/sh", "-c", fmt.Sprintf(`trap '' %s; exec "$1" hash-password`, trapName), "sh", bin)
	cmd.Stdin = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout := &syncBuffer{}
	stderr := &syncBuffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitForText(t, stderr, "Password: ")
	// Wait until echo is off so we know readHiddenPassword has already set up
	// its signal notifications before the ignored signal is delivered.
	waitPTYEchoOff(t, slave)
	if err := cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		t.Fatalf("command exited after ignored %v: %v; stdout=%q stderr=%q", sig, err, stdout.String(), stderr.String())
	default:
	}
	if _, err := master.Write([]byte("secret-password\n")); err != nil {
		t.Fatal(err)
	}
	waitForText(t, stderr, "Confirm password: ")
	waitPTYEchoOff(t, slave)
	if _, err := master.Write([]byte("secret-password\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("command failed: %v; stdout=%q stderr=%q", err, stdout.String(), stderr.String())
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatal("command did not finish after entering the password")
	}
	if !strings.HasPrefix(strings.TrimSpace(stdout.String()), "$2") {
		t.Errorf("stdout = %q, want a bcrypt hash", stdout.String())
	}
	if !ptyEchoOn(t, slave) {
		t.Error("terminal echo is off after the prompt returned")
	}
}
