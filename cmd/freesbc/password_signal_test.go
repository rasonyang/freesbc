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

		// Suspend with Ctrl-Z so bash moves the job to the background.
		if _, err := master.Write([]byte{0x1a}); err != nil {
			t.Fatal(err)
		}
		waitForText(t, ptyOut, "Stopped")

		// kill %1 sends SIGTERM and SIGCONT while the job is in the background;
		// wait %1 returns once the job actually exits (would hang or report 149/150
		// if it stopped again on SIGTTIN/SIGTTOU).
		if _, err := master.Write([]byte("kill %1\nwait %1; echo WAIT_RC:$?\nexit\n")); err != nil {
			t.Fatal(err)
		}
		waitPTYWaitStatus(t, cmd)
		if !strings.Contains(ptyOut.String(), "WAIT_RC:143") {
			t.Errorf("expected backgrounded job to die with SIGTERM (143); output:\n%s", ptyOut.String())
		}
		if !ptyEchoOn(t, slave) {
			t.Error("terminal echo is off after Ctrl-Z and kill %1")
		}
	})
}

func waitProcessStopped(t *testing.T, pid int) {
	t.Helper()
	statPath := fmt.Sprintf("/proc/%d/stat", pid)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(statPath)
		if err == nil {
			if idx := bytes.LastIndexByte(b, ')'); idx >= 0 && len(b) > idx+2 {
				state := b[idx+2]
				if state == 'T' || state == 't' {
					return
				}
			}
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
