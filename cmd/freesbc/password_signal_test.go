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

func waitPTYExit(t *testing.T, cmd *exec.Cmd) int {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			return 0
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		t.Fatalf("wait: %v", err)
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatal("process did not exit after signal")
	}
	return -1
}

func startPTYProcess(t *testing.T, bin string, args []string) (*exec.Cmd, *os.File, *os.File, *syncBuffer, *syncBuffer) {
	t.Helper()
	master, slave := openTestPTY(t)
	cmd := exec.Command(bin, args...)
	cmd.Stdin = slave
	stdout := &syncBuffer{}
	stderr := &syncBuffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd, master, slave, stdout, stderr
}

// A signal at either prompt must restore terminal echo, exit 130/143 and stop
// the command before it prints a hash or writes a config file.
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
			name string
			sig  syscall.Signal
			code int
		}{
			{"SIGINT", syscall.SIGINT, 130},
			{"SIGTERM", syscall.SIGTERM, 143},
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
					// The prompt is printed before signal.Notify and before
					// term.ReadPassword disables echo. Wait for echo to go off on
					// the slave so the signal always lands at an active prompt.
					deadline := time.Now().Add(5 * time.Second)
					for ptyEchoOn(t, slave) && time.Now().Before(deadline) {
						time.Sleep(time.Millisecond)
					}
					if ptyEchoOn(t, slave) {
						t.Fatal("terminal echo never turned off at the password prompt")
					}
					if err := cmd.Process.Signal(sig.sig); err != nil {
						t.Fatal(err)
					}
					code := waitPTYExit(t, cmd)
					if code != sig.code {
						t.Errorf("exit code = %d, want %d", code, sig.code)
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

// A SIGINT the process inherited as ignored stays ignored at the prompt, so
// the command keeps running and finishes normally.
func TestPasswordPromptKeepsInheritedIgnoredSIGINT(t *testing.T) {
	bin := freesbcTestBinary(t)
	master, slave := openTestPTY(t)
	cmd := exec.Command("/bin/sh", "-c", `trap '' INT; exec "$1" hash-password`, "sh", bin)
	cmd.Stdin = slave
	stdout := &syncBuffer{}
	stderr := &syncBuffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitForText(t, stderr, "Password: ")
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	// Give the signal time to arrive; the ignored SIGINT must not end the command.
	time.Sleep(100 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		t.Fatalf("command exited after ignored SIGINT: %v; stdout=%q stderr=%q", err, stdout.String(), stderr.String())
	default:
	}
	if _, err := master.Write([]byte("secret-password\n")); err != nil {
		t.Fatal(err)
	}
	waitForText(t, stderr, "Confirm password: ")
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
