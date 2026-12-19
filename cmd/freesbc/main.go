// Command freesbc is an edge session border controller:
// one binary, one YAML file, `freesbc run`.
package main

import (
	"context"
	_ "embed"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"golang.org/x/term"
)

// skillText is the Agent Skills file `freesbc skill` prints, embedded so it
// always matches the installed binary.
//
//go:embed SKILL.md
var skillText []byte

// version is the build version, overridable via `-ldflags "-X main.version=…"`.
var version = "dev"

// stdinIsTerminal reports whether r is a terminal. Tests override this seam
// to exercise interactive vs --non-interactive behaviour without a pty.
var stdinIsTerminal = func(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// versionLine is the one line `freesbc version` prints: the build version,
// the Go toolchain that built it and the target platform.
func versionLine() string {
	return fmt.Sprintf("freesbc %s %s %s/%s", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

func main() {
	os.Exit(run(os.Args[1:]))
}

// run is main without the process exit, so argument handling can be tested:
// it delegates to runIO on the standard streams and returns the exit code.
func run(args []string) int {
	return runIO(args, os.Stdin, os.Stdout, os.Stderr)
}

// runIO runs the CLI against the supplied streams and returns the exit code.
func runIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return dispatch(args, stdin, stdout, stderr)
}

// skillCmd writes the embedded SKILL.md to out. Only -h/--help is accepted
// as an argument; anything else is a usage error.
func skillCmd(args []string, out, errw io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(out, "usage: freesbc skill\n\nPrints the SKILL.md embedded in this build to stdout.\n")
		return ExitOK
	}
	if len(args) > 0 {
		fmt.Fprintf(errw, "freesbc skill: unexpected argument %q (skill takes no arguments)\n\n%s", args[0], buildUsage())
		return ExitUsage
	}
	if _, err := out.Write(skillText); err != nil {
		fmt.Fprintf(errw, "freesbc skill: %v\n", err)
		return ExitFailed
	}
	return ExitOK
}

// withSignals runs fn under a context cancelled by the first SIGINT or
// SIGTERM, which starts a graceful shutdown. Signal capture is released
// the moment that happens, so a second signal gets Go's default action and
// ends the process even when the shutdown hangs (audit P2-APP-008).
func withSignals(fn func(context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop()
	}()
	return fn(ctx)
}
