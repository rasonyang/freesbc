package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"

	"golang.org/x/term"

	"github.com/freesbc/freesbc/internal/app"
	"github.com/freesbc/freesbc/internal/config"
)

func init() {
	registerCommand(&command{
		Name:  "init",
		Order: 30,
		Usage: "  freesbc init  [-c freesbc.yaml]   write a minimal config with detected addresses\n" +
			"        [--switch IP[:port]] [--private-ip IP] [--public-ip IP] [--public-bind IP]\n" +
			"        [--udp-port N] [--rtp FIRST-LAST] [--no-public-lookup]   (env: FREESBC_SWITCH,\n" +
			"        FREESBC_PRIVATE_IP, FREESBC_PUBLIC_IP, FREESBC_PUBLIC_BIND, FREESBC_UDP_PORT, FREESBC_RTP)\n",
		AllowJSON: true,
		Run:       initCmd,
	})
}

func initCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	cfgPath := fs.String("c", "freesbc.yaml", "path to config file")
	var initOpts app.InitOptions
	var udpPort, rtpRange string
	var nonInteractive, dryRun bool

	fs.StringVar(&initOpts.Switch, "switch", os.Getenv("FREESBC_SWITCH"), "switch address, IP[:port]")
	fs.StringVar(&initOpts.PrivateIP, "private-ip", os.Getenv("FREESBC_PRIVATE_IP"), "private.ip (default: detected)")
	fs.StringVar(&initOpts.PublicIP, "public-ip", os.Getenv("FREESBC_PUBLIC_IP"), "public.ip (default: looked up)")
	fs.StringVar(&initOpts.PublicBind, "public-bind", os.Getenv("FREESBC_PUBLIC_BIND"), "public.bind (default: detected)")
	fs.StringVar(&udpPort, "udp-port", os.Getenv("FREESBC_UDP_PORT"), "edge.listen.udp (default 5060; in the single-IP layout also the switch-facing port)")
	fs.StringVar(&rtpRange, "rtp", os.Getenv("FREESBC_RTP"), "rtp range FIRST-LAST (default 20000-29999)")
	fs.BoolVar(&initOpts.NoPublicLookup, "no-public-lookup", false, "do not ask a public service for public.ip")
	fs.BoolVar(&nonInteractive, "non-interactive", false, "never prompt, even when stdin is a terminal")
	fs.BoolVar(&dryRun, "dry-run", false, "print the config that would be written and write nothing")

	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) > 0 {
		msg := fmt.Sprintf("unexpected argument %q (the config file is given with -c)", pos[0])
		return ctx.Out.usage(msg, fmt.Sprintf("freesbc init: %s\n\n%s", msg, buildUsage()))
	}
	if udpPort != "" {
		n, err := strconv.Atoi(udpPort)
		if err != nil {
			msg := fmt.Sprintf("--udp-port %q is not a number", udpPort)
			return ctx.Out.usage(msg, fmt.Sprintf("freesbc init: %s\n", msg))
		}
		initOpts.UDPPort = n
	}
	if rtpRange != "" {
		r, err := config.ParsePortRange(rtpRange)
		if err != nil {
			msg := fmt.Sprintf("--rtp: %v", err)
			return ctx.Out.usage(msg, fmt.Sprintf("freesbc init: %s\n", msg))
		}
		initOpts.RTP = r
	}

	interactive := !nonInteractive && !ctx.JSON && stdinIsTerminal(ctx.Stdin)
	initOpts.Path = *cfgPath
	initOpts.Interactive = interactive
	initOpts.DryRun = dryRun
	if interactive {
		initOpts.In = ctx.Stdin
		if f, ok := ctx.Stdin.(*os.File); ok {
			fd := int(f.Fd())
			initOpts.ReadPassword = func() (string, error) {
				b, err := readHiddenPassword(fd, func() ([]byte, error) { return term.ReadPassword(fd) })
				return string(b), err
			}
		}
	}
	if ctx.JSON {
		initOpts.Out = io.Discard
	} else {
		initOpts.Out = ctx.Stdout
	}
	initOpts.Err = ctx.Stderr
	initOpts.PrivateIPToward = app.PrivateIPToward
	initOpts.DefaultRouteIP = app.DefaultRouteIP
	initOpts.LookupPublicIP = app.LookupPublicIP

	res, err := app.InitConfig(context.Background(), initOpts)
	if err != nil {
		return ctx.Out.fail(app.AsErrors(err), nil, nil, func(_, stderr io.Writer) {
			fmt.Fprintf(stderr, "freesbc: %v\n", err)
		})
	}
	return ctx.Out.ok(res, nil, nil)
}
