package main

import (
	"fmt"
	"io"

	"github.com/freesbc/freesbc/internal/app"
	"github.com/freesbc/freesbc/internal/config"
)

func init() {
	registerCommand(&command{
		Name:  "check",
		Order: 20,
		Usage: "  freesbc check [-c freesbc.yaml]   validate a config file and exit\n" +
			"        [--deploy [--local-addresses]]   also open the TLS files run opens and report each\n" +
			"        certificate; --local-addresses checks public.bind and private.ip are on this host\n" +
			"        and warns about a switch that is not reached from private.ip\n",
		AllowJSON: true,
		Run:       checkCmd,
	})
}

type checkJSONResult struct {
	Path        string              `json:"path"`
	NATForwards []config.NATForward `json:"nat_forwards"`
}

type checkDeployJSONResult struct {
	Path         string              `json:"path"`
	NATForwards  []config.NATForward `json:"nat_forwards"`
	Findings     []app.DeployFinding `json:"findings"`
	Certificates []app.DeployCert    `json:"certificates"`
}

func checkCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	cfgPath := fs.String("c", "freesbc.yaml", "path to config file")
	deploy := fs.Bool("deploy", false, "also open the files run opens (TLS pair, carrier and HEP TLS files)")
	localAddrs := fs.Bool("local-addresses", false, "with --deploy: public.bind and private.ip must be local; warn about a switch not reached from private.ip")
	envFile := fs.String("env-file", "", "load KEY=VALUE variables for ${VAR} expansion from FILE")

	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) > 0 {
		msg := fmt.Sprintf("unexpected argument %q (the config file is given with -c)", pos[0])
		return ctx.Out.usage(msg, fmt.Sprintf("freesbc check: %s\n\n%s", msg, buildUsage()))
	}
	if *localAddrs && !*deploy {
		msg := "--local-addresses needs --deploy"
		return ctx.Out.usage(msg, fmt.Sprintf("freesbc check: %s\n\n%s", msg, buildUsage()))
	}

	res, err := app.CheckConfig(app.CheckOptions{
		Path:           *cfgPath,
		Deploy:         *deploy,
		LocalAddresses: *localAddrs,
		EnvFile:        *envFile,
	})

	if *deploy {
		var jsonRes any
		if res.Deploy {
			jsonRes = checkDeployJSONResult{
				Path:         res.Path,
				NATForwards:  res.NATForwards,
				Findings:     res.Findings,
				Certificates: res.Certificates,
			}
		}
		if err != nil {
			return ctx.Out.fail(app.AsErrors(err), jsonRes, nil, func(stdout, stderr io.Writer) {
				fmt.Fprint(stdout, res.Report)
				fmt.Fprintf(stderr, "%v\n", err)
			})
		}
		return ctx.Out.ok(jsonRes, nil, func(stdout io.Writer) {
			fmt.Fprint(stdout, res.Report)
			fmt.Fprint(stdout, res.Note)
		})
	}

	if err != nil {
		return ctx.Out.fail(app.AsErrors(err), nil, nil, func(_, stderr io.Writer) {
			fmt.Fprintf(stderr, "%v\n", err)
		})
	}
	jsonRes := checkJSONResult{
		Path:        res.Path,
		NATForwards: res.NATForwards,
	}
	return ctx.Out.ok(jsonRes, nil, func(stdout io.Writer) {
		fmt.Fprintf(stdout, "%s: config OK\n", *cfgPath)
		fmt.Fprint(stdout, res.Note)
	})
}
