package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/freesbc/freesbc/internal/app"
)

// Synopses that several verbs share.
const (
	carrierWriteUsage = "  freesbc carrier add|set NAME --host HOST[:PORT] [--transport udp|tcp|tls] [--srtp off|optional|required]\n" +
		"        [--ca-file F] [--client-cert F --client-key F] [-c freesbc.yaml] [--dry-run]\n" +
		"        [--confirm-risk CODE[,CODE]]   create a carrier, or make it exactly this\n"
	sourceWriteUsage = "  freesbc carrier source add|set|delete PREFIX... [-c freesbc.yaml] [--dry-run]\n" +
		"        [--confirm-risk CODE[,CODE]]   extra inbound carrier IPs/CIDRs (delete: [--if-exists])\n"
)

func init() {
	registerCommand(&command{
		Name:      "carrier",
		Order:     35,
		AllowJSON: true,
		Verbs: []*command{
			{Name: "list", Usage: "  freesbc carrier list [-c freesbc.yaml]   print the carriers of the config file\n", AllowJSON: true, Run: carrierListCmd},
			{Name: "get", Usage: "  freesbc carrier get NAME [-c freesbc.yaml]\n", AllowJSON: true, Run: carrierGetCmd},
			{Name: "add", Usage: carrierWriteUsage, Note: applyNote, AllowJSON: true, Run: func(ctx *cliCtx) int { return carrierWriteCmd(ctx, app.CarrierAdd) }},
			{Name: "set", Usage: carrierWriteUsage, Note: applyNote, AllowJSON: true, Run: func(ctx *cliCtx) int { return carrierWriteCmd(ctx, app.CarrierSet) }},
			{Name: "update", Usage: "  freesbc carrier update NAME [the same flags] [--no-ca-file] [--no-client-cert]\n" +
				"        change only the fields named\n", Note: applyNote, AllowJSON: true, Run: carrierUpdateCmd},
			{Name: "delete", Usage: "  freesbc carrier delete NAME [-c freesbc.yaml] [--if-exists] [--dry-run]\n", Note: applyNote, AllowJSON: true, Run: carrierDeleteCmd},
			{Name: "source", AllowJSON: true, Verbs: []*command{
				{Name: "list", Usage: "  freesbc carrier source list [-c freesbc.yaml]\n", AllowJSON: true, Run: sourceListCmd},
				{Name: "add", Usage: sourceWriteUsage, Note: applyNote, AllowJSON: true, Run: func(ctx *cliCtx) int { return sourceWriteCmd(ctx, app.CarrierSourceAdd) }},
				{Name: "set", Usage: sourceWriteUsage, Note: applyNote, AllowJSON: true, Run: func(ctx *cliCtx) int { return sourceWriteCmd(ctx, app.CarrierSourceSet) }},
				{Name: "delete", Usage: sourceWriteUsage, Note: applyNote, AllowJSON: true, Run: sourceDeleteCmd},
			}},
		},
	})
}

func carrierText(e app.CarrierEntry) string {
	line := fmt.Sprintf("%s: %s transport=%s srtp=%s", e.Name, e.Host, e.Transport, e.SRTP)
	for _, f := range [...]struct{ name, value string }{{"ca_file", e.CAFile}, {"client_cert", e.ClientCert}, {"client_key", e.ClientKey}} {
		if f.value != "" {
			line += " " + f.name + "=" + f.value
		}
	}
	return line
}

func carrierListCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	path, envFile := configFileFlags(fs)
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) != 0 {
		return ctx.usageError(fmt.Sprintf("takes no argument, got %d", len(pos)), "")
	}
	list, err := app.CarrierList(*path, *envFile)
	if err != nil {
		return ctx.failed(err, nil, nil)
	}
	return ctx.Out.ok(list, nil, func(stdout io.Writer) {
		for _, e := range list.Carriers {
			fmt.Fprintln(stdout, carrierText(e))
		}
	})
}

func carrierGetCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	path, envFile := configFileFlags(fs)
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) != 1 {
		return ctx.usageError(fmt.Sprintf("want one NAME, got %d arguments", len(pos)), "")
	}
	e, err := app.CarrierGet(*path, *envFile, pos[0])
	if err != nil {
		return ctx.failed(err, nil, nil)
	}
	return ctx.Out.ok(e, nil, func(stdout io.Writer) { fmt.Fprintln(stdout, carrierText(e)) })
}

// carrierFieldFlags registers the flags that name the fields of an entry. The
// returned function fills in those that were given, after parsing.
func carrierFieldFlags(fs *flag.FlagSet) func(*app.CarrierFlags) {
	values := map[string]*string{}
	for _, f := range [...]struct{ name, usage string }{
		{"host", "destination of the carrier, `HOST[:PORT]`"},
		{"transport", "`udp|tcp|tls` (default udp)"},
		{"srtp", "SDES-SRTP toward the carrier, `off|optional|required` (default off)"},
		{"ca-file", "`FILE` of the roots that replace the system's (tls)"},
		{"client-cert", "`FILE` of the client certificate for mutual TLS"},
		{"client-key", "`FILE` of its key"},
	} {
		values[f.name] = fs.String(f.name, "", f.usage)
	}
	return func(out *app.CarrierFlags) {
		targets := map[string]**string{
			"host": &out.Host, "transport": &out.Transport, "srtp": &out.SRTP,
			"ca-file": &out.CAFile, "client-cert": &out.ClientCert, "client-key": &out.ClientKey,
		}
		fs.Visit(func(f *flag.Flag) {
			if target, ok := targets[f.Name]; ok {
				*target = values[f.Name]
			}
		})
	}
}

func carrierWriteCmd(ctx *cliCtx, edit func(app.EditOptions, string, app.CarrierFlags) (app.EditResult, error)) int {
	fs := ctx.newFlagSet()
	opts := mutationFlags(fs)
	fields := carrierFieldFlags(fs)
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) != 1 {
		return ctx.usageError(fmt.Sprintf("want one NAME, got %d arguments", len(pos)), "")
	}
	var flags app.CarrierFlags
	fields(&flags)
	return ctx.runMutation(opts, func(o app.EditOptions) (app.EditResult, error) { return edit(o, pos[0], flags) })
}

func carrierUpdateCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	opts := mutationFlags(fs)
	fields := carrierFieldFlags(fs)
	var changes app.CarrierChanges
	fs.BoolVar(&changes.NoCAFile, "no-ca-file", false, "remove ca_file, so the system roots apply")
	fs.BoolVar(&changes.NoClientCert, "no-client-cert", false, "remove client_cert and client_key")
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) != 1 {
		return ctx.usageError(fmt.Sprintf("want one NAME, got %d arguments", len(pos)), "")
	}
	fields(&changes.CarrierFlags)
	return ctx.runMutation(opts, func(o app.EditOptions) (app.EditResult, error) { return app.CarrierUpdate(o, pos[0], changes) })
}

func carrierDeleteCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	opts := mutationFlags(fs)
	ifExists := fs.Bool("if-exists", false, "accept a name that is no carrier")
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) != 1 {
		return ctx.usageError(fmt.Sprintf("want one NAME, got %d arguments", len(pos)), "")
	}
	return ctx.runMutation(opts, func(o app.EditOptions) (app.EditResult, error) { return app.CarrierDelete(o, pos[0], *ifExists) })
}

func sourceListCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	path, envFile := configFileFlags(fs)
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) != 0 {
		return ctx.usageError(fmt.Sprintf("takes no argument, got %d", len(pos)), "")
	}
	list, err := app.CarrierSourceList(*path, *envFile)
	if err != nil {
		return ctx.failed(err, nil, nil)
	}
	return ctx.Out.ok(list, nil, func(stdout io.Writer) {
		for _, s := range list.Sources {
			fmt.Fprintln(stdout, s)
		}
	})
}

func sourceWriteCmd(ctx *cliCtx, edit func(app.EditOptions, []string) (app.EditResult, error)) int {
	fs := ctx.newFlagSet()
	opts := mutationFlags(fs)
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) == 0 {
		return ctx.usageError("want PREFIX", "")
	}
	return ctx.runMutation(opts, func(o app.EditOptions) (app.EditResult, error) { return edit(o, pos) })
}

func sourceDeleteCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	opts := mutationFlags(fs)
	ifExists := fs.Bool("if-exists", false, "accept a prefix the list does not have")
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) == 0 {
		return ctx.usageError("want PREFIX", "")
	}
	return ctx.runMutation(opts, func(o app.EditOptions) (app.EditResult, error) { return app.CarrierSourceDelete(o, pos, *ifExists) })
}
