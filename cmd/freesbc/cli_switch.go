package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/freesbc/freesbc/internal/app"
)

func init() {
	registerCommand(&command{
		Name:  "switch",
		Order: 35,
		Usage: "  freesbc switch list [-c freesbc.yaml]   print the switch nodes of the config file\n" +
			"  freesbc switch get IP:PORT [-c freesbc.yaml]\n" +
			"  freesbc switch add|set IP:PORT... [-c freesbc.yaml] [--dry-run] [--confirm-risk CODE[,CODE]]\n" +
			"        add nodes to the pool, or make it exactly these nodes\n" +
			"  freesbc switch delete IP:PORT... [-c freesbc.yaml] [--if-exists] [--dry-run]\n" +
			"        [--confirm-risk CODE[,CODE]]\n" +
			"  freesbc switch drain|undrain IP:PORT... [-c freesbc.yaml] [--dry-run]\n" +
			"        [--confirm-risk CODE[,CODE]]   take nodes out of service for maintenance, or bring them back\n" +
			"  freesbc switch update [--add-node IP:PORT]... [--remove-node IP:PORT]...\n" +
			"        [--drain-node IP:PORT]... [--undrain-node IP:PORT]...\n" +
			"        [--carrier-port N | --no-carrier-port] [-c freesbc.yaml] [--dry-run]\n" +
			"        [--confirm-risk CODE[,CODE]]   several changes in one edit, such as a node swap\n",
		AllowJSON: true,
		Verbs: []*command{
			{Name: "list", AllowJSON: true, Run: switchListCmd},
			{Name: "get", AllowJSON: true, Run: switchGetCmd},
			{Name: "add", AllowJSON: true, Run: func(ctx *cliCtx) int { return switchNodesCmd(ctx, app.SwitchAdd) }},
			{Name: "set", AllowJSON: true, Run: func(ctx *cliCtx) int { return switchNodesCmd(ctx, app.SwitchSet) }},
			{Name: "delete", AllowJSON: true, Run: switchDeleteCmd},
			{Name: "drain", AllowJSON: true, Run: func(ctx *cliCtx) int { return switchNodesCmd(ctx, app.SwitchDrain) }},
			{Name: "undrain", AllowJSON: true, Run: func(ctx *cliCtx) int { return switchNodesCmd(ctx, app.SwitchUndrain) }},
			{Name: "update", AllowJSON: true, Run: switchUpdateCmd},
		},
	})
}

func switchListCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	path, envFile := configFileFlags(fs)
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) != 0 {
		return ctx.usageError(fmt.Sprintf("takes no argument, got %d", len(pos)), "")
	}
	pool, err := app.SwitchList(*path, *envFile)
	if err != nil {
		return ctx.failed(err, nil, nil)
	}
	return ctx.Out.ok(pool, nil, func(stdout io.Writer) {
		for _, node := range pool.Nodes {
			fmt.Fprintln(stdout, node)
		}
		if len(pool.Draining) > 0 {
			fmt.Fprintf(stdout, "draining: %s\n", strings.Join(pool.Draining, ", "))
		}
		if pool.CarrierPort != nil {
			fmt.Fprintf(stdout, "carrier port: %v\n", pool.CarrierPort)
		} else {
			fmt.Fprintln(stdout, "carrier port: each node's own port")
		}
	})
}

func switchGetCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	path, envFile := configFileFlags(fs)
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) != 1 {
		return ctx.usageError(fmt.Sprintf("want one IP:PORT, got %d arguments", len(pos)), "")
	}
	node, err := app.SwitchGet(*path, *envFile, pos[0])
	if err != nil {
		return ctx.failed(err, nil, nil)
	}
	return ctx.Out.ok(node, nil, func(stdout io.Writer) {
		if node.Draining {
			fmt.Fprintf(stdout, "%s (draining)\n", node.Node)
			return
		}
		fmt.Fprintln(stdout, node.Node)
	})
}

func switchNodesCmd(ctx *cliCtx, edit func(app.EditOptions, []string) (app.EditResult, error)) int {
	fs := ctx.newFlagSet()
	opts := mutationFlags(fs)
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) == 0 {
		return ctx.usageError("want IP:PORT", "")
	}
	return ctx.runMutation(opts, func(o app.EditOptions) (app.EditResult, error) { return edit(o, pos) })
}

func switchDeleteCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	opts := mutationFlags(fs)
	ifExists := fs.Bool("if-exists", false, "accept a node the pool does not have")
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) == 0 {
		return ctx.usageError("want IP:PORT", "")
	}
	return ctx.runMutation(opts, func(o app.EditOptions) (app.EditResult, error) { return app.SwitchDelete(o, pos, *ifExists) })
}

func switchUpdateCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	opts := mutationFlags(fs)
	var up app.SwitchChanges
	appendTo := func(list *[]string) func(string) error {
		return func(s string) error {
			*list = append(*list, s)
			return nil
		}
	}
	fs.Func("add-node", "add the node `IP:PORT` to the pool (repeatable)", appendTo(&up.AddNodes))
	fs.Func("remove-node", "remove the node `IP:PORT` from the pool (repeatable)", appendTo(&up.RemoveNodes))
	fs.Func("drain-node", "drain the node `IP:PORT`, which can be one --add-node adds (repeatable)", appendTo(&up.DrainNodes))
	fs.Func("undrain-node", "bring the drained node `IP:PORT` back (repeatable)", appendTo(&up.UndrainNodes))
	port := fs.Int("carrier-port", 0, "port on each node that receives carrier traffic")
	fs.BoolVar(&up.NoCarrierPort, "no-carrier-port", false, "send carrier traffic to each node's own port")
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) != 0 {
		return ctx.usageError("takes flags only", "name the nodes with --add-node, --remove-node, --drain-node and --undrain-node")
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "carrier-port" {
			up.CarrierPort = port
		}
	})
	return ctx.runMutation(opts, func(o app.EditOptions) (app.EditResult, error) { return app.SwitchUpdate(o, up) })
}
