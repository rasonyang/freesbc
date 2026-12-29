// Package docs embeds the pages an operator needs, so that `freesbc docs`
// prints the text that matches the binary.
package docs

import "embed"

// Pages are named one by one: a pattern would also take design.md and
// performance.md, which are for contributors, and any untracked file here.
//
//go:embed admin-ui.md agent-install.md cli.md config.md edge.md homer.md
//go:embed install.md single-ip-carrier.md troubleshooting.md two-node.md
var Pages embed.FS
