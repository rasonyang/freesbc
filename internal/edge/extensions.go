package edge

import (
	"slices"
	"strings"

	"github.com/emiago/sipgo/sip"

	fsip "github.com/freesbc/freesbc/internal/sip"
)

// This file keeps what the two endpoints advertise to each other honest
// about what the proxy can carry: on every request FreeSBC forwards and every
// response it relays, Allow lists only the methods in allowedMethods.
//
// Reliable provisional responses (RFC 3262) and UPDATE (RFC 3311) are end
// to end: Supported, Require, RSeq and RAck pass unchanged, as do the
// CSeq, Call-ID and tags a PRACK or UPDATE is matched by, and FreeSBC never
// generates a reliable provisional itself.

// sanitizeExtensions applies the Allow rule above to a message about to be
// forwarded or relayed. Nothing changes when every listed method is allowed.
// Otherwise all Allow headers are replaced by one, or by none when no method
// is left.
func sanitizeExtensions(m fsip.Editable) {
	var found []sip.Header
	var kept []string
	dropped := false
	for _, h := range m.Headers() {
		if !strings.EqualFold(h.Name(), "Allow") {
			continue
		}
		found = append(found, h)
		for _, tok := range strings.Split(h.Value(), ",") {
			tok = strings.TrimSpace(tok)
			switch {
			case tok == "":
			case slices.ContainsFunc(allowedMethods, func(a string) bool { return strings.EqualFold(a, tok) }):
				kept = append(kept, tok)
			default:
				dropped = true
			}
		}
	}
	if !dropped {
		return
	}
	for _, h := range found {
		m.RemoveHeader(h.Name())
	}
	if len(kept) > 0 {
		m.AppendHeader(sip.NewHeader("Allow", strings.Join(kept, ", ")))
	}
}
