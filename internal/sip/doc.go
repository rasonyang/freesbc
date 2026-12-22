// Package sip holds the SIP protocol primitives the FreeSBC edge needs.
//
// It imports nothing from this module: everything here follows the RFCs and
// sipgo's parser with no policy of its own. Anything that encodes what THIS
// SBC decides — which codecs it relays, which peers it trusts, how it routes —
// belongs in the package that decides it.
package sip
