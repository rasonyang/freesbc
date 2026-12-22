package sip

import (
	"crypto/rand"
	"encoding/base64"
)

// randomToken returns n bytes of CSPRNG output in URL-safe base64.
//
// It panics when crypto/rand fails: every value made here is worth something
// only because it cannot be guessed, so a fallback to anything predictable
// would be worse than stopping.
func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("sip: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// NewBranch generates an RFC 3261 §8.1.1.7 branch parameter, magic cookie
// included.
func NewBranch() string { return "z9hG4bK" + randomToken(12) }

// NewToken generates an opaque, unguessable identifier for FreeSBC's own use.
func NewToken() string { return randomToken(12) }
