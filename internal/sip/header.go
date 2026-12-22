package sip

import "github.com/emiago/sipgo/sip"

// Editable is a SIP message whose headers can be listed and removed. sipgo's
// Message interface has neither, though both concrete types implement them.
type Editable interface {
	sip.Message
	Headers() []sip.Header
	RemoveHeader(name string) bool
}

var (
	_ Editable = (*sip.Request)(nil)
	_ Editable = (*sip.Response)(nil)
)

// RemoveHeaders strips every header of a name.
//
// sipgo's RemoveHeader deletes only the FIRST match — the right semantics
// for popping the top Via or Route, and the wrong ones everywhere else. A
// message may legitimately carry several Contacts (a phone registering two
// devices in one REGISTER, a redirect), and leaving the extras in place
// while adding one of our own would hand the far side the endpoint's
// address alongside the SBC's, defeating the point of anchoring.
func RemoveHeaders(msg Editable, name string) {
	for msg.RemoveHeader(name) {
	}
}

// SetContact replaces every Contact header with one URI, so the Contact each
// side sees is the SBC's own, never the far endpoint's.
func SetContact(msg Editable, u sip.Uri) {
	RemoveHeaders(msg, "Contact")
	msg.AppendHeader(&sip.ContactHeader{Address: u})
}

// SetHeader replaces every header of a name, in any case, with one header
// carrying value. sipgo keeps a header it does not parse (Expires among
// them) under the name as it arrived, and its RemoveHeader matches that
// name exactly, so the names to remove are taken from GetHeaders, which
// folds case.
func SetHeader(msg Editable, name, value string) {
	for _, h := range msg.GetHeaders(name) {
		msg.RemoveHeader(h.Name())
	}
	msg.AppendHeader(sip.NewHeader(name, value))
}

// SetSDPBody replaces a message's body with an SDP one.
func SetSDPBody(msg Editable, body []byte) {
	RemoveHeaders(msg, "Content-Type")
	msg.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	msg.SetBody(body)
}
