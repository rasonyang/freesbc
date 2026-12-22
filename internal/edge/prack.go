package edge

import (
	"github.com/emiago/sipgo/sip"

	fsip "github.com/freesbc/freesbc/internal/sip"
)

// onPrackUpdate admits a PRACK (RFC 3262) or UPDATE (RFC 3311) and hands it
// to onInDialog. RAck, RSeq and CSeq are end-to-end values and are not
// rewritten.
//
// Both are valid in an early dialog (a reliable 18x is PRACKed before any
// 2xx), so directionFor looks among the early forks too. Both are refused
// with 481 unless a dialog FreeSBC holds matches the tags: there is no
// fallback by hashing.
//
// A PRACK that carries SDP is the answer to the offer of a reliable 18x in an
// offerless INVITE (offerless.go). One that answers no pending offer would be
// a new offer, which is not handled (UPDATE serves that): it is answered 488
// and the dialog is left untouched. A body-less PRACK is forwarded whatever is
// owed; the answer may still arrive in the ACK.
func (s *Server) onPrackUpdate(req *sip.Request, tx sip.ServerTransaction, in inbound) {
	if fsip.ToTag(req) == "" {
		s.reject(req, tx, 481, "Call/Transaction Does Not Exist")
		return
	}
	from, _, _, d, ok := s.directionFor(s.carriers.snapshot(), req, in.private())
	if !ok || d == nil {
		s.reject(req, tx, 481, "Call/Transaction Does Not Exist")
		return
	}
	if req.Method == sip.PRACK && len(req.Body()) > 0 && d.owedForPrack(req, from.plane) == nil {
		s.reject(req, tx, 488, "Not Acceptable Here")
		return
	}
	s.onInDialog(req, tx, in)
}
