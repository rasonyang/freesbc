package media

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// A leg whose ICE never connects fails during establishment; pion's Failed
// state fires while the leg is still establishing, which must stay
// CloseLegFailed (mapped to dtls_failure in the edge), not CloseICEFailed.
func TestWebRTCSessionICEFailedDuringEstablishmentStaysLegFailed(t *testing.T) {
	pubPool := testPlanePool(t, "public", 24000, 24019)
	privPool := testPlanePool(t, "private", 24020, 24039)
	id, err := ProcessDTLSIdentity()
	if err != nil {
		t.Fatal(err)
	}
	leg, err := NewWebRTCLeg(pubPool, WebRTCLegConfig{
		AdvertisedIP:           netip.MustParseAddr("127.0.0.1"),
		RemoteUfrag:            "abcd",
		RemotePwd:              "0123456789abcdef012345",
		Identity:               id,
		ICEDisconnectedTimeout: 100 * time.Millisecond,
		ICEFailedTimeout:       100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := NewWebRTCSession(leg, privPool, WebRTCSessionConfig{Timeout: time.Minute})
	if err != nil {
		_ = leg.Close()
		t.Fatal(err)
	}
	defer sess.Close()

	leg.Start(context.Background(), 600*time.Millisecond)
	err = sess.Start(context.Background())
	if err == nil {
		t.Fatal("session started with an ICE leg nobody connected to")
	}
	if !errors.Is(err, ErrICEFailed) {
		t.Errorf("Start error = %v, want ErrICEFailed", err)
	}
	if got := sess.Cause(); got != CloseLegFailed {
		t.Errorf("Cause = %v, want CloseLegFailed (not CloseICEFailed)", got)
	}
	select {
	case <-sess.Done():
	default:
		t.Fatal("failed session never closed")
	}
	if inUse, _ := pubPool.Stats(); inUse != 0 {
		t.Errorf("public pool leaked %d ports", inUse)
	}
	if inUse, _ := privPool.Stats(); inUse != 0 {
		t.Errorf("private pool leaked %d ports", inUse)
	}
}
