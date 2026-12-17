package edge

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/freesbc/freesbc/internal/config"
)

// tlsCheckInterval is how often the background check re-reads the top-level
// tls cert and key files from disk to apply a renewal.
const tlsCheckInterval = 10 * time.Minute

// TLSCertInfo is the served top-level tls leaf, when it was loaded, which
// listeners use it, and the cached outcome of the last periodic disk check.
type TLSCertInfo struct {
	Leaf        *x509.Certificate
	LoadedAt    time.Time
	Users       []string
	DiskDiffers bool
	DiskError   string
}

type tlsSnapshot struct {
	cert     *tls.Certificate
	loadedAt time.Time
}

type tlsDiskState struct {
	differs bool
	err     string
}

// tlsHolder owns the top-level tls certificate pair shared by the edge's tls
// and wss listeners and the remote admin HTTPS listener. Handshakes read the
// current pair through an atomic pointer (getCertificate); a periodic check
// reloads the pair from disk and swaps the pointer when the certificate chain
// changes. Paths come from the startup snapshot (restart-only).
type tlsHolder struct {
	certFile string
	keyFile  string
	log      *slog.Logger

	snap atomic.Pointer[tlsSnapshot]

	mu      sync.Mutex
	users   []string
	disk    tlsDiskState
	lastErr string
}

func newTLSHolder(cfg *config.TLSConfig, log *slog.Logger) *tlsHolder {
	if cfg == nil {
		return nil
	}
	return &tlsHolder{
		certFile: cfg.Cert,
		keyFile:  cfg.Key,
		log:      log,
	}
}

// tlsUserOrder gives a deterministic order for Users regardless of whether
// edge listeners or the admin listener call use first during startup.
var tlsUserOrder = map[string]int{"tls": 0, "wss": 1, "admin": 2}

// use loads the top-level tls pair on first call, records user as a listener
// using it, and returns the GetCertificate callback for tls.Config. Safe for
// concurrent calls from edge and admin startup. A failure on first load leaves
// nothing loaded and returns the error.
func (h *tlsHolder) use(user string) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.snap.Load() == nil {
		cert, err := LoadTLSPair(h.certFile, h.keyFile)
		if err != nil {
			return nil, err
		}
		h.snap.Store(&tlsSnapshot{cert: &cert, loadedAt: time.Now()})
	}
	if !slices.Contains(h.users, user) {
		h.users = append(h.users, user)
		slices.SortFunc(h.users, func(a, b string) int {
			oa, oka := tlsUserOrder[a]
			ob, okb := tlsUserOrder[b]
			if oka && okb {
				return oa - ob
			}
			if oka != okb {
				if oka {
					return -1
				}
				return 1
			}
			if a < b {
				return -1
			}
			if a > b {
				return 1
			}
			return 0
		})
	}
	return h.getCertificate, nil
}

// getCertificate is the tls.Config.GetCertificate callback. Leave
// tls.Config.Certificates empty when using it so clients that send no SNI
// also receive the current certificate after a rotation.
func (h *tlsHolder) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s := h.snap.Load()
	if s == nil {
		return nil, errors.New("tls certificate not loaded")
	}
	return s.cert, nil
}

// info returns the served leaf and the cached disk-check outcome without
// reading any file.
func (h *tlsHolder) info() TLSCertInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.snap.Load()
	if s == nil {
		return TLSCertInfo{}
	}
	return TLSCertInfo{
		Leaf:        s.cert.Leaf,
		LoadedAt:    s.loadedAt,
		Users:       append([]string(nil), h.users...),
		DiskDiffers: h.disk.differs,
		DiskError:   h.disk.err,
	}
}

// check loads the pair from disk and swaps it in when the full certificate
// chain differs from the served one. If no listener has loaded the pair yet,
// check does nothing. On failure the served certificate stays unchanged and
// the cached disk state records whether the cert file itself holds a different
// valid chain; the failure is logged at Warn only when the error changes.
func (h *tlsHolder) check() {
	h.mu.Lock()
	defer h.mu.Unlock()
	cur := h.snap.Load()
	if cur == nil {
		h.disk = tlsDiskState{}
		h.lastErr = ""
		return
	}
	next, err := LoadTLSPair(h.certFile, h.keyFile)
	if err == nil {
		h.disk = tlsDiskState{}
		h.lastErr = ""
		if sameCertChain(cur.cert.Certificate, next.Certificate) {
			return
		}
		h.snap.Store(&tlsSnapshot{cert: &next, loadedAt: time.Now()})
		subject := next.Leaf.Subject.CommonName
		if subject == "" {
			subject = next.Leaf.Subject.String()
		}
		h.log.Info("TLS certificate reloaded",
			"subject", subject,
			"not_after", next.Leaf.NotAfter.UTC().Format(time.RFC3339),
			"cert_file", h.certFile)
		return
	}
	errStr := err.Error()
	diskChain, certErr := certChainOnDisk(h.certFile)
	differs := certErr == nil && !sameCertChain(cur.cert.Certificate, diskChain)
	h.disk = tlsDiskState{differs: differs, err: errStr}
	if errStr != h.lastErr {
		h.lastErr = errStr
		h.log.Warn("TLS certificate reload failed; keeping current certificate",
			"err", errStr, "cert_file", h.certFile)
	}
}

// run periodically checks the files on disk until ctx is done.
func (h *tlsHolder) run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = tlsCheckInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.check()
		}
	}
}

// sameCertChain reports whether two DER certificate chains are identical
// (leaf and every intermediate, in order).
func sameCertChain(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// certChainOnDisk reads path and parses every CERTIFICATE PEM block it holds.
// An unreadable file, a file with no certificate, or any unparsable
// certificate block is an error.
func certChainOnDisk(path string) ([][]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var chain [][]byte
	for {
		var blk *pem.Block
		blk, data = pem.Decode(data)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
			return nil, err
		}
		chain = append(chain, blk.Bytes)
	}
	if len(chain) == 0 {
		return nil, fmt.Errorf("no certificate in %s", path)
	}
	return chain, nil
}
