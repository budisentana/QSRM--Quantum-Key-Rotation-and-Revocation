package qsrm2

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/budisentana/qsrm/adapters/qsam/pki"
	"github.com/budisentana/qsrm/adapters/qtim"
	"github.com/budisentana/qsrm/controlplane"
	"github.com/budisentana/qsrm/experiments/lab"
)

// QSRM2b: emergency rotation with pre-issued tokens. Before the rotation the
// next key exists and is published, all verifiers know it, and every client
// holds one token under it. A client whose token is rejected as revoked
// takes the held token and does not ask the issuer.

// standby is a Rotator whose next key was made in advance.
type standby struct {
	*cluster
	next controlplane.KeyInfo
}

func (s *standby) Generate(context.Context) (controlplane.KeyInfo, error) { return s.next, nil }

// prepare makes and publishes the next key and gives every edge a token under
// it; it returns the time the issuer took for the tokens. It runs without
// load.
//
// QTIM's issuer signs with its active key only. QTIM is used unmodified, so
// the next key is activated for the pre-issuance and the current one again
// afterwards. Nothing else asks for tokens in between: every client has a
// valid one.
func (s *standby) prepare(ctx context.Context, m *mesh, keys *controlplane.Keys, sets []*qtim.KeySet, current string) time.Duration {
	s.next = lab.Must1(s.cluster.Generate(ctx))
	s.next.Status = controlplane.StatusPublished
	keys.Put(s.next)
	for _, ks := range sets {
		for !ks.Has(s.next.Kid) {
			time.Sleep(time.Millisecond)
		}
	}
	issued := m.renewal.Load()
	lab.Must(s.Activate(ctx, s.next.Kid))
	t0 := time.Now()
	var wg sync.WaitGroup
	for _, e := range m.edges {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(ctx, give)
			defer cancel()
			tok := lab.Must1(s.issue(ctx, e.from, e.to, tokenTTL))
			if kid := lab.Must1(kidOf(tok)); kid != s.next.Kid {
				lab.Must(fmt.Errorf("pre-issued token is under %s, not the next key %s", kid, s.next.Kid))
			}
			e.held.Store(&tok)
		}()
	}
	wg.Wait()
	d := time.Since(t0)
	lab.Must(s.Activate(ctx, current))
	if m.renewal.Load() != issued {
		lab.Must(fmt.Errorf("a client fetched a token during the pre-issuance"))
	}
	return d
}

func kidOf(tok string) (string, error) {
	h, _, _ := strings.Cut(tok, ".")
	b, err := base64.RawURLEncoding.DecodeString(h)
	var d struct{ Kid string }
	if err == nil {
		err = json.Unmarshal(b, &d)
	}
	return d.Kid, err
}

// RunPreissued is QSRM2b: QSRM2's mesh, loads and token issuers.
// credentials_issued counts requests to the issuer after the revocation.
func RunPreissued(o *lab.Out, reps int, quick bool) {
	p := lab.Must1(pki.New(false))
	raw := o.Table("rotations.csv", "issuer", "load", "rate_rps", "rep", "prepare_ms", "recover_all_ms", "recover_first_ms",
		"rejected_revoked", "rejected_stale", "rejected_unknown_key", "failed_rpcs", "credentials_issued", "issue_window_ms", "p99_before_ms", "p99_after_ms", "max_after_ms",
		"preissue_ms", "switched_to_held")
	measure(o, raw, p, reps, quick, true, append(cols[:len(cols):len(cols)], col{"preissue", "ms"}, col{"switched", "pairs"}))
}
