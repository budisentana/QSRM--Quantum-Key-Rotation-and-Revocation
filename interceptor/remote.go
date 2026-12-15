package interceptor

import (
	"context"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/qsrmpb"
)

// RemoteChecker asks the control plane on every RPC (strategy V4, the
// introspection-style baseline). Open streams are checked once only. If the
// control plane cannot be reached, the RPC is rejected.
type RemoteChecker struct {
	Client qsrmpb.RevocationClient
	// Cache keeps answers for this long; 0 asks every time.
	Cache time.Duration

	mu   sync.Mutex
	seen map[Subject]answer
}

type answer struct {
	revoked bool
	until   time.Time
}

func (r *RemoteChecker) Check(ctx context.Context, sub Subject) error {
	sub.SID = ""
	now := time.Now()
	if r.Cache > 0 {
		r.mu.Lock()
		a, ok := r.seen[sub]
		r.mu.Unlock()
		if ok && now.Before(a.until) {
			return verdict(a.revoked)
		}
	}
	var req qsrmpb.CheckRequest
	for _, c := range []struct {
		t  epoch.Type
		id string
	}{{epoch.TypeKey, sub.KeyID}, {epoch.TypeToken, sub.JTI}, {epoch.TypeCred, sub.Cred}} {
		if c.id != "" {
			req.Candidates = append(req.Candidates, &qsrmpb.Entry{Type: uint32(c.t), Id: []byte(c.id)})
		}
	}
	resp, err := r.Client.Check(ctx, &req)
	if err != nil || len(resp.GetRevoked()) != len(req.Candidates) {
		return status.Error(codes.Unavailable, "qsrm: revocation check failed")
	}
	a := answer{until: now.Add(r.Cache)}
	for _, v := range resp.GetRevoked() {
		a.revoked = a.revoked || v
	}
	if r.Cache > 0 {
		r.mu.Lock()
		if r.seen == nil || len(r.seen) > 100_000 {
			r.seen = map[Subject]answer{}
		}
		r.seen[sub] = a
		r.mu.Unlock()
	}
	return verdict(a.revoked)
}

func verdict(revoked bool) error {
	if revoked {
		return errRevoked
	}
	return nil
}

func (r *RemoteChecker) Open(ctx context.Context, sub Subject, _ func(error)) (func(), error) {
	return func() {}, r.Check(ctx, sub)
}
