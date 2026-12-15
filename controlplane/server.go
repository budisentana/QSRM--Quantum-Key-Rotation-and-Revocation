package controlplane

import (
	"context"
	"errors"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/qsrmpb"
	"github.com/budisentana/qsrm/wire"
)

// Register adds the Revocation and KeySet services.
func (c *CP) Register(gs grpc.ServiceRegistrar) {
	qsrmpb.RegisterRevocationServer(gs, revocationServer{c: c})
	qsrmpb.RegisterKeySetServer(gs, keySetServer{k: c.keys})
}

// RegisterAdmin adds the Admin service. It does no authorisation: expose it
// only on a listener that admits the operator alone.
func (c *CP) RegisterAdmin(gs grpc.ServiceRegistrar) {
	qsrmpb.RegisterAdminServer(gs, adminServer{c: c})
}

func rpcErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrTooOld):
		return status.Error(codes.OutOfRange, err.Error())
	case errors.Is(err, ErrInvalid):
		return status.Error(codes.InvalidArgument, err.Error())
	}
	return status.Error(codes.Unavailable, err.Error())
}

type revocationServer struct {
	qsrmpb.UnimplementedRevocationServer
	c *CP
}

func (s revocationServer) Subscribe(req *qsrmpb.SubscribeRequest, st grpc.ServerStreamingServer[qsrmpb.Epoch]) error {
	next := max(req.GetFromEpoch(), 1)
	if next > s.c.Latest()+1 {
		return status.Errorf(codes.FailedPrecondition, "epoch %d is ahead of the control plane", next)
	}
	for {
		rs, wait, err := s.c.records(next, 0)
		if err != nil {
			return rpcErr(err)
		}
		for _, r := range rs {
			if err := st.Send(r.pb); err != nil {
				return err
			}
			next++
		}
		if len(rs) > 0 {
			continue
		}
		select {
		case <-wait:
		case <-st.Context().Done():
			return st.Context().Err()
		case <-s.c.done:
			return status.Error(codes.Unavailable, "control plane stopped")
		}
	}
}

func (s revocationServer) Range(_ context.Context, req *qsrmpb.RangeRequest) (*qsrmpb.EpochList, error) {
	rs, _, err := s.c.records(req.GetFromEpoch(), req.GetToEpoch())
	if err != nil {
		return nil, rpcErr(err)
	}
	out := &qsrmpb.EpochList{Epochs: make([]*qsrmpb.Epoch, len(rs))}
	for i, r := range rs {
		out.Epochs[i] = r.pb
	}
	return out, nil
}

func (s revocationServer) Snapshot(context.Context, *qsrmpb.SnapshotRequest) (*qsrmpb.SnapshotMsg, error) {
	sn, err := s.c.Snapshot()
	if err != nil {
		return nil, rpcErr(err)
	}
	return wire.SnapshotToProto(sn), nil
}

func (s revocationServer) Check(_ context.Context, req *qsrmpb.CheckRequest) (*qsrmpb.CheckResponse, error) {
	out := &qsrmpb.CheckResponse{Revoked: make([]bool, len(req.GetCandidates()))}
	s.c.mu.RLock()
	defer s.c.mu.RUnlock()
	for i, p := range req.GetCandidates() {
		if t := p.GetType(); t <= 0xff && epoch.Type(t).Valid() {
			out.Revoked[i] = s.c.accepted.Has(epoch.Type(t), string(p.GetId()))
		}
	}
	return out, nil
}

type keySetServer struct {
	qsrmpb.UnimplementedKeySetServer
	k *Keys
}

func (s keySetServer) Get(context.Context, *qsrmpb.KeySetRequest) (*qsrmpb.KeySetDoc, error) {
	d, v := s.k.Doc()
	return &qsrmpb.KeySetDoc{Json: d, Version: v}, nil
}

// Watch sends the current document and then every new version.
func (s keySetServer) Watch(_ *qsrmpb.KeySetRequest, st grpc.ServerStreamingServer[qsrmpb.KeySetDoc]) error {
	for {
		d, v, wait := s.k.state()
		if err := st.Send(&qsrmpb.KeySetDoc{Json: d, Version: v}); err != nil {
			return err
		}
		select {
		case <-wait:
		case <-st.Context().Done():
			return st.Context().Err()
		}
	}
}

type adminServer struct {
	qsrmpb.UnimplementedAdminServer
	c *CP
}

func (s adminServer) Revoke(_ context.Context, req *qsrmpb.RevokeRequest) (*qsrmpb.RevokeResponse, error) {
	es, err := wire.EntriesFromProto(req.GetEntries())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	at, err := s.c.Revoke(es)
	if err != nil {
		return nil, rpcErr(err)
	}
	return &qsrmpb.RevokeResponse{AcceptedAtUnixNano: uint64(at.UnixNano())}, nil
}

// RotateEmergency is R2 (Section 8): the new key enters the key set as
// active, the issuer switches to it, and an epoch revokes the old key. If
// the issuer cannot make a new key, nothing is revoked and the operator can
// still revoke the key alone with Revoke.
func (s adminServer) RotateEmergency(ctx context.Context, req *qsrmpb.RotateRequest) (*qsrmpb.RotateResponse, error) {
	c, old := s.c, req.GetOldKid()
	if c.cfg.Rotator == nil {
		return nil, status.Error(codes.FailedPrecondition, "no issuer is attached")
	}
	if old == "" {
		return nil, status.Error(codes.InvalidArgument, "old_kid is required")
	}
	ki, err := c.cfg.Rotator.Generate(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "generate key: %v", err)
	}
	ki.Status = StatusActive
	setOld := func(ks []KeyInfo, status string) []KeyInfo {
		for i := range ks {
			if ks[i].Kid == old {
				ks[i].Status = status
			}
		}
		return ks
	}
	// The old key must stay acceptable until the issuer has switched:
	// clients rejected earlier would fetch another token under the old key.
	c.keys.Update(func(ks []KeyInfo) []KeyInfo { return put(setOld(ks, StatusRetiring), ki) })
	if err := c.cfg.Rotator.Activate(ctx, ki.Kid); err != nil {
		return nil, status.Errorf(codes.Unavailable, "activate key: %v", err)
	}
	from := c.Latest() + 1
	at, err := c.Revoke([]epoch.Entry{{Type: epoch.TypeKey, ID: []byte(old), NotAfter: NeverExpires}})
	if err != nil {
		return nil, rpcErr(err)
	}
	n, err := c.epochOf(ctx, from, epoch.TypeKey, old)
	if err != nil {
		return nil, err
	}
	// Only now: the signed epoch is what revokes the key (Section 5), the key
	// set follows it.
	c.keys.Update(func(ks []KeyInfo) []KeyInfo { return setOld(ks, StatusRevoked) })
	return &qsrmpb.RotateResponse{NewKid: ki.Kid, Epoch: n, AcceptedAtUnixNano: uint64(at.UnixNano())}, nil
}

// epochOf waits for the epoch, at or after from, that revokes id.
func (c *CP) epochOf(ctx context.Context, from uint64, t epoch.Type, id string) (uint64, error) {
	for {
		rs, wait, err := c.records(from, 0)
		if err != nil {
			return 0, rpcErr(err)
		}
		for _, r := range rs {
			for _, e := range r.e.Entries {
				if e.Type == t && string(e.ID) == id {
					return r.e.Number, nil
				}
			}
			from = r.e.Number + 1
		}
		if c.mu.RLock(); len(rs) == 0 && c.live.Has(t, id) { // revoked earlier
			n := c.last.Last
			c.mu.RUnlock()
			return n, nil
		}
		c.mu.RUnlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return 0, status.FromContextError(ctx.Err()).Err()
		case <-c.done:
			return 0, status.Error(codes.Unavailable, "control plane stopped")
		}
	}
}
