package interceptor

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/qsrmpb"
	"github.com/budisentana/qsrm/wire"
)

// Syncer keeps a State up to date: by push (Subscribe, V3) or, with Pull
// set, by polling Range (V2).
type Syncer struct {
	State *State
	// Dial returns a new connection to the control plane. After a failure the
	// old one is closed and Dial is called again: a partitioned TCP
	// connection can stay silent for minutes.
	Dial func(ctx context.Context) (*grpc.ClientConn, error)
	Pull time.Duration
	GMax uint64 // 0: 256
	// Watchdog is how long push waits for the next epoch before it
	// reconnects, and the timeout of every other call. 0: 3 s, three
	// heartbeats.
	Watchdog time.Duration
	OnError  func(error)
}

const (
	backoffMin = 50 * time.Millisecond
	backoffMax = time.Second
)

// Run returns when ctx ends.
func (s *Syncer) Run(ctx context.Context) {
	if s.GMax == 0 {
		s.GMax = DefaultGMax
	}
	if s.Watchdog == 0 {
		s.Watchdog = 3 * time.Second
	}
	backoff := backoffMin
	for ctx.Err() == nil {
		before := s.State.Position().Last
		err := s.connect(ctx)
		if ctx.Err() != nil {
			return
		}
		if s.OnError != nil {
			s.OnError(err)
		}
		if s.State.Position().Last > before {
			backoff = backoffMin
		}
		sleep(ctx, backoff)
		backoff = min(2*backoff, backoffMax)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// connect uses one connection until it fails.
func (s *Syncer) connect(ctx context.Context) error {
	cc, err := s.Dial(ctx)
	if err != nil {
		return err
	}
	defer cc.Close()
	cl := qsrmpb.NewRevocationClient(cc)
	if s.Pull > 0 {
		for {
			next := time.Now().Add(s.Pull)
			if err := s.catchUp(ctx, cl, 0); err != nil {
				return err
			}
			if sleep(ctx, time.Until(next)); ctx.Err() != nil {
				return ctx.Err()
			}
		}
	}
	for {
		err := s.subscribe(ctx, cl)
		if status.Code(err) != codes.OutOfRange {
			return err
		}
		if err := s.snapshot(ctx, cl); err != nil {
			return err
		}
	}
}

func (s *Syncer) subscribe(ctx context.Context, cl qsrmpb.RevocationClient) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	dog := time.AfterFunc(s.Watchdog, func() { cancel(errSilent) })
	defer dog.Stop()
	st, err := cl.Subscribe(ctx, &qsrmpb.SubscribeRequest{FromEpoch: s.State.Position().Last + 1}, grpc.MaxCallRecvMsgSize(wire.MaxMsg))
	if err != nil {
		return err
	}
	for {
		m, err := st.Recv()
		if err != nil {
			if c := context.Cause(ctx); c == errSilent {
				return c
			}
			return err
		}
		dog.Reset(s.Watchdog)
		e, err := wire.EpochFromProto(m)
		if err != nil {
			return err
		}
		err = s.apply(ctx, e)
		if errors.Is(err, epoch.ErrGap) {
			if err = s.catchUp(ctx, cl, e.Number); err == nil {
				err = s.apply(ctx, e)
			}
		}
		if err != nil && !errors.Is(err, epoch.ErrOld) {
			return err
		}
		dog.Reset(s.Watchdog)
	}
}

var errSilent = errors.New("qsrm: no epoch from the control plane")

// apply waits out an epoch that is too far in the future for this clock:
// skipping it is not allowed. State raises the alarm and, by default,
// rejects RPCs meanwhile (Section 6.6).
func (s *Syncer) apply(ctx context.Context, e *epoch.Epoch) error {
	for {
		err := s.State.Apply(e)
		if !errors.Is(err, epoch.ErrFuture) {
			return err
		}
		if sleep(ctx, 100*time.Millisecond); ctx.Err() != nil {
			return err
		}
	}
}

// catchUp fetches the epochs after the current one, up to but excluding
// before (0: all), with Range or, for a gap above G_max, with Snapshot.
func (s *Syncer) catchUp(ctx context.Context, cl qsrmpb.RevocationClient, before uint64) error {
	from := s.State.Position().Last + 1
	var to uint64
	if before > 0 {
		to = before - 1
		if to-from+1 > s.GMax {
			return s.snapshot(ctx, cl)
		}
	}
	rctx, cancel := context.WithTimeout(ctx, s.Watchdog)
	defer cancel()
	l, err := cl.Range(rctx, &qsrmpb.RangeRequest{FromEpoch: from, ToEpoch: to}, grpc.MaxCallRecvMsgSize(wire.MaxMsg))
	if status.Code(err) == codes.OutOfRange {
		return s.snapshot(ctx, cl)
	}
	if err != nil {
		return err
	}
	for _, m := range l.GetEpochs() {
		e, err := wire.EpochFromProto(m)
		if err == nil {
			err = s.apply(ctx, e)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Syncer) snapshot(ctx context.Context, cl qsrmpb.RevocationClient) error {
	ctx, cancel := context.WithTimeout(ctx, s.Watchdog)
	defer cancel()
	m, err := cl.Snapshot(ctx, &qsrmpb.SnapshotRequest{}, grpc.MaxCallRecvMsgSize(wire.MaxMsg))
	if err != nil {
		return err
	}
	sn, err := wire.SnapshotFromProto(m)
	if err != nil {
		return err
	}
	if err := s.State.ApplySnapshot(sn); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	return nil
}
