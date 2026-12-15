package interceptor

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/budisentana/qsrm/controlplane"
	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/qsrmpb"
	"github.com/budisentana/qsrm/wire"
)

// Test tokens are "kid/jti"; "bad" fails the token check itself.
func testAuth(ctx context.Context, _ string) (Subject, error) {
	tok := BearerToken(ctx)
	kid, jti, ok := strings.Cut(tok, "/")
	if !ok {
		return Subject{}, errors.New("no token")
	}
	return Subject{KeyID: kid, JTI: jti}, nil
}

func serve(t testing.TB, opts []grpc.ServerOption, reg func(*grpc.Server)) func(context.Context) (*grpc.ClientConn, error) {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer(opts...)
	reg(gs)
	go gs.Serve(lis)
	t.Cleanup(gs.Stop)
	return func(context.Context) (*grpc.ClientConn, error) {
		return grpc.NewClient("passthrough:///x", grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	}
}

func dialT(t testing.TB, d func(context.Context) (*grpc.ClientConn, error)) *grpc.ClientConn {
	t.Helper()
	cc, err := d(bg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	return cc
}

func withTok(tok string) context.Context {
	ctx, cancel := context.WithTimeout(bg, 10*time.Second)
	_ = cancel
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tok)
}

func TestGuard(t *testing.T) {
	f, c := newFeed(t), newClock(1000)
	s := newState(t, f, c, nil)
	apply(t, s, f.next(1000, ent(epoch.TypeToken, "dead", 2000)))
	g := &Guard{Auth: testAuth, Checker: s}
	cl := healthpb.NewHealthClient(dialT(t, serve(t, g.ServerOptions(), func(gs *grpc.Server) {
		healthpb.RegisterHealthServer(gs, health.NewServer())
	})))
	call := func(tok string) (Reason, codes.Code) {
		var tr metadata.MD
		_, err := cl.Check(withTok(tok), &healthpb.HealthCheckRequest{}, grpc.Trailer(&tr))
		return TrailerReason(tr), status.Code(err)
	}
	if r, code := call("k/ok"); r != "" || code != codes.OK {
		t.Fatal(r, code)
	}
	if r, code := call("k/dead"); r != Revoked || code != codes.Unauthenticated {
		t.Fatal(r, code)
	}
	if r, code := call("bad"); r != "" || code != codes.Unauthenticated {
		t.Fatal(r, code)
	}

	// Two open streams: only the revoked one ends, with reason and code.
	w1, err := cl.Watch(withTok("k/one"), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	w2, err := cl.Watch(withTok("k/two"), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []healthpb.Health_WatchClient{w1, w2} {
		if _, err := w.Recv(); err != nil {
			t.Fatal(err)
		}
	}
	apply(t, s, f.next(1000, ent(epoch.TypeToken, "one", 2000)))
	if _, err := w1.Recv(); status.Code(err) != codes.Unauthenticated || TrailerReason(w1.Trailer()) != Revoked {
		t.Fatalf("%v, trailer %v", err, w1.Trailer())
	}
	if n := s.Streams(); n != 1 {
		t.Fatalf("%d streams", n)
	}
	c.advance(time.Minute)
	if r, code := call("k/ok"); r != Stale || code != codes.Unauthenticated {
		t.Fatal(r, code)
	}
}

// A handler that never looks at its context must not keep a revoked stream
// open.
func TestStreamCancelledDespiteStuckHandler(t *testing.T) {
	f, c := newFeed(t), newClock(1000)
	s := newState(t, f, c, nil)
	apply(t, s, f.next(1000))
	started, ended := make(chan struct{}), make(chan error, 1)
	stuck := func(_ any, ss grpc.ServerStream) error {
		close(started)
		err := ss.RecvMsg(&healthpb.HealthCheckRequest{}) // the client never sends
		ended <- err
		return err
	}
	desc := &grpc.ServiceDesc{ServiceName: "t.Stuck", HandlerType: (*any)(nil),
		Streams: []grpc.StreamDesc{{StreamName: "Go", Handler: stuck, ClientStreams: true, ServerStreams: true}}}
	g := &Guard{Auth: testAuth, Checker: s}
	cc := dialT(t, serve(t, g.ServerOptions(), func(gs *grpc.Server) { gs.RegisterService(desc, nil) }))
	st, err := cc.NewStream(withTok("k/x"), &desc.Streams[0], "/t.Stuck/Go")
	if err != nil {
		t.Fatal(err)
	}
	<-started
	apply(t, s, f.next(1000, ent(epoch.TypeToken, "x", 2000)))
	if err := st.RecvMsg(&healthpb.HealthCheckResponse{}); status.Code(err) != codes.Unauthenticated {
		t.Fatal(err)
	}
	select {
	case err := <-ended:
		if err == nil || err == io.EOF {
			t.Fatalf("handler saw %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler still blocked")
	}
}

// fakeCP serves a scripted Revocation service.
type fakeCP struct {
	qsrmpb.UnimplementedRevocationServer
	log      []*epoch.Epoch // epoch i+1 at index i
	skip     map[uint64]bool
	oldest   uint64
	snap     *epoch.Snapshot
	mu       sync.Mutex
	calls    []string
	gapRange atomic.Int64
}

func (f *fakeCP) called(s string) { f.mu.Lock(); f.calls = append(f.calls, s); f.mu.Unlock() }
func (f *fakeCP) saw(s string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == s {
			return true
		}
	}
	return false
}

func (f *fakeCP) Subscribe(r *qsrmpb.SubscribeRequest, st grpc.ServerStreamingServer[qsrmpb.Epoch]) error {
	f.called("subscribe")
	if r.FromEpoch < f.oldest {
		return status.Error(codes.OutOfRange, "old")
	}
	for _, e := range f.log[r.FromEpoch-1:] {
		if !f.skip[e.Number] {
			if err := st.Send(wire.EpochToProto(e)); err != nil {
				return err
			}
		}
	}
	<-st.Context().Done()
	return nil
}

func (f *fakeCP) Range(_ context.Context, r *qsrmpb.RangeRequest) (*qsrmpb.EpochList, error) {
	f.called("range")
	if r.FromEpoch < f.oldest {
		return nil, status.Error(codes.OutOfRange, "old")
	}
	to := r.ToEpoch
	if to == 0 {
		to = uint64(len(f.log))
	}
	out := &qsrmpb.EpochList{}
	for n := r.FromEpoch; n <= to; n++ {
		out.Epochs = append(out.Epochs, wire.EpochToProto(f.log[n-1]))
	}
	return out, nil
}

func (f *fakeCP) Snapshot(context.Context, *qsrmpb.SnapshotRequest) (*qsrmpb.SnapshotMsg, error) {
	f.called("snapshot")
	return wire.SnapshotToProto(f.snap), nil
}

func eventually(t testing.TB, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("never happened: %s", what)
}

func TestGapTriggersRangeThenSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name   string
		skip   []uint64
		oldest uint64
		gmax   uint64
		snap   bool
		ranged bool
	}{
		{"small gap: range", []uint64{4, 5}, 1, 256, false, true},
		{"gap above G_max: snapshot", []uint64{4, 5, 6, 7}, 1, 3, true, false},
		{"range no longer kept: snapshot", []uint64{4, 5}, 0, 256, true, true},
		{"start-up behind the kept epochs: snapshot", nil, 5, 256, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c := newFeed(t), newClock(1000)
			cp := &fakeCP{skip: map[uint64]bool{}, oldest: tc.oldest}
			for i := range 10 {
				cp.log = append(cp.log, f.next(1000, ent(epoch.TypeToken, string(rune('a'+i)), 2000)))
				if i == 8 { // a snapshot at epoch 9
					var all []epoch.Entry
					for _, e := range cp.log {
						all = append(all, e.Entries...)
					}
					var err error
					if cp.snap, err = epoch.SignSnapshot(f.s, f.ch.Last, f.ch.Hash, all); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, n := range tc.skip {
				cp.skip[n] = true
			}
			if tc.oldest == 0 { // Range fails, Subscribe does not
				cp.oldest = 1
			}
			srv := qsrmpb.RevocationServer(cp)
			if tc.oldest == 0 {
				srv = rangeGone{cp}
			}
			s := newState(t, f, c, nil)
			sy := &Syncer{State: s, GMax: tc.gmax, Dial: serve(t, nil, func(gs *grpc.Server) { qsrmpb.RegisterRevocationServer(gs, srv) })}
			ctx, cancel := context.WithCancel(bg)
			defer cancel()
			go sy.Run(ctx)
			eventually(t, "caught up", func() bool { return s.Position().Last == 10 })
			for i := range 10 { // no revocation was skipped
				wantReason(t, s.Check(bg, Subject{JTI: string(rune('a' + i))}), Revoked)
			}
			if cp.saw("snapshot") != tc.snap || cp.saw("range") != tc.ranged {
				t.Fatalf("calls %v", cp.calls)
			}
		})
	}
}

type rangeGone struct{ *fakeCP }

func (r rangeGone) Range(context.Context, *qsrmpb.RangeRequest) (*qsrmpb.EpochList, error) {
	r.called("range")
	return nil, status.Error(codes.OutOfRange, "old")
}

func realCP(t testing.TB, f *feed, cfg controlplane.Config) (*controlplane.CP, func(context.Context) (*grpc.ClientConn, error)) {
	t.Helper()
	cfg.Signer = f.s
	cp, err := controlplane.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cp.Close)
	return cp, serve(t, nil, func(gs *grpc.Server) { cp.Register(gs) })
}

func TestSyncPushAndPull(t *testing.T) {
	for _, pull := range []time.Duration{0, 20 * time.Millisecond} {
		f := newFeed(t)
		cp, d := realCP(t, f, controlplane.Config{TBatch: 5 * time.Millisecond, THB: 50 * time.Millisecond})
		s := NewState(Config{Trust: f.trust()})
		defer s.Close()
		ctx, cancel := context.WithCancel(bg)
		defer cancel()
		go (&Syncer{State: s, Dial: d, Pull: pull}).Run(ctx)
		eventually(t, "fresh", func() bool { return s.Check(bg, tokA) == nil })
		if _, err := cp.Revoke([]epoch.Entry{ent(epoch.TypeToken, "jti-a", uint64(time.Now().Unix()+100))}); err != nil {
			t.Fatal(err)
		}
		eventually(t, "revoked", func() bool { return ReasonOf(s.Check(bg, tokA)) == Revoked })
	}
}

// When the stream goes quiet without an error (a partition), the syncer must
// give up on the connection and dial again.
func TestSyncerRedialsOnSilence(t *testing.T) {
	f := newFeed(t)
	_, good := realCP(t, f, controlplane.Config{THB: 20 * time.Millisecond})
	silent := serve(t, nil, func(gs *grpc.Server) { qsrmpb.RegisterRevocationServer(gs, &fakeCP{oldest: 1}) })
	var n atomic.Int64
	s := NewState(Config{Trust: f.trust()})
	defer s.Close()
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	go (&Syncer{State: s, Watchdog: 100 * time.Millisecond, Dial: func(ctx context.Context) (*grpc.ClientConn, error) {
		if n.Add(1) == 1 {
			return silent(ctx)
		}
		return good(ctx)
	}}).Run(ctx)
	eventually(t, "recovered", func() bool { return s.Check(bg, tokA) == nil })
}

// Section 4.5: an epoch from the future is neither skipped nor dropped. The
// view stands still until the clock allows the epoch.
func TestSyncerWaitsOutFutureEpoch(t *testing.T) {
	f, c := newFeed(t), newClock(1000)
	cp := &fakeCP{oldest: 1, log: []*epoch.Epoch{f.next(1000), f.next(1003, ent(epoch.TypeToken, "jti-a", 9999))}}
	s := newState(t, f, c, nil)
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	go (&Syncer{State: s, Dial: serve(t, nil, func(gs *grpc.Server) { qsrmpb.RegisterRevocationServer(gs, cp) })}).Run(ctx)
	eventually(t, "first epoch", func() bool { return s.Position().Last == 1 })
	time.Sleep(150 * time.Millisecond)
	if n := s.Position().Last; n != 1 {
		t.Fatalf("applied epoch %d, 3 s in the future", n)
	}
	wantReason(t, s.Check(bg, tokB), Stale) // and meanwhile the service fails closed
	c.advance(3 * time.Second)              // the clock is corrected
	eventually(t, "revoked", func() bool { return ReasonOf(s.Check(bg, tokA)) == Revoked })
	wantReason(t, s.Check(bg, tokB), "")
}

type fakeSource struct {
	mu     sync.Mutex
	toks   []string
	issued int
}

func (s *fakeSource) Token(context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.toks[0], nil
}
func (s *fakeSource) Invalidate(tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.toks[0] == tok {
		s.toks = s.toks[1:]
		s.issued++
	}
}

func TestClientRefreshesOnRevoked(t *testing.T) {
	f, c := newFeed(t), newClock(1000)
	s := newState(t, f, c, nil)
	apply(t, s, f.next(1000, ent(epoch.TypeToken, "dead", 2000)))
	g := &Guard{Auth: testAuth, Checker: s}
	d := serve(t, g.ServerOptions(), func(gs *grpc.Server) { healthpb.RegisterHealthServer(gs, health.NewServer()) })
	src := &fakeSource{toks: []string{"k/dead", "k/new"}}
	icpt := (&Refresher{Source: src}).Unary()
	call := func() error {
		ctx, cancel := context.WithTimeout(bg, 5*time.Second)
		defer cancel()
		return icpt(ctx, healthpb.Health_Check_FullMethodName, &healthpb.HealthCheckRequest{}, &healthpb.HealthCheckResponse{}, dialT(t, d),
			func(ctx context.Context, m string, req, rep any, cc *grpc.ClientConn, o ...grpc.CallOption) error {
				return cc.Invoke(ctx, m, req, rep, o...)
			})
	}
	if err := call(); err != nil {
		t.Fatal(err)
	}
	if src.issued != 1 {
		t.Fatalf("%d refreshes", src.issued)
	}
	// Stale: retried after a backoff with the same token.
	c.advance(time.Minute)
	go func() { time.Sleep(30 * time.Millisecond); s.Apply(f.next(1060)) }()
	if err := call(); err != nil {
		t.Fatal(err)
	}
	if src.issued != 1 {
		t.Fatal("stale must not cost a new token")
	}
}
