package qsam

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/budisentana/qsam/qsam/credential"
	"github.com/budisentana/qsam/qsam/handshake"
	"github.com/budisentana/qsrm/adapters/qsam/pki"
	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/interceptor"
)

type env struct {
	t      *testing.T
	p      *pki.PKI
	ca1    *credential.CA
	ca2    *credential.CA
	trust  credential.TrustStore
	signer epoch.Signer
	chain  epoch.Chain
	state  *interceptor.State
	reg    *interceptor.ConnRegistry
	addr   string
}

func (e *env) apply(es ...epoch.Entry) {
	e.t.Helper()
	ep, err := epoch.Sign(e.signer, e.chain.Last+1, e.chain.Hash, uint64(time.Now().Unix()), es)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.state.Apply(ep); err != nil {
		e.t.Fatal(err)
	}
	e.chain = epoch.Chain{Last: ep.Number, Hash: ep.Hash()}
}

func (e *env) id(ca *credential.CA, name string) handshake.Identity {
	e.t.Helper()
	id, err := Enrol(ca, name, time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func setup(t *testing.T, teardown bool) *env {
	e := &env{t: t}
	var err error
	if e.p, err = pki.New(false); err != nil {
		t.Fatal(err)
	}
	e.ca1, _ = credential.NewCA("iss-1")
	e.ca2, _ = credential.NewCA("iss-2")
	e.trust = credential.TrustStore{"iss-1": e.ca1.PublicKey(), "iss-2": e.ca2.PublicKey()}
	if e.signer, err = epoch.NewSigner(epoch.AlgEd25519, "cp", nil); err != nil {
		t.Fatal(err)
	}
	cfg := interceptor.Config{Trust: epoch.TrustStore{"cp": e.signer.Public()}, Staleness: time.Minute}
	e.reg = interceptor.NewConnRegistry()
	if teardown {
		cfg.OnConnRevoked = func(c string) { e.reg.GoAway(c) }
	}
	e.state = interceptor.NewState(cfg)
	t.Cleanup(e.state.Close)
	e.apply()
	hs, err := handshake.NewServer(handshake.ServerConfig{Identity: e.id(e.ca2, "svc"), Trust: e.trust})
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer((&Server{QSAM: hs, State: e.state, Conns: e.reg}).Options(credentials.NewTLS(e.p.Server()))...)
	hs.Register(gs)
	healthpb.RegisterHealthServer(gs, health.NewServer())
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go gs.Serve(lis)
	t.Cleanup(gs.Stop)
	e.addr = lis.Addr().String()
	return e
}

func (e *env) dial(id handshake.Identity, enrol func(context.Context) (handshake.Identity, error)) (*Client, healthpb.HealthClient, *grpc.ClientConn) {
	e.t.Helper()
	c, err := NewClient(handshake.ClientConfig{Identity: id, Trust: e.trust, ServerID: "svc"}, enrol)
	if err != nil {
		e.t.Fatal(err)
	}
	cc, err := grpc.NewClient(e.addr, c.DialOptions(credentials.NewTLS(e.p.Client()))...)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { cc.Close() })
	return c, healthpb.NewHealthClient(cc), cc
}

func tctx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func check(ctx context.Context, cl healthpb.HealthClient) (local string, r interceptor.Reason, code codes.Code) {
	var p peer.Peer
	var tr metadata.MD
	_, err := cl.Check(ctx, &healthpb.HealthCheckRequest{}, grpc.Peer(&p), grpc.Trailer(&tr))
	if p.LocalAddr != nil {
		local = p.LocalAddr.String()
	}
	return local, interceptor.TrailerReason(tr), status.Code(err)
}

func TestRevokedCredentialEvictsSession(t *testing.T) {
	e := setup(t, false)
	ctx := tctx(t)
	idA, idB := e.id(e.ca1, "a"), e.id(e.ca1, "b")
	_, a, _ := e.dial(idA, nil)
	_, b, _ := e.dial(idB, nil)
	if _, _, c := check(ctx, a); c != codes.OK {
		t.Fatal(c)
	}
	if _, _, c := check(ctx, b); c != codes.OK {
		t.Fatal(c)
	}
	w, err := a.Watch(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Recv(); err != nil {
		t.Fatal(err)
	}
	ent, err := CredentialEntry(idA.Credential)
	if err != nil {
		t.Fatal(err)
	}
	e.apply(ent)
	if _, err := w.Recv(); status.Code(err) != codes.Unauthenticated || interceptor.TrailerReason(w.Trailer()) != interceptor.Revoked {
		t.Fatalf("stream: %v", err)
	}
	if _, r, c := check(ctx, a); c != codes.Unauthenticated || r != interceptor.Revoked {
		t.Fatal("session survived", r, c)
	}
	if _, _, c := check(ctx, b); c != codes.OK {
		t.Fatal("another credential was hit", c)
	}
	// A new connection cannot use the credential either.
	_, a2, _ := e.dial(idA, nil)
	if _, _, c := check(ctx, a2); c != codes.Unauthenticated {
		t.Fatal("new handshake with a revoked credential", c)
	}
}

func TestIssuerKeyRevocationReenrols(t *testing.T) {
	e := setup(t, false)
	ctx := tctx(t)
	var enrols atomic.Int64
	_, a, _ := e.dial(e.id(e.ca1, "a"), func(context.Context) (handshake.Identity, error) {
		enrols.Add(1)
		return Enrol(e.ca2, "a", time.Hour)
	})
	before, _, c := check(ctx, a)
	if c != codes.OK {
		t.Fatal(c)
	}
	e.apply(epoch.Entry{Type: epoch.TypeKey, ID: []byte("iss-1"), NotAfter: 1 << 62})
	done := make(chan codes.Code, 10)
	for range 10 {
		go func() { _, _, c := check(ctx, a); done <- c }()
	}
	for range 10 {
		if c := <-done; c != codes.OK {
			t.Fatal("not recovered", c)
		}
	}
	if enrols.Load() != 1 {
		t.Fatalf("%d enrolments", enrols.Load())
	}
	if after, _, _ := check(ctx, a); after != before {
		t.Fatal("recovery should not need a new connection")
	}
}

// Open question 1 of the spec: QSAM accepts a different credential in a
// rekey on the same TLS connection, with no change to QSAM.
func TestInBandRotation(t *testing.T) {
	e := setup(t, false)
	ctx := tctx(t)
	old := e.id(e.ca1, "a")
	cl, a, cc := e.dial(old, nil)
	before, _, _ := check(ctx, a)
	if err := cl.Rotate(ctx, cc, e.id(e.ca1, "a")); err != nil {
		t.Fatal(err)
	}
	ent, _ := CredentialEntry(old.Credential)
	e.apply(ent)
	after, r, c := check(ctx, a)
	if c != codes.OK || after != before {
		t.Fatal(r, c, after != before)
	}
}

func TestTeardownAndReconnect(t *testing.T) {
	e := setup(t, true)
	ctx := tctx(t)
	old := e.id(e.ca1, "a")
	_, a, _ := e.dial(old, func(context.Context) (handshake.Identity, error) { return Enrol(e.ca1, "a", time.Hour) })
	before, _, _ := check(ctx, a)
	ent, _ := CredentialEntry(old.Credential)
	e.apply(ent)
	time.Sleep(50 * time.Millisecond)
	after, r, c := check(ctx, a)
	if c != codes.OK || after == before {
		t.Fatal("expected a new connection and credential", r, c)
	}
	// The session moved with the connection: later streams work first try.
	w, err := a.Watch(ctx, &healthpb.HealthCheckRequest{})
	if err == nil {
		_, err = w.Recv()
	}
	if err != nil {
		t.Fatal(err)
	}
}

// R3: the new credential is used from the new connection on, not before,
// and an open stream finishes on the old one.
func TestNextIdentityWaitsForReconnect(t *testing.T) {
	e := setup(t, false)
	ctx := tctx(t)
	idA, idB := e.id(e.ca1, "a"), e.id(e.ca1, "a")
	c, cl, _ := e.dial(idA, nil)
	old, _, code := check(ctx, cl)
	if code != codes.OK {
		t.Fatal(code)
	}
	w, err := cl.Watch(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Recv(); err != nil {
		t.Fatal(err)
	}
	if err := c.SetNextIdentity(idB); err != nil {
		t.Fatal(err)
	}
	entB, _ := CredentialEntry(idB.Credential)
	if l, _, code := check(ctx, cl); code != codes.OK || l != old {
		t.Fatalf("before GOAWAY: %v, connection %s, want %s", code, l, old)
	}
	if !e.reg.GoAway(old) {
		t.Fatal("connection unknown")
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		l, _, code := check(ctx, cl)
		if code != codes.OK {
			t.Fatal(code)
		}
		if l != old {
			break
		}
		if time.Now().After(end) {
			t.Fatal("client did not reconnect")
		}
	}
	// The new session is bound to B: revoking A leaves unary RPCs alone and
	// ends the old stream; revoking B stops the client.
	entA, _ := CredentialEntry(idA.Credential)
	e.apply(entA)
	if _, err := w.Recv(); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("old stream: %v", err)
	}
	if _, _, code := check(ctx, cl); code != codes.OK {
		t.Fatal(code)
	}
	e.apply(entB)
	if _, r, code := check(ctx, cl); code != codes.Unauthenticated {
		t.Fatal(code, r)
	}
}
