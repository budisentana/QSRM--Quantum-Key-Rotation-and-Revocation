package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/qsrmpb"
	"github.com/budisentana/qsrm/wire"
)

func testSigner(t testing.TB) epoch.Signer {
	t.Helper()
	s, err := epoch.NewSigner(epoch.AlgEd25519, "cp", make([]byte, epoch.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func start(t testing.TB, cfg Config) *CP {
	t.Helper()
	if cfg.Signer == nil {
		cfg.Signer = testSigner(t)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func tok(i int) epoch.Entry {
	return epoch.Entry{Type: epoch.TypeToken, ID: fmt.Appendf(nil, "jti-%04d", i), NotAfter: uint64(time.Now().Unix()) + 300}
}

func toks(from, n int) (es []epoch.Entry) {
	for i := range n {
		es = append(es, tok(from+i))
	}
	return es
}

// waitEpoch waits until epoch n is closed and returns all epochs so far.
func waitEpoch(t testing.TB, c *CP, n uint64) []*epoch.Epoch {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if c.Latest() >= n {
			es, err := c.Range(1, 0)
			if err != nil {
				t.Fatal(err)
			}
			return es
		}
	}
	t.Fatalf("epoch %d never closed (latest %d)", n, c.Latest())
	return nil
}

func checkChain(t testing.TB, c *CP, es []*epoch.Epoch) {
	t.Helper()
	var ch epoch.Chain
	ts := epoch.TrustStore{"cp": c.cfg.Signer.Public()}
	for _, e := range es {
		if err := ch.Accept(e, ts, uint64(time.Now().Unix()), 2); err != nil {
			t.Fatalf("epoch %d: %v", e.Number, err)
		}
	}
}

func TestClosesAtBMax(t *testing.T) {
	c := start(t, Config{BMax: 4, TBatch: time.Hour, THB: time.Hour})
	if _, err := c.Revoke(toks(0, 10)); err != nil {
		t.Fatal(err)
	}
	es := waitEpoch(t, c, 2)
	checkChain(t, c, es)
	if len(es) != 2 || len(es[0].Entries) != 4 || len(es[1].Entries) != 4 {
		t.Fatalf("got %d epochs", len(es))
	}
	// Two entries remain open; two more fill the batch.
	if _, err := c.Revoke(toks(10, 2)); err != nil {
		t.Fatal(err)
	}
	if es = waitEpoch(t, c, 3); len(es[2].Entries) != 4 {
		t.Fatalf("third epoch has %d entries", len(es[2].Entries))
	}
}

func TestClosesAtTBatch(t *testing.T) {
	c := start(t, Config{BMax: 64, TBatch: 50 * time.Millisecond, THB: time.Hour})
	t0 := time.Now()
	if _, err := c.Revoke(toks(0, 1)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := c.Revoke(toks(1, 1)); err != nil { // must not restart the timer
		t.Fatal(err)
	}
	es := waitEpoch(t, c, 1)
	if d := time.Since(t0); d < 50*time.Millisecond || d > 69*time.Millisecond+50*time.Millisecond {
		t.Fatalf("closed after %v", d)
	}
	if len(es[0].Entries) != 2 {
		t.Fatalf("%d entries", len(es[0].Entries))
	}
}

// stepClock moves on by a second at every reading, so that closing an epoch
// is always later than accepting its entries.
func stepClock() func() time.Time {
	var n atomic.Int64
	base := time.Now().Add(-time.Hour)
	return func() time.Time { return base.Add(time.Duration(n.Add(1)) * time.Second) }
}

// checkComplete checks the invariant of Section 4.3: an entry accepted
// before an epoch's issued_at is in that epoch or an earlier one.
func checkComplete(t testing.TB, es []*epoch.Epoch, accepted map[string]time.Time) {
	t.Helper()
	in := map[string]uint64{}
	for _, e := range es {
		for _, en := range e.Entries {
			in[string(en.ID)] = e.Number
		}
	}
	for id, at := range accepted {
		if in[id] == 0 {
			t.Fatalf("%s is in no epoch", id)
		}
		for _, e := range es {
			if at.Before(time.Unix(int64(e.IssuedAt), 0)) && in[id] > e.Number {
				t.Fatalf("epoch %d has issued_at %d, but %s, accepted at %d, is only in epoch %d",
					e.Number, e.IssuedAt, id, at.Unix(), in[id])
			}
		}
	}
	for i := 1; i < len(es); i++ {
		if es[i].IssuedAt < es[i-1].IssuedAt {
			t.Fatalf("issued_at goes back at epoch %d", es[i].Number)
		}
	}
}

func revokeNoting(t testing.TB, c *CP, es []epoch.Entry, accepted map[string]time.Time) {
	t.Helper()
	at, err := c.Revoke(es)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		accepted[string(e.ID)] = at
	}
}

func TestCompleteness(t *testing.T) {
	c := start(t, Config{TBatch: 20 * time.Millisecond, THB: time.Hour, Now: stepClock()})
	accepted := map[string]time.Time{}
	revokeNoting(t, c, toks(0, 2*DefaultBMax+5), accepted)
	es := waitEpoch(t, c, 3)
	checkChain(t, c, es)
	if len(es) != 3 || len(es[0].Entries) != DefaultBMax || len(es[1].Entries) != DefaultBMax || len(es[2].Entries) != 5 {
		t.Fatalf("got %d epochs", len(es))
	}
	checkComplete(t, es, accepted)
	// An epoch that leaves nothing pending is stamped with the time it closes.
	if last := accepted["jti-0000"].Unix(); int64(es[2].IssuedAt) <= last {
		t.Fatalf("last epoch issued at %d, entries accepted at %d", es[2].IssuedAt, last)
	}
}

// The store has no acceptance times; entries pending after a restart must
// still not be missing from an epoch that claims to be complete.
func TestCompletenessAfterRestart(t *testing.T) {
	now := stepClock()
	cfg := Config{Signer: testSigner(t), BMax: 64, TBatch: time.Hour, THB: time.Hour, Now: now,
		StorePath: filepath.Join(t.TempDir(), "epochs.log")}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	accepted := map[string]time.Time{}
	revokeNoting(t, c, toks(0, 64), accepted)
	waitEpoch(t, c, 1)
	revokeNoting(t, c, toks(100, 7), accepted)
	c.Close()

	cfg.BMax, cfg.TBatch = 3, 10*time.Millisecond // 7 pending: 3 + 3 + 1
	c = start(t, cfg)
	es := waitEpoch(t, c, 4)
	checkChain(t, c, es)
	checkComplete(t, es, accepted)
}

func TestHeartbeats(t *testing.T) {
	c := start(t, Config{THB: 20 * time.Millisecond})
	es := waitEpoch(t, c, 3)
	checkChain(t, c, es)
	for _, e := range es {
		if len(e.Entries) != 0 {
			t.Fatal("heartbeat with entries")
		}
	}
}

func TestDuplicatesAndInvalid(t *testing.T) {
	c := start(t, Config{BMax: 1, TBatch: time.Hour, THB: time.Hour})
	e := tok(1)
	for range 3 {
		if _, err := c.Revoke([]epoch.Entry{e}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Revoke([]epoch.Entry{tok(2)}); err != nil {
		t.Fatal(err)
	}
	if es := waitEpoch(t, c, 2); len(es) != 2 || string(es[1].Entries[0].ID) != "jti-0002" {
		t.Fatalf("duplicates were not dropped: %d epochs", len(es))
	}
	for _, bad := range []epoch.Entry{{Type: 9, ID: []byte("x")}, {Type: epoch.TypeKey}} {
		if _, err := c.Revoke([]epoch.Entry{bad}); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestRestartContinuesChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "epochs.log")
	cfg := Config{Signer: testSigner(t), BMax: 2, TBatch: time.Hour, THB: time.Hour, StorePath: path}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Revoke(toks(0, 5)); err != nil { // 2 epochs, 1 entry pending
		t.Fatal(err)
	}
	waitEpoch(t, c, 2)
	c.Close()

	// A torn record at the end, as after a crash, is dropped.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte{'E', 0, 0, 1})
	f.Close()

	cfg.TBatch = 10 * time.Millisecond
	c2 := start(t, cfg)
	es := waitEpoch(t, c2, 3) // the acknowledged, unpublished entry comes out
	checkChain(t, c2, es)
	if len(es[2].Entries) != 1 || string(es[2].Entries[0].ID) != "jti-0004" {
		t.Fatalf("pending entry lost: %+v", es[2].Entries)
	}
	sn, err := c2.Snapshot()
	if err != nil || len(sn.Entries) != 5 || sn.Number != 3 {
		t.Fatalf("snapshot after restart: %+v, %v", sn, err)
	}
	c2.Close()
	checkChain(t, start(t, cfg), es)
}

func TestRangeRetentionAndSnapshot(t *testing.T) {
	c := start(t, Config{BMax: 1, TBatch: time.Hour, THB: time.Hour, Retain: 3})
	old := tok(100)
	old.NotAfter = uint64(time.Now().Unix()) - 1000 // long expired: left out
	if _, err := c.Revoke(append(toks(0, 5), old)); err != nil {
		t.Fatal(err)
	}
	for c.Latest() < 5 {
		time.Sleep(time.Millisecond)
	}
	if _, err := c.Range(1, 0); !errors.Is(err, ErrTooOld) {
		t.Fatalf("range from 1: %v", err)
	}
	last := c.Latest()
	es, err := c.Range(last-2, last-1)
	if err != nil || len(es) != 2 || es[0].Number != last-2 {
		t.Fatalf("range: %d, %v", len(es), err)
	}
	if es, err := c.Range(last+1, 0); err != nil || len(es) != 0 {
		t.Fatalf("range past the end: %d, %v", len(es), err)
	}
	sn, err := c.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var ch epoch.Chain
	if err := ch.AcceptSnapshot(sn, epoch.TrustStore{"cp": c.cfg.Signer.Public()}); err != nil {
		t.Fatal(err)
	}
	if len(sn.Entries) != 5 || ch.Last != last {
		t.Fatalf("snapshot has %d entries at %d", len(sn.Entries), ch.Last)
	}
}

type fakeRotator struct {
	calls      []string
	onActivate func()
	err        error // of Activate
}

func (r *fakeRotator) Generate(context.Context) (KeyInfo, error) {
	r.calls = append(r.calls, "generate")
	return KeyInfo{Kid: "new", Alg: "ML-DSA-65", PK: []byte{1}}, nil
}
func (r *fakeRotator) Activate(_ context.Context, kid string) error {
	r.calls = append(r.calls, "activate "+kid)
	if r.onActivate != nil {
		r.onActivate()
	}
	return r.err
}

func dial(t testing.TB, c *CP) *grpc.ClientConn {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	c.Register(gs)
	c.RegisterAdmin(gs)
	go gs.Serve(lis)
	t.Cleanup(gs.Stop)
	cc, err := grpc.NewClient("passthrough:///cp", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	return cc
}

func TestRotateEmergency(t *testing.T) {
	rot := &fakeRotator{}
	c := start(t, Config{TBatch: 10 * time.Millisecond, THB: time.Hour, Rotator: rot})
	c.Keys().Put(KeyInfo{Kid: "old", Alg: "ML-DSA-65", PK: []byte{0}, Status: StatusActive})
	rot.onActivate = func() {
		// Until the issuer has switched, the new key must be known and the
		// old one must not be refused yet.
		doc, _ := c.Keys().Doc()
		if want := `"status":"retiring"},{"kid":"new"`; !strings.Contains(string(doc), want) || c.Latest() != 0 {
			t.Errorf("at activation: epoch %d, key set %s", c.Latest(), doc)
		}
	}
	resp, err := qsrmpb.NewAdminClient(dial(t, c)).RotateEmergency(context.Background(), &qsrmpb.RotateRequest{OldKid: "old"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.NewKid != "new" || resp.Epoch != 1 || len(rot.calls) != 2 {
		t.Fatalf("%v, calls %v", resp, rot.calls)
	}
	e := waitEpoch(t, c, 1)[0].Entries
	// A stolen key can sign any expiry, so its entry must never be dropped.
	if len(e) != 1 || e[0].Type != epoch.TypeKey || string(e[0].ID) != "old" || e[0].NotAfter != NeverExpires {
		t.Fatalf("entries %+v", e)
	}
	doc, v := c.Keys().Doc()
	var d struct {
		Keys []struct{ Kid, Status string }
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatal(err)
	}
	if v < 2 || len(d.Keys) != 2 || d.Keys[0].Status != StatusRevoked || d.Keys[1].Status != StatusActive {
		t.Fatalf("version %d: %s", v, doc)
	}
}

// If the issuer does not switch, the old key must not be revoked: clients
// would have no valid token to fetch.
func TestRotateEmergencyWithoutSwitch(t *testing.T) {
	c := start(t, Config{TBatch: time.Millisecond, THB: time.Hour, Rotator: &fakeRotator{err: errors.New("issuer down")}})
	c.Keys().Put(KeyInfo{Kid: "old", Alg: "ML-DSA-65", PK: []byte{0}, Status: StatusActive})
	_, err := qsrmpb.NewAdminClient(dial(t, c)).RotateEmergency(context.Background(), &qsrmpb.RotateRequest{OldKid: "old"})
	if status.Code(err) != codes.Unavailable {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if doc, _ := c.Keys().Doc(); c.Latest() != 0 || strings.Contains(string(doc), StatusRevoked) {
		t.Fatalf("epoch %d, key set %s", c.Latest(), doc)
	}
}

func TestRPCs(t *testing.T) {
	c := start(t, Config{BMax: 1, TBatch: time.Hour, THB: time.Hour, Retain: 3})
	cc := dial(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rc, ac := qsrmpb.NewRevocationClient(cc), qsrmpb.NewAdminClient(cc)

	st, err := rc.Subscribe(ctx, &qsrmpb.SubscribeRequest{FromEpoch: 1})
	if err != nil {
		t.Fatal(err)
	}
	var ch epoch.Chain
	ts := epoch.TrustStore{"cp": c.cfg.Signer.Public()}
	for i := range 6 {
		before := time.Now()
		r, err := ac.Revoke(ctx, &qsrmpb.RevokeRequest{Entries: []*qsrmpb.Entry{wire.EntryToProto(tok(i))}})
		if err != nil || int64(r.AcceptedAtUnixNano) < before.UnixNano() {
			t.Fatalf("revoke: %v, %v", r, err)
		}
		m, err := st.Recv()
		if err != nil {
			t.Fatal(err)
		}
		e, err := wire.EpochFromProto(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := ch.Accept(e, ts, uint64(time.Now().Unix()), 2); err != nil {
			t.Fatal(err)
		}
	}
	old, err := rc.Subscribe(ctx, &qsrmpb.SubscribeRequest{FromEpoch: 1})
	if err == nil {
		_, err = old.Recv()
	}
	if status.Code(err) != codes.OutOfRange {
		t.Fatalf("subscribe from a dropped epoch: %v", err)
	}
	if _, err := rc.Range(ctx, &qsrmpb.RangeRequest{FromEpoch: 1}); status.Code(err) != codes.OutOfRange {
		t.Fatalf("range from a dropped epoch: %v", err)
	}
	ck, err := rc.Check(ctx, &qsrmpb.CheckRequest{Candidates: []*qsrmpb.Entry{
		{Type: 1, Id: []byte("jti-0003")}, {Type: 1, Id: []byte("other")}, {Type: 77, Id: []byte("x")}}})
	if err != nil || len(ck.Revoked) != 3 || !ck.Revoked[0] || ck.Revoked[1] || ck.Revoked[2] {
		t.Fatalf("check: %v, %v", ck, err)
	}
	if _, err := ac.Revoke(ctx, &qsrmpb.RevokeRequest{Entries: []*qsrmpb.Entry{{Type: 9, Id: []byte("x")}}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad entry: %v", err)
	}
}

func TestKeySetWatch(t *testing.T) {
	c := start(t, Config{THB: time.Hour})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	w, err := qsrmpb.NewKeySetClient(dial(t, c)).Watch(ctx, &qsrmpb.KeySetRequest{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := w.Recv() // the current document comes first
	if err != nil {
		t.Fatal(err)
	}
	c.Keys().Put(KeyInfo{Kid: "k", Alg: "ML-DSA-65", PK: []byte{0}, Status: StatusPublished})
	next, err := w.Recv()
	if err != nil || next.Version <= first.Version {
		t.Fatalf("%v, %v", next, err)
	}
}
