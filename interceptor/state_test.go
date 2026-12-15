package interceptor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/budisentana/qsrm/epoch"
)

var bg = context.Background()

type clock struct{ ns atomic.Int64 }

func newClock(unix int64) *clock         { c := &clock{}; c.ns.Store(unix * 1e9); return c }
func (c *clock) now() time.Time          { return time.Unix(0, c.ns.Load()) }
func (c *clock) advance(d time.Duration) { c.ns.Add(int64(d)) }

// feed signs consecutive epochs.
type feed struct {
	t  testing.TB
	s  epoch.Signer
	ch epoch.Chain
}

func newFeed(t testing.TB) *feed {
	t.Helper()
	s, err := epoch.NewSigner(epoch.AlgEd25519, "cp", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return &feed{t: t, s: s}
}

func (f *feed) next(issued int64, es ...epoch.Entry) *epoch.Epoch {
	f.t.Helper()
	e, err := epoch.Sign(f.s, f.ch.Last+1, f.ch.Hash, uint64(issued), es)
	if err != nil {
		f.t.Fatal(err)
	}
	f.ch = epoch.Chain{Last: e.Number, Hash: e.Hash()}
	return e
}

func (f *feed) trust() epoch.TrustStore { return epoch.TrustStore{"cp": f.s.Public()} }

func newState(t testing.TB, f *feed, c *clock, mod func(*Config)) *State {
	t.Helper()
	cfg := Config{Trust: f.trust(), Now: c.now}
	if mod != nil {
		mod(&cfg)
	}
	s := NewState(cfg)
	t.Cleanup(s.Close)
	return s
}

func apply(t testing.TB, s *State, e *epoch.Epoch) {
	t.Helper()
	if err := s.Apply(e); err != nil {
		t.Fatal(err)
	}
}

func wantReason(t testing.TB, err error, want Reason) {
	t.Helper()
	var r *Rejection
	if want == "" {
		if err != nil {
			t.Fatalf("rejected: %v", err)
		}
		return
	}
	if !errors.As(err, &r) || r.Reason != want {
		t.Fatalf("err = %v, want reason %q", err, want)
	}
}

var (
	credA = strings.Repeat("\xaa", 32)
	credB = strings.Repeat("\xbb", 32)
	tokA  = Subject{KeyID: "kid-1", JTI: "jti-a"}
	tokB  = Subject{KeyID: "kid-1", JTI: "jti-b"}
	sesA  = Subject{KeyID: "iss-1", Cred: credA, SID: "sid-a"}
	sesB  = Subject{KeyID: "iss-1", Cred: credB, SID: "sid-b"}
)

func ent(ty epoch.Type, id string, na uint64) epoch.Entry {
	return epoch.Entry{Type: ty, ID: []byte(id), NotAfter: na}
}

func TestRevokedTokenCredentialAndKey(t *testing.T) {
	for _, bloom := range []bool{false, true} {
		f, c := newFeed(t), newClock(1000)
		s := newState(t, f, c, func(cfg *Config) {
			if bloom {
				cfg.Index = NewBloomSet(1000)
			}
		})
		apply(t, s, f.next(1000))
		for _, sub := range []Subject{tokA, tokB, sesA, sesB} {
			wantReason(t, s.Check(bg, sub), "")
		}
		apply(t, s, f.next(1000, ent(epoch.TypeToken, "jti-a", 1300), ent(epoch.TypeCred, credA, 1300)))
		wantReason(t, s.Check(bg, tokA), Revoked)
		wantReason(t, s.Check(bg, sesA), Revoked)
		wantReason(t, s.Check(bg, tokB), "")
		wantReason(t, s.Check(bg, sesB), "")
		apply(t, s, f.next(1000, ent(epoch.TypeKey, "kid-1", 2000)))
		wantReason(t, s.Check(bg, tokB), Revoked)
		wantReason(t, s.Check(bg, sesB), "")
		apply(t, s, f.next(1000, ent(epoch.TypeKey, "iss-1", 2000)))
		wantReason(t, s.Check(bg, sesB), Revoked)
	}
}

func TestExpiredEntryDropped(t *testing.T) {
	f, c := newFeed(t), newClock(1000)
	s := newState(t, f, c, nil)
	apply(t, s, f.next(1000, ent(epoch.TypeToken, "jti-a", 1010), ent(epoch.TypeCred, credA, 1010)))
	step := func(sec int64, tok, cred Reason) {
		t.Helper()
		c.ns.Store(sec * 1e9)
		apply(t, s, f.next(sec))
		wantReason(t, s.Check(bg, tokA), tok)
		wantReason(t, s.Check(bg, sesA), cred)
	}
	step(1012, Revoked, Revoked)
	step(1013, "", Revoked) // the token itself is expired for everyone now
	step(1072, "", Revoked) // QSAM accepts credentials until not_after + 60 s
	step(1073, "", "")
	if s.Revocations() != 0 {
		t.Fatal("set not empty")
	}
}

func TestFreshness(t *testing.T) {
	f, c := newFeed(t), newClock(1000)
	s := newState(t, f, c, nil)
	open := newState(t, f, c, func(cfg *Config) { cfg.FailOpen = true })
	wantReason(t, s.Check(bg, tokA), Stale) // never synchronised
	e := f.next(1000)
	apply(t, s, e)
	apply(t, open, e)
	c.advance(5 * time.Second)
	wantReason(t, s.Check(bg, tokA), "")
	c.advance(time.Millisecond)
	wantReason(t, s.Check(bg, tokA), Stale)
	wantReason(t, open.Check(bg, tokA), "")
	if open.Counters().StaleAccepted != 1 || s.Counters().Stale != 2 {
		t.Fatalf("%+v %+v", open.Counters(), s.Counters())
	}
	apply(t, s, f.next(1005)) // heartbeat
	wantReason(t, s.Check(bg, tokA), "")
}

// A network attacker that holds every epoch back by a constant delay keeps
// epochs arriving once per second. Freshness by arrival time (the rule
// of Section 6.1 in v0.1) never notices and the revocation window has no
// bound; freshness by the signed issued_at does.
func TestDelayedStreamIsStale(t *testing.T) {
	const delay = 30
	run := func(arrival bool) (accepted int) {
		f, c := newFeed(t), newClock(1000)
		s := newState(t, f, c, func(cfg *Config) { cfg.ArrivalFreshness = arrival })
		// jti-a is revoked at 1000; its epoch arrives at 1030.
		var q []*epoch.Epoch
		for now := int64(970); now < 1060; now++ {
			if now == 1000 {
				q = append(q, f.next(now, ent(epoch.TypeToken, "jti-a", 9999)))
			} else {
				q = append(q, f.next(now))
			}
			c.ns.Store(now * 1e9)
			if now-970 >= delay {
				apply(t, s, q[now-970-delay])
			}
			if now > 1000+5+2 && s.Check(bg, tokA) == nil {
				accepted++
			}
		}
		return accepted
	}
	if n := run(false); n != 0 {
		t.Fatalf("issued_at freshness accepted the revoked token %d times after S + skew", n)
	}
	if n := run(true); n == 0 {
		t.Fatal("arrival freshness unexpectedly held; the test no longer shows the problem")
	}
}

// The bound S + skew assumes that a service's clock is at most skew behind
// the control plane's (Section 1). Times below are the control plane's.
func TestSlowClock(t *testing.T) {
	const T, S, skew = 1000, 5, 2 // jti-a is revoked at T, but no epoch arrives any more
	for _, behind := range []int64{0, 1, skew, 10} {
		f, c := newFeed(t), newClock(T-behind)
		s := newState(t, f, c, func(cfg *Config) { cfg.Skew = 20 * time.Second }) // accept the first epoch whatever the clock
		apply(t, s, f.next(T))
		c.ns.Store((T + S) * 1e9)
		wantReason(t, s.Check(bg, tokA), "") // local clock at T + S: still fresh
		c.ns.Store((T + S + skew - behind) * 1e9)
		c.advance(time.Millisecond) // just past T + S + skew
		want := Stale
		if behind > skew {
			want = "" // assumption broken: Δ is S + behind
		}
		wantReason(t, s.Check(bg, tokA), want)
		c.ns.Store((T + S) * 1e9)
		c.advance(time.Millisecond) // T + S + behind on the control plane's clock
		wantReason(t, s.Check(bg, tokA), Stale)
	}
}

// clockRig is a State whose wall clock can be set apart from true time.
type clockRig struct {
	*State
	f      *feed
	true   int64 // the control plane's clock, seconds
	offset int64 // of the service's wall clock
	wall   *clock
	mono   time.Duration
	alarms []ClockAlarm
	log    strings.Builder
}

func newClockRig(t *testing.T, mod func(*Config)) *clockRig {
	r := &clockRig{f: newFeed(t), true: 1000, wall: newClock(1000)}
	r.State = newState(t, r.f, r.wall, func(c *Config) {
		c.OnClockAlarm = func(a ClockAlarm) { r.alarms = append(r.alarms, a) }
		c.Logger = slog.New(slog.NewTextHandler(&r.log, nil))
		if mod != nil {
			mod(c)
		}
	})
	r.State.mono = func() time.Duration { return r.mono }
	return r
}

func (r *clockRig) set() { r.wall.ns.Store((r.true + r.offset) * 1e9) }

func (r *clockRig) pass(sec int64) {
	r.true += sec
	r.mono += time.Duration(sec) * time.Second
	r.set()
}

// Section 6.6: the clock falls 10 s behind. The next epoch raises the alarm,
// and nothing is accepted until the clock is corrected.
func TestClockFaultFailsClosed(t *testing.T) {
	for _, failOpen := range []bool{false, true} { // the staleness mode does not matter
		r := newClockRig(t, func(c *Config) { c.FailOpen = failOpen })
		apply(t, r.State, r.f.next(r.true))
		ended := make(chan error, 1)
		if _, err := r.Open(bg, tokA, func(err error) { ended <- err }); err != nil {
			t.Fatal(err)
		}
		r.offset = -10
		r.pass(1)
		wantReason(t, r.Check(bg, tokA), "") // nothing shows it yet
		late := r.f.next(r.true, ent(epoch.TypeToken, "jti-a", 9999))
		for range 3 { // the syncer tries again and again
			if err := r.Apply(late); !errors.Is(err, epoch.ErrFuture) {
				t.Fatal(err)
			}
		}
		wantReason(t, r.Check(bg, tokB), Stale)
		select {
		case err := <-ended:
			wantReason(t, err, Stale)
		default:
			t.Fatal("stream survived the clock fault")
		}
		if n := r.Counters(); n.ClockFaults != 1 || n.ClockRejected != 1 || !n.ClockFault {
			t.Fatalf("%+v", n)
		}
		if len(r.alarms) != 1 || !r.alarms[0].Active || r.alarms[0].Epoch != 2 || r.alarms[0].Behind != 10*time.Second ||
			strings.Count(r.log.String(), "clock alarm") != 1 {
			t.Fatalf("alarms %+v, log %q", r.alarms, r.log.String())
		}

		// 8 s later this clock accepts the epoch. It is no sign that the clock
		// is right: in a partition it would look fresh for another S.
		r.pass(8)
		apply(t, r.State, late)
		wantReason(t, r.Check(bg, tokB), Stale)
		if len(r.alarms) != 1 {
			t.Fatalf("alarm ended: %+v", r.alarms)
		}

		// Corrected: accepted at once if the view is fresh, and the alarm ends
		// with the next epoch.
		r.offset = 0
		r.set()
		apply(t, r.State, r.f.next(r.true))
		wantReason(t, r.Check(bg, tokB), "")
		wantReason(t, r.Check(bg, tokA), Revoked)
		if n := r.Counters(); n.ClockFault || len(r.alarms) != 2 || r.alarms[1].Active {
			t.Fatalf("%+v, alarms %+v", n, r.alarms)
		}
	}
}

func TestClockFaultFailOpenStillAlarms(t *testing.T) {
	r := newClockRig(t, func(c *Config) { c.ClockFailOpen = true })
	apply(t, r.State, r.f.next(r.true))
	if _, err := r.Open(bg, tokA, func(err error) { t.Errorf("stream ended: %v", err) }); err != nil {
		t.Fatal(err)
	}
	r.offset = -10
	r.pass(1)
	if err := r.Apply(r.f.next(r.true)); !errors.Is(err, epoch.ErrFuture) {
		t.Fatal(err)
	}
	wantReason(t, r.Check(bg, tokA), "")
	if n := r.Counters(); n.ClockFaults != 1 || n.ClockRejected != 0 || !n.ClockFault || len(r.alarms) != 1 {
		t.Fatalf("%+v, alarms %+v", n, r.alarms)
	}
}

// A clock at most skew behind, and an epoch that is not authentic or not the
// next one, never raise the alarm.
func TestNoFalseClockAlarm(t *testing.T) {
	r := newClockRig(t, nil)
	r.offset = -DefaultSkew.Nanoseconds() / 1e9
	r.set()
	for range 20 {
		apply(t, r.State, r.f.next(r.true))
		wantReason(t, r.Check(bg, tokA), "")
		r.pass(1)
	}
	pos := r.f.ch
	forged := *r.f.next(r.true + 100)
	forged.Entries = []epoch.Entry{ent(epoch.TypeToken, "x", 1)}
	if err := r.Apply(&forged); !errors.Is(err, epoch.ErrSignature) {
		t.Fatal(err)
	}
	if err := r.Apply(r.f.next(r.true + 100)); !errors.Is(err, epoch.ErrGap) {
		t.Fatal(err)
	}
	r.f.ch = pos
	if n := r.Counters(); n.ClockFaults != 0 || len(r.alarms) != 0 {
		t.Fatalf("%+v", n)
	}
}

func TestSnapshotNeedsAFreshEpoch(t *testing.T) {
	f, c := newFeed(t), newClock(1000)
	s := newState(t, f, c, nil)
	f.next(1000)
	sn, err := epoch.SignSnapshot(f.s, f.ch.Last, f.ch.Hash, []epoch.Entry{ent(epoch.TypeToken, "jti-a", 1300)})
	if err != nil {
		t.Fatal(err)
	}
	stream := make(chan error, 1)
	s2 := newState(t, f, c, func(cfg *Config) { cfg.FailOpen = true })
	if _, err := s2.Open(bg, tokA, func(err error) { stream <- err }); err != nil {
		t.Fatal(err)
	}
	for _, st := range []*State{s, s2} {
		if err := st.ApplySnapshot(sn); err != nil {
			t.Fatal(err)
		}
	}
	wantReason(t, <-stream, Revoked) // snapshots act on bound streams too
	// A snapshot has no issue time, so it cannot prove freshness.
	wantReason(t, s.Check(bg, tokB), Stale)
	apply(t, s, f.next(1000))
	wantReason(t, s.Check(bg, tokB), "")
	wantReason(t, s.Check(bg, tokA), Revoked)
	if err := s.ApplySnapshot(sn); !errors.Is(err, epoch.ErrOld) {
		t.Fatalf("replayed snapshot: %v", err)
	}
}

func TestRejectedEpochChangesNothing(t *testing.T) {
	f, c := newFeed(t), newClock(1000)
	s := newState(t, f, c, nil)
	apply(t, s, f.next(1000))
	pos := s.Position()
	e := f.next(1000, ent(epoch.TypeToken, "jti-a", 1300))
	e.Entries[0].ID = []byte("jti-b")
	if err := s.Apply(e); !errors.Is(err, epoch.ErrSignature) {
		t.Fatal(err)
	}
	wantReason(t, s.Check(bg, tokB), "")
	if s.Position() != pos {
		t.Fatal("position moved")
	}
}

func TestBoundStreamsCancelled(t *testing.T) {
	f, c := newFeed(t), newClock(1000)
	s := newState(t, f, c, nil)
	apply(t, s, f.next(1000))
	got := map[string]Reason{}
	open := func(name string, sub Subject) func() {
		t.Helper()
		rel, err := s.Open(bg, sub, func(err error) {
			var r *Rejection
			errors.As(err, &r)
			got[name] = r.Reason
		})
		if err != nil {
			t.Fatal(err)
		}
		return rel
	}
	open("a", tokA)
	open("b", tokB)
	open("ses-a", sesA)
	open("ses-b", sesB)
	open("done", tokA)() // already finished
	apply(t, s, f.next(1000, ent(epoch.TypeToken, "jti-a", 1300)))
	if fmt.Sprint(got) != "map[a:revoked]" {
		t.Fatal(got)
	}
	apply(t, s, f.next(1000, ent(epoch.TypeCred, credA, 1300), ent(epoch.TypeKey, "kid-1", 1300)))
	if fmt.Sprint(got) != "map[a:revoked b:revoked ses-a:revoked]" {
		t.Fatal(got)
	}
	if _, err := s.Open(bg, tokA, func(error) {}); err == nil {
		t.Fatal("stream opened with a revoked token")
	}
	if s.Streams() != 1 {
		t.Fatalf("%d streams left", s.Streams())
	}
}

// Section 6.5 bounds the window of a partitioned service by S + skew. That
// only holds for open streams if they are closed when the view goes stale.
func TestStaleClosesStreams(t *testing.T) {
	f := newFeed(t)
	mk := func(failOpen bool) (*State, chan error) {
		s := NewState(Config{Trust: f.trust(), FailOpen: failOpen, Staleness: time.Second})
		t.Cleanup(s.Close)
		return s, make(chan error, 1)
	}
	closed, c1 := mk(false)
	open, c2 := mk(true)
	e := f.next(time.Now().Unix())
	for i, s := range []*State{closed, open} {
		apply(t, s, e)
		if _, err := s.Open(bg, tokA, func(err error) { []chan error{c1, c2}[i] <- err }); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-c1:
		wantReason(t, err, Stale)
	case <-time.After(3 * time.Second):
		t.Fatal("stream survived a stale view")
	}
	select {
	case <-c2:
		t.Fatal("fail-open closed a stream")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestSessions(t *testing.T) {
	f, c := newFeed(t), newClock(1000)
	var gone []string
	s := newState(t, f, c, func(cfg *Config) { cfg.OnConnRevoked = func(conn string) { gone = append(gone, conn) } })
	apply(t, s, f.next(1000))
	add := func(sid, cred, issuer, conn string) error {
		return s.AddSession(Session{SID: sid, Cred: cred, Issuer: issuer, NotAfter: 5000, Conn: conn})
	}
	for _, x := range [][4]string{{"1", credA, "iss", "c1"}, {"2", credB, "iss", "c1"}, {"3", credA, "iss", "c2"}} {
		if err := add(x[0], x[1], x[2], x[3]); err != nil {
			t.Fatal(err)
		}
	}
	apply(t, s, f.next(1000, ent(epoch.TypeCred, credA, 5000)))
	// c1 still has a good session; c2 has none left.
	if fmt.Sprint(gone) != "[c2]" {
		t.Fatalf("connections torn down: %v", gone)
	}
	check := func(sid string, want Reason) {
		t.Helper()
		sub, err := s.SessionSubject(sid)
		if err == nil {
			err = s.Check(bg, sub)
		}
		wantReason(t, err, want)
	}
	check("1", Revoked)
	check("2", "")
	check("nope", UnknownKey)
	wantReason(t, add("4", credA, "iss", "c3"), Revoked) // new handshake, revoked credential
	s.DropConn("c1")
	check("2", UnknownKey)
	apply(t, s, f.next(1000, ent(epoch.TypeKey, "iss", math.MaxUint64)))
	wantReason(t, add("5", credB, "iss", "c4"), Revoked)
	// Sessions of expired credentials go away with their revocations.
	c.ns.Store(5063 * 1e9)
	apply(t, s, f.next(5063))
	check("3", UnknownKey)
}

// A stream that opens while its token is being revoked must end up either
// rejected or cancelled, never alive.
func TestOpenRacesApply(t *testing.T) {
	f, c := newFeed(t), newClock(1000)
	s := newState(t, f, c, nil)
	apply(t, s, f.next(1000))
	for i := range 300 {
		id := fmt.Sprint("jti-", i)
		e := f.next(1000, ent(epoch.TypeToken, id, 2000))
		var cancelled atomic.Bool
		var err error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, err = s.Open(bg, Subject{KeyID: "k", JTI: id}, func(error) { cancelled.Store(true) })
		}()
		go func() { defer wg.Done(); s.Apply(e) }()
		wg.Wait()
		if err == nil && !cancelled.Load() {
			t.Fatal("stream with a revoked token is alive")
		}
	}
}

func TestBloomSet(t *testing.T) {
	b := NewBloomSet(10000)
	for i := range 10000 {
		b.Add(ent(epoch.TypeToken, fmt.Sprint("in-", i), uint64(1000+i%2*1000)))
	}
	for i := range 10000 {
		if !b.Has(epoch.TypeToken, fmt.Sprint("in-", i)) {
			t.Fatal("false negative")
		}
		if b.Has(epoch.TypeToken, fmt.Sprint("out-", i)) || b.Has(epoch.TypeKey, fmt.Sprint("in-", i)) {
			t.Fatal("a false positive got past the hash set")
		}
	}
	if n := b.Prune(1500, 2); n != 5000 || b.Len() != 5000 || !b.Has(epoch.TypeToken, "in-1") {
		t.Fatalf("pruned %d", n)
	}
}
