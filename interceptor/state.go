// Package interceptor enforces QSRM revocation in a gRPC service
// (docs/protocol.md, Section 6). State holds a service's view of the
// revocation set and what depends on each revocable object; Guard provides
// the gRPC interceptors; Syncer keeps State up to date from the control
// plane.
package interceptor

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/budisentana/qsrm/epoch"
)

// Defaults of Section 10.
const (
	DefaultStaleness = 5 * time.Second
	DefaultSkew      = 2 * time.Second
	DefaultGMax      = 256
)

// Reason is the value of the qsrm-reason trailer (Section 6.4).
type Reason string

const (
	Revoked    Reason = "revoked"
	Stale      Reason = "stale"
	UnknownKey Reason = "unknown-key"
)

// Rejection is the error for an RPC that QSRM rejects.
type Rejection struct{ Reason Reason }

func (r *Rejection) Error() string { return "qsrm: rejected: " + string(r.Reason) }

var (
	errRevoked = &Rejection{Revoked}
	errStale   = &Rejection{Stale}
	errUnknown = &Rejection{UnknownKey}
	// A clock fault looks like a stale view to clients: they need not know
	// that this service's clock is wrong.
	errClock = &Rejection{Stale}
)

// Subject is the credential behind an RPC, after it passed its own check.
// Empty fields are not looked up.
type Subject struct {
	KeyID string // the token's kid or the QSAM credential's issuer_id
	JTI   string // bearer token
	Cred  string // QSAM credential hash (32 raw bytes)
	SID   string // QSAM session
}

// Index is the revocation set; *epoch.Set and *BloomSet implement it.
type Index interface {
	Add(epoch.Entry) bool
	Has(t epoch.Type, id string) bool
	Prune(now, skew uint64) int
	Len() int
}

// Config of a State; zero values mean the defaults.
type Config struct {
	Trust     epoch.TrustStore
	Staleness time.Duration // S
	Skew      time.Duration
	FailOpen  bool
	// ClockFailOpen keeps the service accepting RPCs during a clock fault
	// (Section 6.6). The default is to fail closed, whatever FailOpen says.
	// The alarm is raised in both modes.
	ClockFailOpen bool
	// Logger gets the clock alarm; nil: slog.Default.
	Logger *slog.Logger
	// OnClockAlarm, if set, is called when a clock fault begins and ends.
	OnClockAlarm func(ClockAlarm)
	Now          func() time.Time
	Index        Index // nil: a hash set
	// ArrivalFreshness measures staleness from the arrival of the last epoch
	// instead of its signed issued_at. That was the rule of spec v0.1; v0.2
	// forbids it, because it gives no bound against an attacker who delays
	// the stream. For comparison only.
	ArrivalFreshness bool
	// OnApply is called after each accepted epoch or snapshot took effect.
	OnApply func(Applied)
	// OnConnRevoked is called with a connection on which every QSAM session
	// is now revoked (strategy V5).
	OnConnRevoked func(conn string)
}

// Applied describes one accepted epoch or snapshot.
type Applied struct {
	Epoch    uint64
	IssuedAt uint64 // 0 for a snapshot
	Entries  int
	Streams  int // cancelled
	Sessions int // evicted
	Start    time.Time
	Dur      time.Duration // signature check included
}

// ClockAlarm reports the begin or end of a clock fault.
type ClockAlarm struct {
	Active bool
	Epoch  uint64        // the epoch that showed it
	Behind time.Duration // this clock is at least this far behind; 0 at the end
}

// clockRef is an epoch that was issued in this clock's future: when it
// arrived, the control plane's clock showed at least issued.
type clockRef struct {
	issued time.Time
	mono   time.Duration // State.mono at arrival
}

// Counters since the start, except ClockFault.
type Counters struct {
	Checked       int64
	Revoked       int64
	Stale         int64 // rejected because the view was too old
	StaleAccepted int64 // fail-open
	ClockFaults   int64 // clock alarms raised
	ClockRejected int64 // rejected because of a clock fault
	ClockFault    bool  // a clock fault is present now
}

// Session binds a QSAM sid to its peer credential and connection.
type Session struct {
	SID      string
	Cred     string
	Issuer   string
	NotAfter uint64 // the credential's
	Conn     string
	revoked  bool
}

type stream struct {
	sub    Subject
	cancel func(error)
}

// State is one service's view (Section 6.1). It is safe for concurrent use.
type State struct {
	cfg  Config
	skew uint64

	mu        sync.RWMutex
	chain     epoch.Chain
	fresh     time.Time // the view is current as of this time; zero: unknown
	set       Index
	streams   map[*stream]struct{}
	byJTI     index[*stream]
	byCred    index[*stream]
	byKey     index[*stream]
	sessions  map[string]*Session
	sesCred   index[*Session]
	sesKey    index[*Session]
	sesConn   index[*Session]
	timer     *time.Timer // closes streams when the view goes stale
	closed    bool
	nextPrune uint64
	// clock is set from the first epoch from the future until an epoch is
	// accepted while the clock is right again.
	clock *clockRef
	mono  func() time.Duration // never set back, unlike cfg.Now

	checked, revoked, stale, staleOK, clockFaults, clockRej atomic.Int64
}

// index is a multimap.
type index[T comparable] map[string]map[T]struct{}

func (ix index[T]) add(k string, v T) {
	if k == "" {
		return
	}
	if ix[k] == nil {
		ix[k] = map[T]struct{}{}
	}
	ix[k][v] = struct{}{}
}

func (ix index[T]) del(k string, v T) {
	if delete(ix[k], v); len(ix[k]) == 0 {
		delete(ix, k)
	}
}

// NewState returns an empty, stale view.
func NewState(cfg Config) *State {
	if cfg.Staleness == 0 {
		cfg.Staleness = DefaultStaleness
	}
	if cfg.Skew == 0 {
		cfg.Skew = DefaultSkew
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Index == nil {
		cfg.Index = epoch.NewSet()
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	base := time.Now()
	return &State{cfg: cfg, mono: func() time.Duration { return time.Since(base) }, skew: uint64(math.Ceil(cfg.Skew.Seconds())), set: cfg.Index,
		streams: map[*stream]struct{}{}, byJTI: index[*stream]{}, byCred: index[*stream]{}, byKey: index[*stream]{},
		sessions: map[string]*Session{}, sesCred: index[*Session]{}, sesKey: index[*Session]{}, sesConn: index[*Session]{}}
}

// Close stops the staleness timer.
func (s *State) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
	}
}

func (s *State) Position() epoch.Chain {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.chain
}

func (s *State) Revocations() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.set.Len()
}

func (s *State) Streams() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.streams)
}

func (s *State) Counters() Counters {
	s.mu.RLock()
	fault := s.clockFault(s.cfg.Now())
	s.mu.RUnlock()
	return Counters{s.checked.Load(), s.revoked.Load(), s.stale.Load(), s.staleOK.Load(),
		s.clockFaults.Load(), s.clockRej.Load(), fault}
}

// behind is how far this clock is behind the control plane's, at least. It
// carries the evidence forward with the monotonic clock: neither waiting
// nor an epoch that has become acceptable meanwhile makes it smaller, only
// a correction of the clock does.
func (s *State) behind(now time.Time) time.Duration {
	if s.clock == nil {
		return 0
	}
	return s.clock.issued.Add(s.mono() - s.clock.mono).Sub(now)
}

func (s *State) clockFault(now time.Time) bool {
	return s.clock != nil && s.behind(now) > time.Duration(s.skew)*time.Second
}

// futureEpoch raises the alarm for an authentic epoch that this clock puts
// more than skew into the future, and under fail-closed ends every stream.
// It is called with mu held and releases it.
func (s *State) futureEpoch(e *epoch.Epoch, now time.Time) {
	ref := &clockRef{time.Unix(int64(e.IssuedAt), 0), s.mono()}
	raised := s.clock == nil
	if d := ref.issued.Sub(now); raised || d > s.behind(now) {
		s.clock = ref
	}
	behind := s.behind(now)
	var cancel []*stream
	if !s.cfg.ClockFailOpen {
		cancel = s.unbindAll()
	}
	s.mu.Unlock()
	for _, st := range cancel {
		st.cancel(errClock)
	}
	if raised {
		s.clockFaults.Add(1)
		s.cfg.Logger.Error("qsrm: clock alarm: epoch issued in the future, this clock is behind the control plane's",
			"epoch", e.Number, "behind_at_least", behind, "skew", time.Duration(s.skew)*time.Second, "rejecting", !s.cfg.ClockFailOpen)
		s.alarm(ClockAlarm{true, e.Number, behind})
	}
}

func (s *State) alarm(a ClockAlarm) {
	if s.cfg.OnClockAlarm != nil {
		s.cfg.OnClockAlarm(a)
	}
}

func (s *State) unbindAll() (cancel []*stream) {
	for st := range s.streams {
		cancel = append(cancel, st)
		s.unbind(st)
	}
	return cancel
}

// Check is the per-RPC check of Section 6.2. It is local.
func (s *State) Check(_ context.Context, sub Subject) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.check(sub)
}

func (s *State) check(sub Subject) error {
	s.checked.Add(1)
	now := s.cfg.Now()
	if !s.cfg.ClockFailOpen && s.clockFault(now) {
		s.clockRej.Add(1)
		return errClock
	}
	if s.isStale(now) {
		if !s.cfg.FailOpen {
			s.stale.Add(1)
			return errStale
		}
		s.staleOK.Add(1)
	}
	if s.isRevoked(sub) {
		s.revoked.Add(1)
		return errRevoked
	}
	return nil
}

func (s *State) isStale(now time.Time) bool {
	return s.fresh.IsZero() || now.Sub(s.fresh) > s.cfg.Staleness
}

func (s *State) isRevoked(sub Subject) bool {
	return sub.KeyID != "" && s.set.Has(epoch.TypeKey, sub.KeyID) ||
		sub.JTI != "" && s.set.Has(epoch.TypeToken, sub.JTI) ||
		sub.Cred != "" && s.set.Has(epoch.TypeCred, sub.Cred)
}

// Open checks sub for a new stream and, in the same step, binds the stream
// to it: from then on cancel is called (once, with a *Rejection) if the
// credential is revoked, or the view goes stale or the clock is found wrong
// under fail-closed. release
// must be called when the stream ends.
func (s *State) Open(_ context.Context, sub Subject, cancel func(error)) (release func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(sub); err != nil {
		return nil, err
	}
	st := &stream{sub, cancel}
	s.streams[st] = struct{}{}
	s.byJTI.add(sub.JTI, st)
	s.byCred.add(sub.Cred, st)
	s.byKey.add(sub.KeyID, st)
	return func() {
		s.mu.Lock()
		s.unbind(st)
		s.mu.Unlock()
	}, nil
}

func (s *State) unbind(st *stream) {
	if _, ok := s.streams[st]; !ok {
		return
	}
	delete(s.streams, st)
	s.byJTI.del(st.sub.JTI, st)
	s.byCred.del(st.sub.Cred, st)
	s.byKey.del(st.sub.KeyID, st)
}

// AddSession records a QSAM session after its handshake. It fails if the
// credential or its issuer key is revoked.
func (s *State) AddSession(ses Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isRevoked(Subject{KeyID: ses.Issuer, Cred: ses.Cred}) {
		s.revoked.Add(1)
		return errRevoked
	}
	p := &ses
	p.revoked = false
	s.sessions[ses.SID] = p
	s.sesCred.add(ses.Cred, p)
	s.sesKey.add(ses.Issuer, p)
	s.sesConn.add(ses.Conn, p)
	return nil
}

// SessionSubject returns the credential behind a sid, also when it returns
// an error because the session was evicted. An evicted session stays
// revoked for as long as it is known.
func (s *State) SessionSubject(sid string) (Subject, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ses := s.sessions[sid]
	if ses == nil {
		return Subject{SID: sid}, errUnknown
	}
	sub := Subject{KeyID: ses.Issuer, Cred: ses.Cred, SID: ses.SID}
	if ses.revoked {
		s.revoked.Add(1)
		return sub, errRevoked
	}
	return sub, nil
}

// DropConn forgets the sessions of a closed connection.
func (s *State) DropConn(conn string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ses := range s.sesConn[conn] {
		s.dropSession(ses)
	}
}

func (s *State) dropSession(ses *Session) {
	if s.sessions[ses.SID] == ses {
		delete(s.sessions, ses.SID)
	}
	s.sesCred.del(ses.Cred, ses)
	s.sesKey.del(ses.Issuer, ses)
	s.sesConn.del(ses.Conn, ses)
}

// Apply verifies an epoch and, if it is the next one, applies it (Section
// 6.3). The view does not change on error; epoch.ErrGap means epochs are
// missing, epoch.ErrFuture that this clock is wrong (Section 6.6).
func (s *State) Apply(e *epoch.Epoch) error {
	start, now := time.Now(), s.cfg.Now()
	s.mu.Lock()
	if err := s.chain.Accept(e, s.cfg.Trust, uint64(now.Unix()), s.skew); err != nil {
		if errors.Is(err, epoch.ErrFuture) {
			s.futureEpoch(e, now)
		} else {
			s.mu.Unlock()
		}
		return err
	}
	cleared := s.clock != nil && !s.clockFault(now)
	if cleared {
		s.clock = nil
	}
	s.fresh = time.Unix(int64(e.IssuedAt), 0)
	if s.cfg.ArrivalFreshness {
		s.fresh = now
	}
	s.finish(Applied{Epoch: e.Number, IssuedAt: e.IssuedAt, Start: start}, e.Entries, now)
	if cleared {
		s.cfg.Logger.Info("qsrm: clock alarm ended", "epoch", e.Number)
		s.alarm(ClockAlarm{Epoch: e.Number})
	}
	return nil
}

// ApplySnapshot verifies and applies a newer snapshot. Entries already held
// stay until they expire. A snapshot does not say when it was issued, so
// the view stays stale until the epoch after it arrives.
func (s *State) ApplySnapshot(sn *epoch.Snapshot) error {
	start, now := time.Now(), s.cfg.Now()
	s.mu.Lock()
	if err := s.chain.AcceptSnapshot(sn, s.cfg.Trust); err != nil {
		s.mu.Unlock()
		return err
	}
	if s.cfg.ArrivalFreshness {
		s.fresh = now
	}
	s.finish(Applied{Epoch: sn.Number, Start: start}, sn.Entries, now)
	return nil
}

// finish updates the sets and everything bound to es. It is called with mu
// held and releases it before running callbacks.
func (s *State) finish(a Applied, es []epoch.Entry, now time.Time) {
	var cancel []*stream
	conns := map[string]struct{}{}
	for _, e := range es {
		s.set.Add(e)
		id := string(e.ID)
		var sts map[*stream]struct{}
		var ses map[*Session]struct{}
		switch e.Type {
		case epoch.TypeToken:
			sts = s.byJTI[id]
		case epoch.TypeCred:
			sts, ses = s.byCred[id], s.sesCred[id]
		case epoch.TypeKey:
			sts, ses = s.byKey[id], s.sesKey[id]
		}
		for st := range sts {
			cancel = append(cancel, st)
			s.unbind(st)
		}
		for p := range ses {
			if !p.revoked {
				p.revoked = true
				a.Sessions++
				conns[p.Conn] = struct{}{}
			}
		}
	}
	for c := range conns {
		for p := range s.sesConn[c] {
			if !p.revoked {
				delete(conns, c)
				break
			}
		}
	}
	s.prune(uint64(now.Unix()))
	s.arm(now)
	s.mu.Unlock()

	for _, st := range cancel {
		st.cancel(errRevoked)
	}
	a.Entries, a.Streams, a.Dur = len(es), len(cancel), time.Since(a.Start)
	if s.cfg.OnConnRevoked != nil {
		for c := range conns {
			s.cfg.OnConnRevoked(c)
		}
	}
	if s.cfg.OnApply != nil {
		s.cfg.OnApply(a)
	}
}

// prune drops expired entries and sessions. It walks everything under the
// lock, so large sets are walked less often: every second up to 5,000
// objects, every 20 s at 100,000.
func (s *State) prune(now uint64) {
	if now < s.nextPrune {
		return
	}
	s.set.Prune(now, s.skew)
	for _, p := range s.sessions {
		if epoch.Expired(epoch.Entry{Type: epoch.TypeCred, NotAfter: p.NotAfter}, now, s.skew) {
			s.dropSession(p)
		}
	}
	s.nextPrune = now + max(1, uint64(s.set.Len()+len(s.sessions))/5000)
}

// arm schedules the moment the view goes stale. Under fail-closed every
// open stream is cancelled then; otherwise a stream opened before a
// partition would outlive S.
func (s *State) arm(now time.Time) {
	if s.cfg.FailOpen || s.closed || s.fresh.IsZero() {
		return
	}
	d := max(s.cfg.Staleness-now.Sub(s.fresh), 0) + time.Millisecond
	if s.timer == nil {
		s.timer = time.AfterFunc(d, s.onStale)
	} else {
		s.timer.Reset(d)
	}
}

func (s *State) onStale() {
	s.mu.Lock()
	now := s.cfg.Now()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if !s.isStale(now) { // an epoch arrived meanwhile
		s.arm(now)
		s.mu.Unlock()
		return
	}
	cancel := s.unbindAll()
	s.mu.Unlock()
	for _, st := range cancel {
		st.cancel(errStale)
	}
}

// ReasonOf returns the rejection reason in err, or "".
func ReasonOf(err error) Reason {
	var r *Rejection
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}
