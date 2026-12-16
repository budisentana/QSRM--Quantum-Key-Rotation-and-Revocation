// Package controlplane implements the QSRM control plane (docs/protocol.md,
// Sections 4, 5, 8 and 9): it batches revocations into signed, hash-chained
// epochs, keeps the live revocation set and the key set, and serves the
// Revocation, KeySet and Admin services.
package controlplane

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/qsrmpb"
	"github.com/budisentana/qsrm/wire"
)

// Defaults of Section 10.
const (
	DefaultBMax   = 64
	DefaultTBatch = 100 * time.Millisecond
	DefaultTHB    = time.Second
	DefaultSkew   = 2 * time.Second
	DefaultRetain = 256 // G_max: a larger gap is closed with a snapshot
)

// NeverExpires as a KEY entry's not_after: a compromised key can sign any
// expiry, so its revocation must outlive everything.
const NeverExpires = math.MaxUint64

const maxID = 1024

var (
	ErrTooOld  = errors.New("controlplane: epoch no longer kept")
	ErrInvalid = errors.New("controlplane: invalid entry")
	ErrClosed  = errors.New("controlplane: closed")
)

// Config of a control plane; zero values mean the defaults.
type Config struct {
	Signer epoch.Signer
	BMax   int
	TBatch time.Duration
	THB    time.Duration
	Skew   time.Duration
	Retain int // epochs kept for Range and Subscribe
	// StorePath is the append-only log of accepted entries and closed
	// epochs. Empty: memory only, and services reject the chain of a
	// restarted control plane.
	StorePath string
	// Sync calls fsync on every record, to survive a host crash and not
	// only a process crash.
	Sync    bool
	Rotator Rotator // for Admin.RotateEmergency
	Now     func() time.Time
}

// CP is a running control plane.
type CP struct {
	cfg   Config
	keys  *Keys
	store *store
	req   chan revokeReq
	stop  chan struct{}
	done  chan struct{}
	once  sync.Once

	// Owned by the loop goroutine.
	pending []pendingEntry

	mu       sync.RWMutex
	accepted *epoch.Set // every accepted entry: dedup and Check
	live     *epoch.Set // entries in closed epochs: snapshots
	log      []record   // the last Retain epochs, consecutive
	last     epoch.Chain
	notify   chan struct{} // closed and replaced when an epoch closes
	snap     *epoch.Snapshot
	err      error // a failed store or signer stops publication
	stats    Stats
}

// Stats are counters since the start.
type Stats struct {
	Epochs, Heartbeats, Entries, Snapshots uint64
	SignNs                                 int64
}

type record struct {
	e  *epoch.Epoch
	pb *qsrmpb.Epoch // shared, read-only
}

// pendingEntry is an accepted entry that is not yet in an epoch.
type pendingEntry struct {
	epoch.Entry
	at uint64 // when it was accepted, Unix seconds rounded down
}

type revokeReq struct {
	es    []epoch.Entry
	reply chan revokeResp
}
type revokeResp struct {
	at  time.Time
	err error
}

// New loads the store, if any, and starts the control plane.
func New(cfg Config) (*CP, error) {
	if cfg.Signer == nil {
		return nil, errors.New("controlplane: Signer is required")
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&cfg.TBatch, DefaultTBatch)
	def(&cfg.THB, DefaultTHB)
	def(&cfg.Skew, DefaultSkew)
	if cfg.BMax == 0 {
		cfg.BMax = DefaultBMax
	}
	if cfg.Retain == 0 {
		cfg.Retain = DefaultRetain
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	c := &CP{cfg: cfg, keys: NewKeys(), req: make(chan revokeReq), stop: make(chan struct{}), done: make(chan struct{}),
		accepted: epoch.NewSet(), live: epoch.NewSet(), notify: make(chan struct{})}
	if cfg.StorePath != "" {
		if err := c.load(); err != nil {
			return nil, err
		}
	}
	go c.loop()
	return c, nil
}

// load replays the store: the chain continues where it stopped, and entries
// that were acknowledged but not yet in an epoch are pending again.
func (c *CP) load() error {
	open := map[string]pendingEntry{}
	key := func(e epoch.Entry) string { return string(rune(e.Type)) + string(e.ID) }
	var order []string
	// The store has no acceptance times. An entry was accepted after the
	// epochs stored before it were closed, so the last issued_at is a lower
	// bound, which is the safe side for issuedAt.
	var since uint64
	st, err := openStore(c.cfg.StorePath, c.cfg.Sync, func(e *epoch.Epoch) error {
		if e.Number != c.last.Last+1 || e.Prev != c.last.Hash {
			return fmt.Errorf("controlplane: store: epoch %d does not follow %d", e.Number, c.last.Last)
		}
		for _, en := range e.Entries {
			c.accepted.Add(en)
			c.live.Add(en)
			delete(open, key(en))
		}
		c.append(e)
		since = e.IssuedAt
		return nil
	}, func(en epoch.Entry) {
		if _, ok := open[key(en)]; !ok {
			order = append(order, key(en))
			open[key(en)] = pendingEntry{en, since}
		}
		c.accepted.Add(en)
	})
	if err != nil {
		return err
	}
	for _, k := range order {
		if en, ok := open[k]; ok {
			c.pending = append(c.pending, en)
			delete(open, k)
		}
	}
	c.store = st
	return nil
}

// Close stops the control plane. Entries still pending stay in the store.
func (c *CP) Close() {
	c.once.Do(func() { close(c.stop) })
	<-c.done
}

// Keys is the key set served by the KeySet service.
func (c *CP) Keys() *Keys { return c.keys }

// Revoke accepts entries for the open epoch and returns the time T from
// which the revocation window is counted. Entries already accepted are
// skipped.
func (c *CP) Revoke(es []epoch.Entry) (time.Time, error) {
	for _, e := range es {
		if !e.Type.Valid() || len(e.ID) == 0 || len(e.ID) > maxID {
			return time.Time{}, fmt.Errorf("%w: type %d, %d-byte id", ErrInvalid, e.Type, len(e.ID))
		}
	}
	r := revokeReq{es, make(chan revokeResp, 1)}
	select {
	case c.req <- r:
	case <-c.done:
		return time.Time{}, ErrClosed
	}
	resp := <-r.reply
	return resp.at, resp.err
}

// loop closes epochs (Section 4.3).
func (c *CP) loop() {
	defer close(c.done)
	if c.store != nil {
		defer c.store.close()
	}
	hb := time.NewTimer(c.cfg.THB)
	batch := time.NewTimer(time.Hour)
	batch.Stop()
	if len(c.pending) > 0 {
		batch.Reset(c.cfg.TBatch)
	}
	defer hb.Stop()
	defer batch.Stop()
	for {
		closed := false
		select {
		case <-c.stop:
			return
		case r := <-c.req:
			was := len(c.pending)
			resp := c.accept(r.es)
			r.reply <- resp
			for len(c.pending) >= c.cfg.BMax {
				c.closeEpoch(c.cfg.BMax)
				closed = true
			}
			switch {
			case len(c.pending) == 0:
				batch.Stop()
			case was == 0 || closed:
				batch.Reset(c.cfg.TBatch)
			}
		case <-batch.C:
			for len(c.pending) > 0 {
				c.closeEpoch(min(len(c.pending), c.cfg.BMax))
			}
			closed = true
		case <-hb.C:
			if len(c.pending) == 0 {
				c.closeEpoch(0)
			}
			closed = true // an epoch with entries is due within T_batch
		}
		if closed {
			hb.Reset(c.cfg.THB)
		}
	}
}

// accept stores the new entries before they are acknowledged.
func (c *CP) accept(es []epoch.Entry) revokeResp {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return revokeResp{err: c.err}
	}
	at := c.cfg.Now()
	for _, e := range es {
		if !c.accepted.Add(e) {
			continue
		}
		if c.store != nil {
			if err := c.store.entry(e); err != nil {
				c.err = err
				return revokeResp{err: err}
			}
		}
		c.pending = append(c.pending, pendingEntry{e, uint64(at.Unix())})
	}
	return revokeResp{at: at}
}

// issuedAt is the issued_at of an epoch that is closed at now and leaves the
// entries left pending. Every entry accepted before it must be in this epoch
// or an earlier one (Section 4.3), so it is not later than the acceptance of
// any entry left.
func issuedAt(now uint64, left []pendingEntry) uint64 {
	for _, p := range left {
		now = min(now, p.at)
	}
	return now
}

// closeEpoch signs, stores and publishes an epoch with the first n pending
// entries. It is stored before anyone can see it, so a restarted control
// plane never signs a second version of an epoch.
func (c *CP) closeEpoch(n int) {
	now := uint64(c.cfg.Now().Unix())
	t0 := time.Now()
	es := make([]epoch.Entry, n)
	for i, p := range c.pending[:n] {
		es[i] = p.Entry
	}
	e, err := epoch.Sign(c.cfg.Signer, c.last.Last+1, c.last.Hash, issuedAt(now, c.pending[n:]), es)
	sign := time.Since(t0)
	if err == nil && c.store != nil {
		err = c.store.epoch(e)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		// Stop publishing: services go stale and fail closed.
		c.err = err
		c.pending = c.pending[n:]
		return
	}
	c.pending = c.pending[n:]
	if len(c.pending) == 0 {
		c.pending = nil
	}
	for _, en := range e.Entries {
		c.live.Add(en)
	}
	// This clock may run ahead of a service's by skew, and the service
	// itself tolerates skew: keep entries for both.
	if e.Number%64 == 0 {
		c.live.Prune(now, c.skew())
		c.accepted.Prune(now, c.skew())
	}
	c.append(e)
	c.stats.Epochs++
	c.stats.Entries += uint64(n)
	if n == 0 {
		c.stats.Heartbeats++
	}
	c.stats.SignNs += sign.Nanoseconds()
	close(c.notify)
	c.notify = make(chan struct{})
}

func (c *CP) skew() uint64 { return 2 * uint64(math.Ceil(c.cfg.Skew.Seconds())) }

func (c *CP) append(e *epoch.Epoch) {
	if len(c.log) >= c.cfg.Retain {
		c.log = append(c.log[:0:0], c.log[len(c.log)-c.cfg.Retain+1:]...)
	}
	c.log = append(c.log, record{e, wire.EpochToProto(e)})
	c.last = epoch.Chain{Last: e.Number, Hash: e.Hash()}
	c.snap = nil
}

// Latest returns the number of the last closed epoch.
func (c *CP) Latest() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.last.Last
}

// Err returns the error that stopped publication, if any.
func (c *CP) Err() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.err
}

func (c *CP) Stats() Stats {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.stats
}

// records returns the kept epochs in [from, to] (to 0: the latest) and a
// channel that is closed when the next epoch closes.
func (c *CP) records(from, to uint64) ([]record, <-chan struct{}, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	from = max(from, 1)
	if to == 0 || to > c.last.Last {
		to = c.last.Last
	}
	if from > to {
		return nil, c.notify, nil
	}
	first := c.last.Last + 1 - uint64(len(c.log))
	if from < first {
		return nil, nil, fmt.Errorf("%w: %d, oldest is %d", ErrTooOld, from, first)
	}
	return c.log[from-first : to-first+1 : to-first+1], c.notify, nil
}

// Range returns epochs [from, to]; to 0 means the latest.
func (c *CP) Range(from, to uint64) ([]*epoch.Epoch, error) {
	rs, _, err := c.records(from, to)
	out := make([]*epoch.Epoch, len(rs))
	for i, r := range rs {
		out[i] = r.e
	}
	return out, err
}

// Snapshot returns the signed live set at the latest epoch. It is signed
// once per epoch, on demand.
func (c *CP) Snapshot() (*epoch.Snapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.snap != nil {
		return c.snap, nil
	}
	c.live.Prune(uint64(c.cfg.Now().Unix()), c.skew())
	s, err := epoch.SignSnapshot(c.cfg.Signer, c.last.Last, c.last.Hash, c.live.Entries())
	if err == nil {
		c.snap = s
		c.stats.Snapshots++
	}
	return s, err
}
