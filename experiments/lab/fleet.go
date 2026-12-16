package lab

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"

	"google.golang.org/grpc"

	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/interceptor"
	"github.com/budisentana/qsrm/qsrmpb"
	"github.com/budisentana/qsrm/wire"
)

// Fleet is M services following one control plane, each over its own
// counted connection. The first Full of them verify and apply every epoch;
// the others only receive, so that a large fleet does not take the CPU that
// the control plane needs on this one machine.
type Fleet struct {
	Bytes []*Bytes
	stop  context.CancelFunc
	conns sync.WaitGroup

	mu      sync.Mutex
	arrived map[uint64][]time.Time // epoch -> when each full service had applied it
	full    int
	latest  uint64
}

// NewFleet starts the services and waits until they are up to date. pull 0
// means push.
func NewFleet(cp *CP, m, full int, pull time.Duration) *Fleet {
	ctx, cancel := context.WithCancel(context.Background())
	f := &Fleet{stop: cancel, arrived: map[uint64][]time.Time{}, full: min(m, full)}
	for i := range m {
		b := &Bytes{}
		f.Bytes = append(f.Bytes, b)
		if i < f.full {
			st := interceptor.NewState(interceptor.Config{Trust: cp.Trust, Staleness: time.Hour,
				OnApply: func(a interceptor.Applied) {
					now := time.Now()
					f.mu.Lock()
					f.arrived[a.Epoch] = append(f.arrived[a.Epoch], now)
					f.latest = max(f.latest, a.Epoch)
					f.mu.Unlock()
				}})
			f.conns.Add(1)
			go func() {
				defer f.conns.Done()
				(&interceptor.Syncer{State: st, Dial: cp.Dial(b), Pull: pull, Watchdog: 10 * time.Second}).Run(ctx)
				st.Close()
			}()
			WaitFresh(st)
			continue
		}
		cc := Must1(cp.Dial(b)(ctx))
		f.conns.Add(1)
		go func() {
			defer f.conns.Done()
			defer cc.Close()
			f.drain(ctx, cc, pull)
		}()
	}
	return f
}

// drain follows the epochs without checking them.
func (f *Fleet) drain(ctx context.Context, cc *grpc.ClientConn, pull time.Duration) {
	cl := qsrmpb.NewRevocationClient(cc)
	if pull == 0 {
		st := Must1(cl.Subscribe(ctx, &qsrmpb.SubscribeRequest{FromEpoch: 1}))
		for ctx.Err() == nil {
			if _, err := st.Recv(); err != nil {
				if ctx.Err() == nil {
					Must(err)
				}
				return
			}
		}
	}
	next := uint64(1)
	for ctx.Err() == nil {
		l, err := cl.Range(ctx, &qsrmpb.RangeRequest{FromEpoch: next}, grpc.MaxCallRecvMsgSize(wire.MaxMsg))
		if err != nil {
			if ctx.Err() == nil {
				Must(err)
			}
			return
		}
		if n := len(l.Epochs); n > 0 {
			next = l.Epochs[n-1].Epoch + 1
		}
		select {
		case <-time.After(pull):
		case <-ctx.Done():
		}
	}
}

func (f *Fleet) Stop() { f.stop(); f.conns.Wait() }

// Received is the number of bytes service i got and sent so far.
func (f *Fleet) Received(i int) int64 { return f.Bytes[i].In.Load() + f.Bytes[i].Out.Load() }

func (f *Fleet) Total() (n int64) {
	for i := range f.Bytes {
		n += f.Received(i)
	}
	return n
}

// AllApplied returns when the last full service applied epoch n, or false.
func (f *Fleet) AllApplied(n uint64) (time.Time, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ts := f.arrived[n]
	if len(ts) < f.full {
		return time.Time{}, false
	}
	last := ts[0]
	for _, t := range ts {
		if t.After(last) {
			last = t
		}
	}
	return last, true
}

// Revoked is one accepted revocation.
type Revoked struct {
	ID string
	T  time.Time
}

// RevokeAt sends single revocations as a Poisson process of rate per second
// (evenly spaced ones would fall in step with T_batch) until ctx ends, and returns them with their acceptance times.
func RevokeAt(ctx context.Context, cp *CP, rate float64) []Revoked {
	var mu sync.Mutex
	var out []Revoked
	var wg sync.WaitGroup
	start := time.Now()
	due := start
	for k := 0; ; k++ {
		due = due.Add(time.Duration(rand.ExpFloat64() / rate * 1e9))
		time.Sleep(time.Until(due))
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := fmt.Sprintf("%022d", start.UnixNano()+int64(k)) // as long as a QTIM jti
			T := cp.Revoke(epoch.Entry{Type: epoch.TypeToken, ID: []byte(id), NotAfter: uint64(time.Now().Unix()) + 300})
			mu.Lock()
			out = append(out, Revoked{id, T})
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// EpochsOf fetches the epochs still kept and maps every entry id to its
// epoch and close order.
func EpochsOf(cp *CP, from uint64, into map[string]uint64) (last uint64, counts map[uint64]int) {
	cc := Must1(cp.Dial(nil)(context.Background()))
	defer cc.Close()
	counts = map[uint64]int{}
	// In pages: 30 s at 1,000 epochs per second exceed one message.
	const page = 1000
	cl := qsrmpb.NewRevocationClient(cc)
	for {
		l := Must1(cl.Range(context.Background(), &qsrmpb.RangeRequest{FromEpoch: from, ToEpoch: from + page - 1}, grpc.MaxCallRecvMsgSize(wire.MaxMsg)))
		for _, e := range l.Epochs {
			counts[e.Epoch] = len(e.Entries)
			for _, en := range e.Entries {
				into[string(en.Id)] = e.Epoch
			}
			last = e.Epoch
		}
		if len(l.Epochs) < page {
			break
		}
		from += page
	}
	return last, counts
}

// CaughtUp waits until every full service has applied epoch n.
func (f *Fleet) CaughtUp(n uint64) {
	for end := time.Now().Add(60 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, ok := f.AllApplied(n); ok {
			return
		}
		if time.Now().After(end) {
			Must(fmt.Errorf("the services did not reach epoch %d", n))
		}
	}
}

// Latest is the newest epoch that any full service applied.
func (f *Fleet) Latest() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.latest
}
