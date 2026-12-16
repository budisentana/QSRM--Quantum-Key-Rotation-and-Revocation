// Package qsrm4: how long until a revoked credential is rejected on an open
// channel?
//
// Each repetition takes a fresh token and a fresh QSAM credential, opens a
// server stream with each and sends unary RPCs with each at a fixed
// interval. Both credentials are revoked in one Admin.Revoke at a random
// time. T is the control plane's acceptance time; all processes share one
// clock. For every credential and RPC type:
//
//	delta_server  T to the service's first rejection, or to the moment it
//	              cancels the stream
//	delta_client  T to the client seeing it
//
// The unary values include up to one probe interval. "applied" is the time
// until the service had applied the epoch, "over_bound" that minus the
// bound of Section 6.5. A value of +Inf means: still accepted when the
// observation ended.
//
// V1 has no revocation at all: 30 credentials per TTL are "revoked" at a
// uniformly random time of their life.
package qsrm4

import (
	"context"
	"fmt"
	"log"
	"math"
	"math/rand/v2"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/budisentana/qsrm/adapters/qsam"
	"github.com/budisentana/qsrm/adapters/qsam/pki"
	"github.com/budisentana/qsrm/adapters/qtim"
	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/experiments/lab"
	"github.com/budisentana/qsrm/interceptor"
	"github.com/budisentana/qsrm/qsrmpb"
)

// kinds index the four things that are watched per repetition.
var kinds = [4]string{"cred=token rpc=unary", "cred=token rpc=stream", "cred=qsam rpc=unary", "cred=qsam rpc=stream"}

// watch collects the events of one repetition.
type watch struct {
	mu             sync.Mutex
	T              time.Time
	server, client [4]time.Time
	accepted       [4]time.Time // newest accepted unary RPC
	done           chan struct{}
	want           int // events still missing
}

// event notes the earliest rejection. Callbacks of concurrent RPCs can run
// in any order, so the time stamps decide, not the order of the calls.
func (w *watch) event(at *time.Time, t time.Time) {
	if at.IsZero() {
		*at = t
		if w.want--; w.want == 0 {
			close(w.done)
		}
	} else if t.Before(*at) {
		*at = t
	}
}

// late is how long after the first rejection an RPC was still accepted.
func (w *watch) late() (ms float64) {
	for k, t := range w.accepted {
		if !w.server[k].IsZero() && t.After(w.server[k]) {
			ms = max(ms, lab.Ms(t.Sub(w.server[k])))
		}
	}
	return ms
}

type svc struct {
	p         *pki.PKI
	ti        *lab.TokenIssuer
	qi        *lab.QSAMIssuer
	tokenCC   *grpc.ClientConn
	qsamAddr  string
	mu        sync.Mutex
	byID      map[string]*watch
	stopToken func()
	stopQSAM  func()
}

func (s *svc) decision(d interceptor.Decision) {
	k, id := 0, d.Subject.JTI
	if d.Subject.Cred != "" {
		k, id = 2, d.Subject.Cred
	}
	if d.Stream {
		k++
	}
	s.mu.Lock()
	w := s.byID[id]
	s.mu.Unlock()
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if d.Err != nil {
		w.event(&w.server[k], d.At)
	} else if !d.Stream && d.At.After(w.accepted[k]) {
		w.accepted[k] = d.At
	}
}

func newSvc(p *pki.PKI, st *interceptor.State, ck interceptor.Checker, teardown *interceptor.ConnRegistry) *svc {
	s := &svc{p: p, ti: lab.NewTokenIssuer(), qi: lab.NewQSAMIssuer(), byID: map[string]*watch{}}
	var addr string
	addr, s.stopToken = lab.TokenService(p, s.ti.Verifier(), ck, s.decision)
	s.tokenCC = lab.Must1(grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(p.Client()))))
	s.qsamAddr, s.stopQSAM = lab.QSAMService(p, s.qi.Enrol(lab.ServiceID), s.qi.Trust,
		&qsam.Server{State: st, Checker: ck, Conns: teardown, OnDecision: s.decision,
			// With V5 the client may already be on a new connection, where the
			// handshake is refused instead of the RPC.
			OnRefused: s.decision})
	return s
}

func (s *svc) stop() { s.tokenCC.Close(); s.stopToken(); s.stopQSAM() }

// rep runs one repetition. revoke is called after wait and returns T.
func (s *svc) rep(ttl, every, wait, limit time.Duration, revoke func(...epoch.Entry) time.Time) (*watch, [2]epoch.Entry) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tok := s.ti.Token(ttl)
	id := s.qi.Enrol("client")
	ents := [2]epoch.Entry{lab.Must1(qtim.TokenEntry(tok)), lab.Must1(qsam.CredentialEntry(id.Credential))}
	w := &watch{done: make(chan struct{}), want: 8}
	s.mu.Lock()
	s.byID[string(ents[0].ID)], s.byID[string(ents[1].ID)] = w, w
	s.mu.Unlock()
	qcc := lab.DialQSAM(s.p, s.qsamAddr, s.qi.Client(id, nil))
	defer qcc.Close()
	tctx := lab.WithToken(ctx, tok)
	var wg sync.WaitGroup
	saw := func(k int) {
		w.mu.Lock()
		w.event(&w.client[k], time.Now())
		w.mu.Unlock()
	}
	for i, c := range []struct {
		ctx context.Context
		cc  *grpc.ClientConn
	}{{tctx, s.tokenCC}, {ctx, qcc}} {
		st := lab.Must1(lab.Ticks(c.ctx, c.cc))
		lab.Must(st.Recv())
		lab.Must(lab.Do(c.ctx, c.cc))
		wg.Add(2)
		go func() {
			defer wg.Done()
			for st.Recv() == nil {
			}
			if ctx.Err() == nil {
				saw(2*i + 1)
			}
		}()
		go func() {
			defer wg.Done()
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if lab.Do(c.ctx, c.cc) != nil && ctx.Err() == nil {
						saw(2 * i)
					}
				}()
				select {
				case <-t.C:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	time.Sleep(wait)
	// A fast strategy can reject before Revoke has returned, so rejections
	// are noted at any time. Nothing may be rejected before T.
	w.T = revoke(ents[:]...)
	select {
	case <-w.done:
	case <-time.After(limit):
	}
	time.Sleep(3 * every) // would show acceptance after a rejection
	cancel()
	wg.Wait()
	s.mu.Lock()
	delete(s.byID, string(ents[0].ID))
	delete(s.byID, string(ents[1].ID))
	s.mu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	for k, t := range w.server {
		if !t.IsZero() && t.Before(w.T) {
			lab.Must(fmt.Errorf("%s rejected %v before the revocation", kinds[k], w.T.Sub(t)))
		}
	}
	return w, ents
}

type config struct {
	name     string
	tBatch   time.Duration
	pull     time.Duration
	remote   bool
	cache    time.Duration
	teardown bool
	parallel int
	every    time.Duration
}

func Run(o *lab.Out, reps int, quick bool) {
	p := lab.Must1(pki.New(false))
	const ms = time.Millisecond
	cfgs := []config{
		{"strategy=V2 p=1s", 100 * ms, time.Second, false, 0, false, 1, 5 * ms},
		{"strategy=V2 p=5s", 100 * ms, 5 * time.Second, false, 0, false, 3, 10 * ms},
		{"strategy=V2 p=30s", 100 * ms, 30 * time.Second, false, 0, false, 10, 50 * ms},
		{"strategy=V3 t_batch=10ms", 10 * ms, 0, false, 0, false, 1, 2 * ms},
		{"strategy=V3 t_batch=100ms", 100 * ms, 0, false, 0, false, 1, 2 * ms},
		{"strategy=V3 t_batch=1s", time.Second, 0, false, 0, false, 1, 5 * ms},
		{"strategy=V4 cache=0", 100 * ms, 0, true, 0, false, 1, 2 * ms},
		{"strategy=V4 cache=1s", 100 * ms, 0, true, time.Second, false, 1, 5 * ms},
		{"strategy=V5 t_batch=100ms", 100 * ms, 0, false, 0, true, 1, 2 * ms},
	}
	rtts := []time.Duration{0, 10 * ms, 50 * ms}
	ttls := []time.Duration{30 * time.Second, 60 * time.Second, 300 * time.Second}
	if quick {
		cfgs = append(cfgs[:1:1], cfgs[3:]...)
		rtts, ttls = rtts[1:2], []time.Duration{4 * time.Second, 8 * time.Second}
	}
	raw := o.Table("deltas.csv", "config", "rtt_ms", "kind", "rep", "delta_server_ms", "delta_client_ms", "applied_ms", "bound_ms", "accepted_after_rejection_ms")
	for _, rtt := range rtts {
		lab.SetRTT(rtt)
		for _, c := range cfgs {
			run(o, raw, p, c, rtt, reps)
		}
	}
	lab.SetRTT(0)
	v1(o, raw, p, ttls, reps)
}

func inf(t, T time.Time) float64 {
	if t.IsZero() {
		return math.Inf(1)
	}
	return lab.Ms(t.Sub(T))
}

func run(o *lab.Out, raw *lab.Table, p *pki.PKI, c config, rtt time.Duration, reps int) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cp := lab.StartCP(p, "127.0.0.1", "-t-batch", c.tBatch.String())
	defer cp.Stop()
	reg := interceptor.NewConnRegistry()
	// Which entries each epoch brought is not in Applied, so note the
	// entries' arrival by looking at the state right after each epoch.
	var mu sync.Mutex
	pending := map[string]*time.Time{}
	var st *interceptor.State
	cfg := interceptor.Config{Trust: cp.Trust, Staleness: c.pull + 5*time.Second}
	cfg.OnApply = func(a interceptor.Applied) {
		end := time.Now()
		mu.Lock()
		defer mu.Unlock()
		for id, t := range pending {
			if t.IsZero() && st.Check(ctx, interceptor.Subject{JTI: id}) != nil {
				*t = end
			}
		}
	}
	if c.teardown {
		cfg.OnConnRevoked = func(a string) { reg.GoAway(a) }
	}
	st = interceptor.NewState(cfg)
	defer st.Close()
	var ck interceptor.Checker = st
	if c.remote {
		cc := lab.Must1(cp.Dial(nil)(ctx))
		defer cc.Close()
		ck = &interceptor.RemoteChecker{Client: qsrmpb.NewRevocationClient(cc), Cache: c.cache}
	} else {
		go (&interceptor.Syncer{State: st, Dial: cp.Dial(nil), Pull: c.pull}).Run(ctx)
		lab.WaitFresh(st)
	}
	s := newSvc(p, st, ck, reg)
	defer s.stop()

	// Section 6.5, without d_apply: batching plus one trip for push, or one
	// period and one round trip for pull.
	bound := c.tBatch + rtt/2
	if c.pull > 0 {
		bound = c.tBatch + c.pull + rtt
	}
	// Revoke at a uniformly random point of the pull or cache period.
	phase := max(c.pull, c.cache, 300*time.Millisecond)
	limit := 2*c.pull + 5*time.Second
	if c.remote {
		limit = 3 * time.Second // its streams never end
	}
	var server, client [4][]float64
	var applied, over []float64
	var rmu sync.Mutex
	next := make(chan int)
	var wg sync.WaitGroup
	for range c.parallel {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				var at time.Time
				w, _ := s.rep(time.Hour, c.every, rand.N(phase), limit, func(es ...epoch.Entry) time.Time {
					mu.Lock()
					pending[string(es[0].ID)] = &at
					mu.Unlock()
					return cp.Revoke(es...)
				})
				mu.Lock()
				ap := inf(at, w.T)
				for id, t := range pending {
					if t == &at {
						delete(pending, id)
					}
				}
				mu.Unlock()
				rmu.Lock()
				if !c.remote {
					applied, over = append(applied, ap), append(over, ap-lab.Ms(bound))
				}
				for k := range kinds {
					ds, dc := inf(w.server[k], w.T), inf(w.client[k], w.T)
					server[k], client[k] = append(server[k], ds), append(client[k], dc)
					raw.Row(c.name, lab.Ms(rtt), kinds[k], i, ds, dc, ap, lab.Ms(bound), w.late())
				}
				if l := w.late(); l > 0 {
					log.Printf("%s: an RPC was accepted %.3f ms after the first rejection", c.name, l)
				}
				rmu.Unlock()
			}
		}()
	}
	for i := range reps {
		next <- i
	}
	close(next)
	wg.Wait()
	name := fmt.Sprintf("%s rtt=%v", c.name, rtt)
	for k, kind := range kinds {
		o.Sum(name+" "+kind, "delta_server", "ms", server[k])
		o.Sum(name+" "+kind, "delta_client", "ms", client[k])
	}
	if !c.remote {
		o.Sum(name, "applied", "ms", applied)
		o.Sum(name, "applied_over_bound", "ms", over)
	}
}

func v1(o *lab.Out, raw *lab.Table, p *pki.PKI, ttls []time.Duration, reps int) {
	st := interceptor.NewState(interceptor.Config{}) // only holds the sessions
	s := newSvc(p, st, interceptor.NoCheck{}, nil)
	defer s.stop()
	var wg sync.WaitGroup
	var mu sync.Mutex
	res := map[time.Duration]*[4][]float64{}
	for _, ttl := range ttls {
		res[ttl] = &[4][]float64{}
		for i := range reps {
			wg.Add(1)
			go func() {
				defer wg.Done()
				time.Sleep(rand.N(time.Second))
				wait := rand.N(ttl)
				w, _ := s.rep(ttl, 100*time.Millisecond, wait, ttl-wait+5*time.Second, func(...epoch.Entry) time.Time { return time.Now() })
				mu.Lock()
				defer mu.Unlock()
				for k := range kinds {
					d := inf(w.server[k], w.T)
					res[ttl][k] = append(res[ttl][k], d)
					raw.Row(fmt.Sprintf("strategy=V1 ttl=%v", ttl), 0, kinds[k], i, d, inf(w.client[k], w.T), "", "", w.late())
				}
			}()
		}
	}
	wg.Wait()
	for _, ttl := range ttls {
		for k, kind := range kinds {
			o.Sum(fmt.Sprintf("strategy=V1 ttl=%v %s", ttl, kind), "delta_server", "ms", res[ttl][k])
		}
	}
}
