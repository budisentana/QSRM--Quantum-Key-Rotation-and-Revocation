// Package qsrm2: what does emergency rotation (R2) cost under load?
//
// Ten services call each other in a mesh: service i calls i+1, i+2 and i+3,
// which gives 30 caller-callee pairs with one credential each. Under open-
// loop load at 25% and 75% of the mesh's closed-loop maximum, the issuer key
// is revoked in one control-plane action. Issuers: QTIM 3-of-5, QTIM's
// single-key ML-DSA-65 baseline, and, for QSAM sessions, an ML-DSA-65
// credential issuer whose KEY entry evicts every session at once.
//
// T is when the control plane accepted the KEY entry. Key generation and
// activation happen before it and are reported separately.
//
// QSRM2b (RunPreissued) repeats this for the two token issuers with tokens
// issued in advance; see preissue.go.
package qsrm2

import (
	"context"
	"fmt"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"

	"github.com/budisentana/qsam/qsam/credential"
	"github.com/budisentana/qsam/qsam/handshake"
	"github.com/budisentana/qsrm/adapters/qsam"
	"github.com/budisentana/qsrm/adapters/qsam/pki"
	"github.com/budisentana/qsrm/adapters/qtim"
	"github.com/budisentana/qsrm/controlplane"
	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/experiments/lab"
	"github.com/budisentana/qsrm/interceptor"
	"github.com/budisentana/qsrm/qsrmpb"
)

const (
	services = 10
	fanout   = 3
	before   = 1500 * time.Millisecond // load before the rotation
	after    = 1500 * time.Millisecond // load after the last pair recovered
	give     = 30 * time.Second        // a pair must recover within this
)

// inflight caps the concurrent RPCs per pair. QSAM rejects an RPC whose
// sequence number is more than 1,024 behind the newest, which honest clients
// hit with about that many RPCs in flight on one session. Latency still
// counts from the scheduled time, so waiting here is not hidden.
const inflight = 512

const tokenTTL = 10 * time.Minute

type edge struct {
	cc        *grpc.ClientConn
	slots     chan struct{}
	renewed   atomic.Int64           // when it got its new credential (Unix ns)
	recovered atomic.Int64           // when its first RPC with that succeeded
	from, to  string                 // token meshes: caller and callee
	held      atomic.Pointer[string] // QSRM2b: token under the next key
}

func newEdge() *edge { return &edge{slots: make(chan struct{}, inflight)} }

type mesh struct {
	edges   []*edge
	renewal atomic.Int64 // credentials issued
	// QSRM2b: run before the load of every repetition, returns how long the
	// issuer took for all tokens. nil otherwise.
	preissue func() time.Duration
	switched atomic.Int64 // pairs that took their held token
	rejects  [3]atomic.Int64
	rotate   func() (T time.Time, prepare time.Duration)
	cleanup  func()
	stop     func()
}

var reasons = []interceptor.Reason{interceptor.Revoked, interceptor.Stale, interceptor.UnknownKey}

func (m *mesh) decision(d interceptor.Decision) {
	r := interceptor.ReasonOf(d.Err)
	for i, x := range reasons {
		if r == x {
			m.rejects[i].Add(1)
		}
	}
}

func tokenMesh(p *pki.PKI, single, pre bool) *mesh {
	ctx, cancel := context.WithCancel(context.Background())
	q := startQTIM(single)
	sb := &standby{cluster: q}
	cfg := controlplane.Config{Rotator: q}
	if pre {
		cfg.Rotator = sb
	}
	cp, core, stopCP := lab.InProcess(p, cfg)
	first := q.keys()[0]
	first.Status = controlplane.StatusActive
	core.Keys().Put(first)
	m := &mesh{}
	var addrs []string
	var keysets []*qtim.KeySet
	for i := range services {
		st := cp.Follow(ctx, interceptor.Config{}, 0)
		ks := qtim.NewKeySet()
		keysets = append(keysets, ks)
		cc := lab.Must1(cp.Dial(nil)(ctx))
		ks.OnUnknown = ks.Fetch(cc)
		go ks.Follow(ctx, cc, 0, nil)
		a, _ := lab.TokenService(p, &qtim.Verifier{Keys: ks, Audience: fmt.Sprint("svc-", i)}, st, m.decision)
		addrs = append(addrs, a)
		for !ks.Has(first.Kid) {
			time.Sleep(time.Millisecond)
		}
	}
	for i := range services {
		for f := range fanout {
			j, e := (i+f+1)%services, newEdge()
			e.from, e.to = fmt.Sprint("svc-", i), fmt.Sprint("svc-", j)
			src := &qtim.TokenCache{Issue: func(ctx context.Context) (string, error) {
				if t := e.held.Swap(nil); t != nil {
					m.switched.Add(1)
					e.renewed.Store(time.Now().UnixNano())
					return *t, nil
				}
				// Other RPCs wait for this token, so it must not die with
				// the RPC that happened to ask first.
				ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), give)
				defer cancel()
				tok, err := q.issue(ctx, e.from, e.to, tokenTTL)
				if err == nil {
					m.renewal.Add(1)
					e.renewed.Store(time.Now().UnixNano())
				}
				return tok, err
			}}
			e.cc = lab.DialToken(p, addrs[j], &interceptor.Refresher{Source: src}, true)
			m.edges = append(m.edges, e)
		}
	}
	kid := first.Kid
	old := ""
	if pre {
		m.preissue = func() time.Duration { return sb.prepare(ctx, m, core.Keys(), keysets, kid) }
	}
	m.rotate = func() (time.Time, time.Duration) {
		t0 := time.Now()
		r := lab.Must1(cp.Admin.RotateEmergency(ctx, &qsrmpb.RotateRequest{OldKid: kid}))
		old, kid = kid, r.NewKid
		T := time.Unix(0, int64(r.AcceptedAtUnixNano))
		return T, T.Sub(t0)
	}
	m.cleanup = func() {
		q.retire(old)
		core.Keys().Update(func(ks []controlplane.KeyInfo) []controlplane.KeyInfo { return ks[len(ks)-1:] })
	}
	m.stop = func() { cancel(); m.close(); stopCP(); q.stop() }
	return m
}

func qsamMesh(p *pki.PKI, reps int) *mesh {
	ctx, cancel := context.WithCancel(context.Background())
	cp, _, stopCP := lab.InProcess(p, controlplane.Config{})
	// QSAM's trust store is fixed, so the standby issuer keys are in it from
	// the start ("published").
	trust := credential.TrustStore{}
	var cas []*credential.CA
	for i := range reps + 2 {
		ca := lab.Must1(credential.NewCA(fmt.Sprint("iss-", i)))
		cas, trust[ca.IssuerID()] = append(cas, ca), ca.PublicKey()
	}
	srvCA := lab.Must1(credential.NewCA("iss-servers"))
	trust["iss-servers"] = srvCA.PublicKey()
	m := &mesh{}
	var addrs []string
	for range services {
		s := &qsam.Server{State: cp.Follow(ctx, interceptor.Config{}, 0), OnDecision: m.decision}
		a, _ := lab.QSAMService(p, lab.Must1(qsam.Enrol(srvCA, lab.ServiceID, 24*time.Hour)), trust, s)
		addrs = append(addrs, a)
	}
	var cur atomic.Int64
	for i := range services {
		for f := range fanout {
			e := newEdge()
			enrol := func(context.Context) (handshake.Identity, error) {
				m.renewal.Add(1)
				id, err := qsam.Enrol(cas[cur.Load()], fmt.Sprint("svc-", i), 24*time.Hour)
				e.renewed.Store(time.Now().UnixNano())
				return id, err
			}
			c := lab.Must1(qsam.NewClient(handshake.ClientConfig{Identity: lab.Must1(enrol(ctx)), Trust: trust, ServerID: lab.ServiceID}, enrol))
			e.cc = lab.DialQSAM(p, addrs[(i+f+1)%services], c)
			m.edges = append(m.edges, e)
		}
	}
	m.rotate = func() (time.Time, time.Duration) {
		old := cas[cur.Add(1)-1].IssuerID()
		t0 := time.Now()
		T := cp.Revoke(epoch.Entry{Type: epoch.TypeKey, ID: []byte(old), NotAfter: controlplane.NeverExpires})
		return T, T.Sub(t0)
	}
	m.cleanup = func() {}
	m.stop = func() { cancel(); m.close(); stopCP() }
	return m
}

func (m *mesh) close() {
	for _, e := range m.edges {
		e.cc.Close()
	}
}

func (m *mesh) call(e *edge) error {
	e.slots <- struct{}{}
	defer func() { <-e.slots }()
	ctx, cancel := context.WithTimeout(context.Background(), give)
	defer cancel()
	start := time.Now().UnixNano()
	err := lab.Do(ctx, e.cc)
	// Only an RPC that began with the new credential, or had to wait for it,
	// proves the pair recovered.
	if r := e.renewed.Load(); err == nil && r != 0 && (start >= r || time.Now().UnixNano() > r) {
		e.recovered.CompareAndSwap(0, time.Now().UnixNano())
	}
	return err
}

// closedLoop is the throughput with 8 callers per pair.
func (m *mesh) closedLoop(d time.Duration) float64 {
	for _, e := range m.edges {
		lab.Must(m.call(e))
	}
	var n atomic.Int64
	var wg sync.WaitGroup
	end := time.Now().Add(d)
	for _, e := range m.edges {
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for time.Now().Before(end) {
					lab.Must(m.call(e))
					n.Add(1)
				}
			}()
		}
	}
	wg.Wait()
	return float64(n.Load()) / d.Seconds()
}

type sample struct {
	at  time.Duration // scheduled, relative to T
	lat float64       // ms, from the scheduled time
	ok  bool
}

// errs counts the distinct errors of failed RPCs, for the log.
type errs struct {
	mu sync.Mutex
	m  map[string]int
}

func (e *errs) add(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.m == nil {
		e.m = map[string]int{}
	}
	e.m[err.Error()]++
}

func Run(o *lab.Out, reps int, quick bool) {
	p := lab.Must1(pki.New(false))
	raw := o.Table("rotations.csv", "issuer", "load", "rate_rps", "rep", "prepare_ms", "recover_all_ms", "recover_first_ms",
		"rejected_revoked", "rejected_stale", "rejected_unknown_key", "failed_rpcs", "credentials_issued", "issue_window_ms", "p99_before_ms", "p99_after_ms", "max_after_ms")
	measure(o, raw, p, reps, quick, false, cols)
}

// measure runs every issuer and load; cs are the metrics of raw's columns.
func measure(o *lab.Out, raw *lab.Table, p *pki.PKI, reps int, quick, pre bool, cs []col) {
	issuers := []string{"qtim-3of5", "single-key", "qsam"}
	if pre {
		issuers = issuers[:2]
	}
	if only := os.Getenv("QSRM2_ISSUER"); only != "" { // debugging
		issuers = []string{only}
	}
	for _, is := range issuers {
		for _, load := range []float64{0.25, 0.75} {
			var m *mesh
			switch is {
			case "qsam":
				m = qsamMesh(p, reps)
			default:
				m = tokenMesh(p, is == "single-key", pre)
			}
			d := 3 * time.Second
			if quick {
				d = time.Second
			}
			rate := m.capacity(d) * load
			log.Printf("%s: load %.0f%% = %.0f rps", is, 100*load, rate)
			v := map[string][]float64{}
			for rep := -1; rep < reps; rep++ { // -1 warms up
				r := m.once(rate)
				if rep < 0 {
					continue
				}
				row := []any{is, load, rate, rep}
				for _, c := range cs {
					v[c.name] = append(v[c.name], r[c.name])
					row = append(row, r[c.name])
				}
				raw.Row(row...)
			}
			for _, c := range cs {
				o.Sum(fmt.Sprintf("issuer=%s load=%g", is, load), c.name, c.unit, v[c.name])
			}
			m.stop()
		}
	}
}

type col struct{ name, unit string }

var cols = []col{{"prepare", "ms"}, {"recover_all", "ms"}, {"recover_first", "ms"},
	{"rejected_revoked", "rpc"}, {"rejected_stale", "rpc"}, {"rejected_unknown_key", "rpc"}, {"failed", "rpc"},
	{"issued", "credentials"}, {"issue_window", "ms"}, {"p99_before", "ms"}, {"p99_after", "ms"}, {"max_after", "ms"}}

// load sends RPCs open loop (RPC k is due at start + k/rate) until the
// returned function is called; that waits for all of them.
func (m *mesh) load(rate float64) (start time.Time, finish func() []sample) {
	var mu sync.Mutex
	var ss []sample
	var fails errs
	var wg sync.WaitGroup
	stop := make(chan struct{})
	start = time.Now()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for k := 0; ; k++ {
			due := start.Add(time.Duration(float64(k) / rate * 1e9))
			time.Sleep(time.Until(due))
			select {
			case <-stop:
				return
			default:
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := m.call(m.edges[k%len(m.edges)])
				lat := time.Since(due)
				if err != nil {
					fails.add(err)
				}
				mu.Lock()
				ss = append(ss, sample{due.Sub(start), lab.Ms(lat), err == nil})
				mu.Unlock()
			}()
		}
	}()
	return start, func() []sample {
		close(stop)
		wg.Wait()
		if fails.m != nil {
			log.Printf("failed RPCs: %v", fails.m)
		}
		return ss
	}
}

// capacity is the highest rate the mesh sustains for d with this generator:
// p99 at most 25 ms and no failed RPC. It steps down from the closed-loop
// throughput, which persistent callers reach but open-loop arrivals do not.
func (m *mesh) capacity(d time.Duration) float64 {
	for rate := m.closedLoop(d); ; rate *= 0.85 {
		_, finish := m.load(rate)
		time.Sleep(d)
		var lat []float64
		ok := true
		for _, s := range finish() {
			lat, ok = append(lat, s.lat), ok && s.ok
		}
		p99 := lab.Quantile(lat, 0.99)
		log.Printf("  calibration: %.0f rps: p99 %.1f ms, no failures: %v", rate, p99, ok)
		if ok && p99 <= 25 {
			return rate
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (m *mesh) once(rate float64) map[string]float64 {
	var preissue time.Duration
	if m.preissue != nil {
		preissue = m.preissue()
	}
	start, finish := m.load(rate)
	time.Sleep(before)
	for _, e := range m.edges {
		e.renewed.Store(0)
		e.recovered.Store(0)
	}
	issued0, switched0 := m.renewal.Load(), m.switched.Load()
	var rej0 [3]int64
	for i := range rej0 {
		rej0[i] = m.rejects[i].Load()
	}
	T, prep := m.rotate()
	first, last, lastIssue := time.Duration(1<<62), time.Duration(0), time.Duration(0)
	for _, e := range m.edges {
		for e.recovered.Load() == 0 {
			if time.Since(T) > give {
				lab.Must(fmt.Errorf("a pair did not recover within %v", give))
			}
			time.Sleep(time.Millisecond)
		}
		d := time.Unix(0, e.recovered.Load()).Sub(T)
		first, last = min(first, d), max(last, d)
		lastIssue = max(lastIssue, time.Unix(0, e.renewed.Load()).Sub(T))
	}
	time.Sleep(after)
	ss := finish()
	r := map[string]float64{"prepare": lab.Ms(prep), "recover_all": lab.Ms(last), "recover_first": lab.Ms(first),
		"issued": float64(m.renewal.Load() - issued0), "issue_window": lab.Ms(lastIssue),
		"preissue": lab.Ms(preissue), "switched": float64(m.switched.Load() - switched0)}
	for i, n := range []string{"rejected_revoked", "rejected_stale", "rejected_unknown_key"} {
		r[n] = float64(m.rejects[i].Load() - rej0[i])
	}
	var pre, post []float64
	off := T.Sub(start)
	for _, s := range ss {
		if !s.ok {
			r["failed"]++
		}
		if s.at < off-prep {
			pre = append(pre, s.lat)
		} else if s.at >= off {
			post = append(post, s.lat)
		}
	}
	r["p99_before"], r["p99_after"], r["max_after"] = lab.Quantile(pre, 0.99), lab.Quantile(post, 0.99), lab.Quantile(post, 1)
	m.cleanup()
	return r
}
