// Package qsrm6: what does rotating a QSAM credential on a long-lived
// channel cost?
//
// Every repetition has its own service and one channel with unary RPCs
// (open loop, 500 per second) and one long server stream (a message every
// 2 ms). The client enrols a new ML-KEM key and then
//
//	R3  the server sends GOAWAY; the client makes a new TLS connection and
//	    QSAM handshake with the new credential
//	R4  the client runs a QSAM handshake with the new credential on the
//	    open connection
//
// 5 s after the rotation (QSAM's grace period) the old credential is
// revoked. That ends every stream opened with it, under R3 and R4 alike. The
// client either waits for that and reopens the stream ("reactive"), or opens
// the new stream right after the rotation and then closes the old one
// ("make-before-break").
//
//	rotation         from the start (GOAWAY or handshake; enrolment is
//	                 reported apart) to the service's first accepted RPC
//	                 under the new credential
//	stream_gap       longest time without a stream message
//	max_unary        slowest unary RPC that was due in the first second
//
// Channels run 5 at a time at random offsets, as most of a repetition is
// waiting.
package qsrm6

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/peer"

	"github.com/budisentana/qsrm/adapters/qsam"
	"github.com/budisentana/qsrm/adapters/qsam/pki"
	"github.com/budisentana/qsrm/controlplane"
	"github.com/budisentana/qsrm/experiments/lab"
	"github.com/budisentana/qsrm/interceptor"
)

const (
	every    = 2 * time.Millisecond
	grace    = 5 * time.Second
	parallel = 5
)

type result struct {
	enrol, rotation, gap, before, max float64
	failed, retried, ended            int
}

func Run(o *lab.Out, reps int, quick bool) {
	lab.Tick = every
	rtts := []time.Duration{0, 10 * time.Millisecond}
	if quick {
		rtts = rtts[1:]
	}
	raw := o.Table("rotations.csv", "mechanism", "tls", "rtt_ms", "stream", "rep", "enrol_ms", "rotation_ms", "stream_gap_ms",
		"p99_unary_before_ms", "max_unary_ms", "failed", "retried", "streams_ended_by_server")
	for _, tls := range []string{"hybrid", "classical"} {
		p := lab.Must1(pki.New(tls == "classical"))
		for _, rtt := range rtts {
			lab.SetRTT(rtt)
			for _, mech := range []string{"R3", "R4"} {
				for _, mode := range []string{"reactive", "make-before-break"} {
					rs := cell(p, mech, mode, reps)
					name := fmt.Sprintf("mech=%s tls=%s rtt=%v stream=%s", mech, tls, rtt, mode)
					col := func(metric, unit string, f func(result) float64) {
						v := make([]float64, len(rs))
						for i, r := range rs {
							v[i] = f(r)
						}
						o.Sum(name, metric, unit, v)
					}
					for i, r := range rs {
						raw.Row(mech, tls, lab.Ms(rtt), mode, i, r.enrol, r.rotation, r.gap, r.before, r.max, r.failed, r.retried, r.ended)
					}
					col("enrol", "ms", func(r result) float64 { return r.enrol })
					col("rotation", "ms", func(r result) float64 { return r.rotation })
					col("stream_gap", "ms", func(r result) float64 { return r.gap })
					col("p99_unary_before", "ms", func(r result) float64 { return r.before })
					col("max_unary", "ms", func(r result) float64 { return r.max })
					col("failed", "rpc", func(r result) float64 { return float64(r.failed) })
					col("retried", "rpc", func(r result) float64 { return float64(r.retried) })
					col("streams_ended_by_server", "streams", func(r result) float64 { return float64(r.ended) })
				}
			}
		}
	}
	lab.SetRTT(0)
}

func cell(p *pki.PKI, mech, mode string, reps int) []result {
	cp, _, stop := lab.InProcess(p, controlplane.Config{})
	defer stop()
	rs := make([]result, reps)
	var wg sync.WaitGroup
	for w := range parallel {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < reps; i += parallel {
				time.Sleep(rand.N(time.Second))
				rs[i] = once(cp, p, mech, mode)
			}
		}()
	}
	wg.Wait()
	return rs
}

func once(cp *lab.CP, p *pki.PKI, mech, mode string) (r result) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st := cp.Follow(ctx, interceptor.Config{Staleness: time.Minute}, 0)
	defer st.Close()
	is := lab.NewQSAMIssuer()
	oldID := is.Enrol("client")
	oldEnt := lab.Must1(qsam.CredentialEntry(oldID.Credential))

	// The service reports the first RPC under each new credential.
	firstNew := make(chan time.Time, 1)
	reg := interceptor.NewConnRegistry()
	addr, stopSvc := lab.QSAMService(p, is.Enrol(lab.ServiceID), is.Trust, &qsam.Server{State: st, Conns: reg,
		OnDecision: func(d interceptor.Decision) {
			if d.Err == nil && !d.Stream && d.Subject.Cred != string(oldEnt.ID) {
				select {
				case firstNew <- d.At:
				default:
				}
			}
		}})
	defer stopSvc()
	cl := is.Client(oldID, nil)
	var retried atomic.Int64
	cl.OnRetry = func(interceptor.Reason) { retried.Add(1) }
	cc := lab.DialQSAM(p, addr, cl)
	defer cc.Close()
	var pr peer.Peer
	lab.Must(lab.Do(ctx, cc, grpc.Peer(&pr)))

	// Streams: each reader notes its messages; the gap is taken over both.
	var mu sync.Mutex
	var msgs []time.Time
	type stream struct {
		ended  chan struct{} // closed when it ends for whatever reason
		first  chan struct{}
		cancel context.CancelFunc
	}
	var readers sync.WaitGroup
	open := func() *stream {
		sctx, scancel := context.WithCancel(ctx)
		s := &stream{make(chan struct{}), make(chan struct{}), scancel}
		h := lab.Must1(lab.Ticks(sctx, cc))
		readers.Add(1)
		go func() {
			defer readers.Done()
			defer close(s.ended)
			for n := 0; h.Recv() == nil; n++ {
				mu.Lock()
				msgs = append(msgs, time.Now())
				mu.Unlock()
				if n == 0 {
					close(s.first)
				}
			}
			if sctx.Err() == nil {
				mu.Lock()
				r.ended++
				mu.Unlock()
			}
		}()
		return s
	}
	cur := open()
	<-cur.first

	type rpc struct {
		due time.Time
		ms  float64
		ok  bool
	}
	var rpcs []rpc
	stopLoad, loadDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(loadDone)
		var wg sync.WaitGroup
		defer wg.Wait()
		for due := time.Now(); ; due = due.Add(every) {
			time.Sleep(time.Until(due))
			select {
			case <-stopLoad:
				return
			default:
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := lab.Do(ctx, cc)
				d := lab.Ms(time.Since(due))
				mu.Lock()
				rpcs = append(rpcs, rpc{due, d, err == nil})
				mu.Unlock()
			}()
		}
	}()
	time.Sleep(time.Second)

	t := time.Now()
	newID := is.Enrol("client")
	r.enrol = lab.Ms(time.Since(t))
	t0 := time.Now()
	if mech == "R3" {
		lab.Must(cl.SetNextIdentity(newID))
		if !reg.GoAway(pr.LocalAddr.String()) {
			lab.Must(fmt.Errorf("no connection for %v", pr.LocalAddr))
		}
	} else {
		lab.Must(cl.Rotate(ctx, cc, newID))
	}
	select {
	case at := <-firstNew:
		r.rotation = lab.Ms(at.Sub(t0))
	case <-time.After(10 * time.Second):
		lab.Must(fmt.Errorf("%s: no RPC under the new credential", mech))
	}
	if mode == "make-before-break" {
		s := open()
		<-s.first
		cur.cancel()
		cur = s
	}
	time.Sleep(time.Until(t0.Add(grace)))
	cp.Revoke(oldEnt)
	if mode == "reactive" {
		select {
		case <-cur.ended:
		case <-time.After(10 * time.Second):
			lab.Must(fmt.Errorf("the old stream was not ended"))
		}
		cur = open()
		<-cur.first
	}
	time.Sleep(500 * time.Millisecond)
	close(stopLoad)
	<-loadDone
	cancel()
	readers.Wait()

	slices.SortFunc(msgs, time.Time.Compare)
	for i := 1; i < len(msgs); i++ {
		if msgs[i].After(t0) {
			r.gap = max(r.gap, lab.Ms(msgs[i].Sub(msgs[i-1])))
		}
	}
	var before []float64
	for _, x := range rpcs {
		switch {
		case x.due.Before(t0.Add(-100 * time.Millisecond)):
			before = append(before, x.ms)
		case x.due.Before(t0.Add(time.Second)):
			r.max = max(r.max, x.ms)
		}
		if !x.ok {
			r.failed++
		}
	}
	r.before = lab.Quantile(before, 0.99)
	r.retried = int(retried.Load())
	return r
}
