// Package qsrm7: what happens when things fail?
//
// Services accept bearer tokens and follow the control plane by push. Each
// is probed every 20 ms with a valid token and with a victim token that is
// revoked during the fault, and serves one open stream of the valid token.
// All times are taken at the service.
//
//	partition  all packets between services and control plane are dropped
//	           for D; the victim is revoked as the partition starts, the
//	           worst case. S and the failure mode are swept.
//	restart    the control plane is killed (SIGKILL) right after it
//	           acknowledged a revocation, and started again after a while.
//	skew       the services' clocks are off by a fixed amount; a first
//	           victim is revoked in normal operation, a second one during a
//	           20 s partition. Clocks behind by more than skew run with both
//	           clock-fault modes (Section 6.6).
//	clockstep  a correct clock is set back by more than skew while the
//	           service runs, and corrected 12 s later; the victim is revoked
//	           in the first second after the step.
//
// There is one service per configuration, and all configurations share each
// fault. Several services per configuration would not be independent
// repetitions: they see the same fault at the same heartbeat phase.
//
// exposure is the time from the control plane's acceptance of the
// revocation until the last RPC the service still accepted with it.
package qsrm7

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/budisentana/qsrm/adapters/qsam/pki"
	"github.com/budisentana/qsrm/adapters/qtim"
	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/experiments/lab"
	"github.com/budisentana/qsrm/interceptor"
)

const probe = 20 * time.Millisecond

type verdict struct {
	at time.Time
	ok bool
}

// service is one service with its own view of the revocation set.
type service struct {
	st   *interceptor.State
	cc   *grpc.ClientConn
	stop func()
	off  atomic.Int64 // offset of its clock, ns

	mu      sync.Mutex
	byJTI   map[string][]verdict
	ended   []time.Time // streams ended by QSRM
	applied []time.Time
	alarms  []alarm
}

type alarm struct {
	at     time.Time
	active bool
}

func start(ctx context.Context, cp *lab.CP, ti *lab.TokenIssuer, cfg interceptor.Config, offset time.Duration) *service {
	s := &service{byJTI: map[string][]verdict{}}
	s.off.Store(int64(offset))
	now := func() time.Time { return time.Now().Add(time.Duration(s.off.Load())) }
	cfg.OnClockAlarm = func(a interceptor.ClockAlarm) {
		s.mu.Lock()
		s.alarms = append(s.alarms, alarm{time.Now(), a.Active})
		s.mu.Unlock()
	}
	cfg.Trust, cfg.Now = cp.Trust, now
	cfg.OnApply = func(interceptor.Applied) {
		s.mu.Lock()
		s.applied = append(s.applied, time.Now())
		s.mu.Unlock()
	}
	s.st = interceptor.NewState(cfg)
	go (&interceptor.Syncer{State: s.st, Dial: cp.Dial(nil)}).Run(ctx)
	v := ti.Verifier()
	v.Now = now
	addr, stopSvc := lab.TokenService(cp.PKI, v, s.st, func(d interceptor.Decision) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if d.Ended {
			s.ended = append(s.ended, d.At)
		} else if !d.Stream {
			s.byJTI[d.Subject.JTI] = append(s.byJTI[d.Subject.JTI], verdict{d.At, d.Err == nil})
		}
	})
	s.cc = lab.Must1(grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cp.PKI.Client()))))
	s.stop = func() { s.cc.Close(); stopSvc(); s.st.Close() }
	return s
}

func (s *service) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byJTI, s.ended, s.applied, s.alarms = map[string][]verdict{}, nil, nil, nil
}

// verdicts of one token, in time order up to concurrent probes.
func (s *service) verdicts(tok string) []verdict {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byJTI[string(entry(tok).ID)]
}

func entry(tok string) epoch.Entry { return lab.Must1(qtim.TokenEntry(tok)) }

// load probes every service with its tokens until the returned function is
// called, and keeps one stream per service open with its first token.
func load(ss []*service, toks [][]string) (finish func()) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i, s := range ss {
		if st, err := lab.Ticks(lab.WithToken(ctx, toks[i][0]), s.cc); err == nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for st.Recv() == nil {
				}
			}()
		}
		for _, tok := range toks[i] {
			wg.Add(1)
			go func() {
				defer wg.Done()
				time.Sleep(rand.N(probe))
				t := time.NewTicker(probe)
				defer t.Stop()
				for {
					lab.Do(lab.WithToken(ctx, tok), s.cc)
					select {
					case <-t.C:
					case <-ctx.Done():
						return
					}
				}
			}()
		}
	}
	return func() { cancel(); wg.Wait() }
}

// exposure: how long after T the token was still accepted, and how often.
func exposure(vs []verdict, T time.Time) (ms float64, n int) {
	for _, v := range vs {
		if v.ok && v.at.After(T) {
			ms, n = max(ms, lab.Ms(v.at.Sub(T))), n+1
		}
	}
	return ms, n
}

// outage of a valid token: rejected RPCs, the time from the first rejection
// to the first acceptance after the last one, and when that acceptance was.
func outage(vs []verdict) (n int, ms float64, back time.Time) {
	var first, last time.Time
	for _, v := range vs {
		if !v.ok {
			if n++; first.IsZero() || v.at.Before(first) {
				first = v.at
			}
			if v.at.After(last) {
				last = v.at
			}
		}
	}
	if n == 0 {
		return 0, 0, back
	}
	for _, v := range vs {
		if v.ok && v.at.After(last) && (back.IsZero() || v.at.Before(back)) {
			back = v.at
		}
	}
	if back.IsZero() {
		return n, math.Inf(1), back
	}
	return n, lab.Ms(back.Sub(first)), back
}

// settled waits until every service accepts its valid token and rejects the
// victim, at most limit.
func settled(ss []*service, toks [][]string, limit time.Duration) {
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		all := true
		for i, s := range ss {
			a, b := s.verdicts(toks[i][0]), s.verdicts(toks[i][1])
			all = all && len(a) > 0 && len(b) > 0 && a[len(a)-1].ok && !b[len(b)-1].ok
		}
		if all {
			return
		}
	}
}

func Run(o *lab.Out, reps int, quick bool) {
	p := lab.Must1(pki.New(false))
	ti := lab.NewTokenIssuer()
	lab.SetupPartition()
	partition(o, p, ti, reps, quick)
	restart(o, p, ti, reps, quick)
	skew(o, p, ti, reps, quick)
	clockStep(o, p, ti, reps)
}

func clockMode(failOpen bool) string {
	if failOpen {
		return "fail-open"
	}
	return "fail-closed"
}

func tokens(ti *lab.TokenIssuer, services, each int) [][]string {
	toks := make([][]string, services)
	for i := range toks {
		for range each {
			toks[i] = append(toks[i], ti.Token(time.Hour))
		}
	}
	return toks
}

func victims(toks [][]string, k int) (es []epoch.Entry) {
	for _, t := range toks {
		es = append(es, entry(t[k]))
	}
	return es
}

// sums collects one value list per cell and metric, in order.
type sums struct {
	order []string
	m     map[string][]float64
	unit  map[string][3]string
}

func (s *sums) add(cell, metric, unit string, v float64) {
	if s.m == nil {
		s.m, s.unit = map[string][]float64{}, map[string][3]string{}
	}
	k := cell + "\x00" + metric
	if _, ok := s.m[k]; !ok {
		s.order = append(s.order, k)
		s.unit[k] = [3]string{cell, metric, unit}
	}
	s.m[k] = append(s.m[k], v)
}

func (s *sums) write(o *lab.Out) {
	for _, k := range s.order {
		u := s.unit[k]
		o.Sum(u[0], u[1], u[2], s.m[k])
	}
}

func partition(o *lab.Out, p *pki.PKI, ti *lab.TokenIssuer, reps int, quick bool) {
	ds := []time.Duration{1, 5, 10, 30, 60}
	stale := []time.Duration{2, 5, 30}
	if quick {
		ds, stale = []time.Duration{1, 10}, stale[:2]
	}
	raw := o.Table("partition.csv", "d_s", "s_s", "mode", "round", "exposure_ms", "wrongly_accepted",
		"wrongly_rejected", "outage_ms", "view_recovery_ms", "service_recovery_ms", "streams_ended")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cp := lab.StartCP(p, lab.PartitionIP)
	defer cp.Stop()
	type conf struct {
		s    time.Duration
		open bool
	}
	var confs []conf
	var ss []*service
	for _, s := range stale {
		for _, open := range []bool{false, true} {
			confs = append(confs, conf{s * time.Second, open})
			ss = append(ss, start(ctx, cp, ti, interceptor.Config{Staleness: s * time.Second, FailOpen: open}, 0))
		}
	}
	for _, s := range ss {
		defer s.stop()
		lab.WaitFresh(s.st)
	}
	var sum sums
	for _, d := range ds {
		d *= time.Second
		for round := range reps {
			toks := tokens(ti, len(ss), 2)
			for _, s := range ss {
				s.reset()
			}
			finish := load(ss, toks)
			time.Sleep(time.Second + rand.N(time.Second))
			t0 := time.Now()
			lab.Partition(true)
			T := cp.Revoke(victims(toks, 1)...)
			time.Sleep(time.Until(t0.Add(d)))
			heal := time.Now()
			lab.Partition(false)
			settled(ss, toks, 30*time.Second)
			time.Sleep(500 * time.Millisecond)
			finish()
			for i, s := range ss {
				c := confs[i]
				mode := "fail-closed"
				if c.open {
					mode = "fail-open"
				}
				name := fmt.Sprintf("partition D=%v S=%v %s", d, c.s, mode)
				exp, na := exposure(s.verdicts(toks[i][1]), T)
				nr, out, back := outage(s.verdicts(toks[i][0]))
				view := math.Inf(1)
				s.mu.Lock()
				for _, t := range s.applied {
					if t.After(heal) {
						view = lab.Ms(t.Sub(heal))
						break
					}
				}
				ended := len(s.ended)
				s.mu.Unlock()
				sum.add(name, "exposure", "ms", exp)
				if !c.open {
					sum.add(name, "exposure_over_bound", "ms", exp-lab.Ms(c.s+interceptor.DefaultSkew))
				}
				sum.add(name, "wrongly_accepted", "rpc", float64(na))
				sum.add(name, "wrongly_rejected", "rpc", float64(nr))
				sum.add(name, "outage", "ms", out)
				sum.add(name, "view_recovery", "ms", view)
				var rec any = ""
				if nr > 0 && back.After(heal) {
					rec = lab.Ms(back.Sub(heal))
					sum.add(name, "service_recovery", "ms", rec.(float64))
				}
				sum.add(name, "streams_ended", "streams", float64(ended))
				raw.Row(d.Seconds(), c.s.Seconds(), mode, round, exp, na, nr, out, view, rec, ended)
			}
		}
	}
	sum.write(o)
}

func restart(o *lab.Out, p *pki.PKI, ti *lab.TokenIssuer, reps int, quick bool) {
	downs := []time.Duration{0, 2 * time.Second, 10 * time.Second}
	if quick {
		downs = downs[:2]
	}
	raw := o.Table("restart.csv", "down_s", "round", "start_ms", "view_recovery_ms", "exposure_ms", "wrongly_rejected", "outage_ms")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cp := lab.StartCP(p, "127.0.0.1")
	defer cp.Stop()
	ss := []*service{start(ctx, cp, ti, interceptor.Config{}, 0)}
	for _, s := range ss {
		defer s.stop()
		lab.WaitFresh(s.st)
	}
	var sum sums
	for _, down := range downs {
		for round := range reps {
			toks := tokens(ti, len(ss), 2)
			for _, s := range ss {
				s.reset()
			}
			finish := load(ss, toks)
			time.Sleep(time.Second + rand.N(time.Second))
			T := cp.Revoke(victims(toks, 1)...)
			cp.Kill() // the batch is still open
			time.Sleep(down)
			t1 := time.Now()
			cp.Start()
			up := time.Now()
			settled(ss, toks, 30*time.Second)
			time.Sleep(500 * time.Millisecond)
			finish()
			name := fmt.Sprintf("restart down=%v", down)
			sum.add(name, "start", "ms", lab.Ms(up.Sub(t1)))
			for i, s := range ss {
				vs := s.verdicts(toks[i][1])
				exp, _ := exposure(vs, T)
				if len(vs) == 0 || vs[len(vs)-1].ok {
					exp = math.Inf(1) // the acknowledged revocation was lost
				}
				nr, out, _ := outage(s.verdicts(toks[i][0]))
				view := math.Inf(1)
				s.mu.Lock()
				for _, t := range s.applied {
					if t.After(t1) {
						view = lab.Ms(t.Sub(t1))
						break
					}
				}
				s.mu.Unlock()
				sum.add(name, "view_recovery", "ms", view)
				sum.add(name, "exposure", "ms", exp)
				sum.add(name, "wrongly_rejected", "rpc", float64(nr))
				sum.add(name, "outage", "ms", out)
				raw.Row(down.Seconds(), round, lab.Ms(up.Sub(t1)), view, exp, nr, out)
			}
		}
	}
	sum.write(o)
}

func skew(o *lab.Out, p *pki.PKI, ti *lab.TokenIssuer, reps int, quick bool) {
	offs := []time.Duration{-10, -5, -3, -2, -1, 0, 1, 2, 3, 5, 10}
	if quick {
		offs = []time.Duration{-10, -2, 0, 2, 5}
	}
	const cut = 20 * time.Second
	raw := o.Table("skew.csv", "clock_offset_s", "clock_fault_mode", "round", "rejected_normal_pct", "delta_normal_ms", "exposure_partition_ms")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cp := lab.StartCP(p, lab.PartitionIP)
	defer cp.Stop()
	var ss []*service
	var off []time.Duration
	var open []bool
	for _, d := range offs {
		d *= time.Second
		for _, fo := range []bool{false, true} {
			if fo && d >= -interceptor.DefaultSkew {
				continue // no clock fault: the mode makes no difference
			}
			off, open = append(off, d), append(open, fo)
			ss = append(ss, start(ctx, cp, ti, interceptor.Config{ClockFailOpen: fo}, d))
		}
	}
	for _, s := range ss {
		defer s.stop()
	}
	var sum sums
	for round := range reps {
		toks := tokens(ti, len(ss), 3)
		// A token must not look issued in the future to the slowest clock, and
		// the views must have settled.
		time.Sleep(15 * time.Second)
		for _, s := range ss {
			s.reset()
		}
		finish := load(ss, toks)
		time.Sleep(time.Second + rand.N(time.Second))
		T1 := cp.Revoke(victims(toks, 1)...)
		time.Sleep(15 * time.Second)
		t0 := time.Now()
		lab.Partition(true)
		T2 := cp.Revoke(victims(toks, 2)...)
		time.Sleep(time.Until(t0.Add(cut)))
		finish()
		lab.Partition(false)
		for i, s := range ss {
			name := fmt.Sprintf("skew clock=%+gs clock-fault=%s", off[i].Seconds(), clockMode(open[i]))
			bad, all := 0, 0
			for _, v := range s.verdicts(toks[i][0]) {
				if v.at.Before(t0) {
					if all++; !v.ok {
						bad++
					}
				}
			}
			pct := 100 * float64(bad) / float64(all)
			d1, _ := exposure(s.verdicts(toks[i][1]), T1)
			d2, _ := exposure(s.verdicts(toks[i][2]), T2)
			sum.add(name, "valid_rejected_normally", "%", pct)
			sum.add(name, "exposure_normal", "ms", d1)
			sum.add(name, "exposure_partition", "ms", d2)
			raw.Row(off[i].Seconds(), clockMode(open[i]), round, pct, d1, d2)
		}
	}
	sum.write(o)
}

func clockStep(o *lab.Out, p *pki.PKI, ti *lab.TokenIssuer, reps int) {
	const hold = 12 * time.Second
	raw := o.Table("clockstep.csv", "step_s", "clock_fault_mode", "round", "detection_ms", "exposure_ms", "wrongly_accepted",
		"rejected_valid", "streams_ended", "service_recovery_ms", "alarm_end_ms", "alarms")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cp := lab.StartCP(p, "127.0.0.1")
	defer cp.Stop()
	var ss []*service
	var step []time.Duration
	var open []bool
	for _, d := range []time.Duration{-3 * time.Second, -10 * time.Second} {
		for _, fo := range []bool{false, true} {
			step, open = append(step, d), append(open, fo)
			ss = append(ss, start(ctx, cp, ti, interceptor.Config{ClockFailOpen: fo}, 0))
		}
	}
	for _, s := range ss {
		defer s.stop()
		lab.WaitFresh(s.st)
	}
	// Issued well before the first step: a token must not look issued in the
	// future, which would reject it for another reason.
	var toks [][][]string
	for range reps {
		toks = append(toks, tokens(ti, len(ss), 2))
	}
	time.Sleep(15 * time.Second)
	var sum sums
	for round, tk := range toks {
		for _, s := range ss {
			s.reset()
		}
		finish := load(ss, tk)
		time.Sleep(time.Second + rand.N(time.Second))
		t0 := time.Now()
		for i, s := range ss {
			s.off.Store(int64(step[i]))
		}
		time.Sleep(rand.N(time.Second))
		T := cp.Revoke(victims(tk, 1)...)
		time.Sleep(time.Until(t0.Add(hold)))
		fixed := time.Now()
		for _, s := range ss {
			s.off.Store(0)
		}
		settled(ss, tk, 30*time.Second)
		time.Sleep(1500 * time.Millisecond) // at least one more heartbeat ends the alarm
		finish()
		for i, s := range ss {
			name := fmt.Sprintf("clockstep step=%gs clock-fault=%s", step[i].Seconds(), clockMode(open[i]))
			exp, na := exposure(s.verdicts(tk[i][1]), T)
			nr, _, back := outage(s.verdicts(tk[i][0]))
			detect, end, raised := math.Inf(1), math.Inf(1), 0
			s.mu.Lock()
			for _, a := range s.alarms {
				if a.active {
					if raised++; raised == 1 {
						detect = lab.Ms(a.at.Sub(t0))
					}
				} else {
					end = lab.Ms(a.at.Sub(fixed))
				}
			}
			ended := len(s.ended)
			s.mu.Unlock()
			sum.add(name, "detection", "ms", detect)
			sum.add(name, "exposure", "ms", exp)
			sum.add(name, "wrongly_accepted", "rpc", float64(na))
			sum.add(name, "rejected_valid", "rpc", float64(nr))
			sum.add(name, "streams_ended", "streams", float64(ended))
			var rec any = ""
			if nr > 0 {
				rec = lab.Ms(back.Sub(fixed))
				sum.add(name, "service_recovery", "ms", rec.(float64))
			}
			sum.add(name, "alarm_end", "ms", end)
			sum.add(name, "alarms", "alarms", float64(raised))
			raw.Row(step[i].Seconds(), clockMode(open[i]), round, detect, exp, na, nr, ended, rec, end, raised)
		}
	}
	sum.write(o)
}
