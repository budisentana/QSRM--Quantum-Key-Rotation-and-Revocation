// Package qsrm3: what does distributing epochs and key sets cost?
//
// M services follow one control plane process by push or by pull (period
// 1 s), idle or at 10 revocations per second, for each epoch signature. After a warm-up,
// 30 windows of 2 s are measured. Bytes are TCP payload in both directions
// at the service, TLS included, TCP/IP headers not. Pull with a longer
// period moves the same epochs in fewer requests.
//
// Key sets: one change is timed from the control plane's update until all M
// services have installed the new document.
package qsrm3

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/budisentana/qsrm/adapters/qsam/pki"
	"github.com/budisentana/qsrm/adapters/qtim"
	"github.com/budisentana/qsrm/controlplane"
	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/experiments/lab"
)

const pullPeriod = time.Second

func Run(o *lab.Out, reps int, quick bool) {
	p := lab.Must1(pki.New(false))
	ms, algs := []int{5, 10, 20, 50}, []string{epoch.AlgMLDSA44, epoch.AlgMLDSA65, epoch.AlgEd25519}
	if quick {
		ms, algs = ms[:1], algs[1:]
	}
	raw := o.Table("windows.csv", "alg", "mode", "m", "revocations_per_s", "window", "bytes_per_service", "cp_cpu_ms", "seconds")
	held := o.Table("held_by_all.csv", "alg", "mode", "m", "what", "i", "ms")
	for _, m := range ms {
		for _, alg := range algs {
			for _, mode := range []string{"push", "pull"} {
				pull := time.Duration(0)
				if mode == "pull" {
					pull = pullPeriod
				}
				for _, rate := range []float64{0, 10} {
					cell(o, raw, held, p, alg, mode, m, pull, rate, reps)
				}
			}
		}
		for _, mode := range []string{"push", "pull"} {
			keySets(o, held, p, mode, m, reps)
		}
	}
}

func cell(o *lab.Out, raw, held *lab.Table, p *pki.PKI, alg, mode string, m int, pull time.Duration, rate float64, reps int) {
	cp := lab.StartCP(p, "127.0.0.1", "-alg", alg, "-retain", "100000")
	defer cp.Stop()
	f := lab.NewFleet(cp, m, m, pull)
	defer f.Stop()
	ctx, cancel := context.WithCancel(context.Background())
	var rev []lab.Revoked
	var wg sync.WaitGroup
	if rate > 0 {
		wg.Add(1)
		go func() { defer wg.Done(); rev = lab.RevokeAt(ctx, cp, rate) }()
	}
	time.Sleep(3 * time.Second)
	name := fmt.Sprintf("alg=%s mode=%s m=%d rate=%g", alg, mode, m, rate)
	var perHour, cpu []float64
	b0, c0, t0 := f.Total(), cp.CPU(), time.Now()
	for w := range reps {
		time.Sleep(2 * time.Second)
		b1, c1, t1 := f.Total(), cp.CPU(), time.Now()
		d := t1.Sub(t0).Seconds()
		per := float64(b1-b0) / float64(m)
		raw.Row(alg, mode, m, rate, w, per, lab.Ms(c1-c0), d)
		perHour = append(perHour, per/d*3600/1e6)
		cpu = append(cpu, 100*(c1-c0).Seconds()/d)
		b0, c0, t0 = b1, c1, t1
	}
	cancel()
	wg.Wait()
	o.Sum(name, "bytes_per_service_hour", "MB", perHour)
	o.Sum(name, "cp_cpu", "% of a core", cpu)
	if rate == 0 {
		return
	}
	// Time from acceptance until all M services hold the revocation.
	time.Sleep(pull + 500*time.Millisecond)
	at := map[string]uint64{}
	lab.EpochsOf(cp, 1, at)
	var all []float64
	for i, r := range rev {
		t, ok := f.AllApplied(at[r.ID])
		if !ok {
			lab.Must(fmt.Errorf("%s: a revocation did not reach every service", name))
		}
		all = append(all, lab.Ms(t.Sub(r.T)))
		held.Row(alg, mode, m, "epoch", i, all[i])
	}
	o.Sum(name, "revocation_held_by_all", "ms", all)
}

func keySets(o *lab.Out, held *lab.Table, p *pki.PKI, mode string, m, reps int) {
	cp, core, stop := lab.InProcess(p, controlplane.Config{})
	defer stop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pull := time.Duration(0)
	if mode == "pull" {
		pull = pullPeriod
	}
	is := qtim.NewIssuer("lab")
	put := func(status string) uint64 {
		ki := lab.Must1(is.Generate(ctx))
		ki.Status = status
		core.Keys().Update(func(ks []controlplane.KeyInfo) []controlplane.KeyInfo { // two keys, as during a rotation
			return append(ks[max(0, len(ks)-1):], ki)
		})
		_, v := core.Keys().Doc()
		return v
	}
	put(controlplane.StatusActive)
	type got struct {
		v uint64
		t time.Time
	}
	ch := make(chan got, 100*m)
	var bytes lab.Bytes
	for range m {
		cc := lab.Must1(cp.Dial(&bytes)(ctx))
		defer cc.Close()
		ks := qtim.NewKeySet()
		go ks.Follow(ctx, cc, pull, func(v uint64) { ch <- got{v, time.Now()} })
		time.Sleep(pullPeriod / time.Duration(m)) // services do not poll in step
	}
	time.Sleep(pull + 200*time.Millisecond)
	var ms []float64
	for i := range reps {
		t0 := time.Now()
		v := put(controlplane.StatusPublished)
		seen := 0
		var last time.Time
		for seen < m {
			g := <-ch
			if g.v == v {
				seen++
				last = g.t
			}
		}
		ms = append(ms, lab.Ms(last.Sub(t0)))
		held.Row("", mode, m, "keyset", i, ms[i])
		for pull > 0 && len(ch) > 0 {
			<-ch
		}
		time.Sleep(time.Duration(100+37*i%100) * time.Millisecond)
	}
	name := fmt.Sprintf("mode=%s m=%d", mode, m)
	o.Sum(name, "keyset_held_by_all", "ms", ms)
	b0, t0 := bytes.In.Load()+bytes.Out.Load(), time.Now()
	time.Sleep(5 * time.Second)
	perHour := float64(bytes.In.Load()+bytes.Out.Load()-b0) / float64(m) / time.Since(t0).Seconds() * 3600 / 1e6
	o.Sum(name, "keyset_idle_bytes_per_service_hour", "MB", []float64{perHour})
	log.Printf("%s done", name)
}
