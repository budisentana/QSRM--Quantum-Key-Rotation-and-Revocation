// Package qsrm5: how does revocation scale?
//
// Single revocations arrive open loop at 1 to 1,000 per second; B_max and
// T_batch are swept for M = 10 and 50 services. With B_max = 1 every
// revocation closes its own epoch at once, so T_batch has no effect and is
// not swept. One service verifies and applies epochs; the others only
// receive them. After a warm-up, 30 windows of 1 s are measured.
//
// added_delta is the time from acceptance until the verifying service had
// applied the epoch: batching, plus loopback delivery and verification.
package qsrm5

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/budisentana/qsrm/adapters/qsam/pki"
	"github.com/budisentana/qsrm/experiments/lab"
)

func Run(o *lab.Out, reps int, quick bool) {
	p := lab.Must1(pki.New(false))
	ms, rates := []int{10, 50}, []float64{1, 10, 100, 1000}
	if quick {
		ms, rates = ms[:1], []float64{10, 1000}
	}
	raw := o.Table("windows.csv", "m", "rate", "b_max", "t_batch_ms", "window", "epochs", "signatures", "entries", "cp_cpu_ms", "bytes_all_services", "seconds")
	deltas := o.Table("deltas.csv", "m", "rate", "b_max", "t_batch_ms", "i", "ms")
	for _, m := range ms {
		for _, r := range rates {
			for _, b := range []int{1, 16, 64, 256} {
				for _, tb := range []time.Duration{10 * time.Millisecond, 100 * time.Millisecond, time.Second} {
					if b == 1 && tb != 100*time.Millisecond {
						continue
					}
					cell(o, raw, deltas, p, m, r, b, tb, reps)
				}
			}
		}
	}
}

func cell(o *lab.Out, raw, deltas *lab.Table, p *pki.PKI, m int, rate float64, b int, tb time.Duration, reps int) {
	cp := lab.StartCP(p, "127.0.0.1", "-b-max", fmt.Sprint(b), "-t-batch", tb.String(), "-retain", "1000000")
	defer cp.Stop()
	f := lab.NewFleet(cp, m, 1, 0)
	defer f.Stop()
	ctx, cancel := context.WithCancel(context.Background())
	var rev []lab.Revoked
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); rev = lab.RevokeAt(ctx, cp, rate) }()
	time.Sleep(2 * time.Second)
	type mark struct {
		t     time.Time
		cpu   time.Duration
		bytes int64
		epoch uint64
	}
	now := func() mark { return mark{time.Now(), cp.CPU(), f.Total(), f.Latest()} }
	marks := []mark{now()}
	for range reps {
		time.Sleep(time.Second)
		marks = append(marks, now())
	}
	cancel()
	wg.Wait()
	time.Sleep(tb + 500*time.Millisecond)
	at := map[string]uint64{}
	last, counts := lab.EpochsOf(cp, 1, at)
	f.CaughtUp(last)

	var eps, cpu, bw []float64
	for w := 1; w < len(marks); w++ {
		a, z := marks[w-1], marks[w]
		d := z.t.Sub(a.t).Seconds()
		n, entries := float64(z.epoch-a.epoch), 0
		for e := a.epoch + 1; e <= z.epoch; e++ {
			entries += counts[e]
		}
		raw.Row(m, rate, b, lab.Ms(tb), w-1, n, n, entries, lab.Ms(z.cpu-a.cpu), z.bytes-a.bytes, d)
		eps = append(eps, n/d)
		cpu = append(cpu, 100*(z.cpu-a.cpu).Seconds()/d)
		bw = append(bw, float64(z.bytes-a.bytes)/d/1e3)
	}
	var ds []float64
	for i, r := range rev {
		t, ok := f.AllApplied(at[r.ID])
		if !ok {
			lab.Must(fmt.Errorf("a revocation never arrived"))
		}
		ds = append(ds, lab.Ms(t.Sub(r.T)))
		deltas.Row(m, rate, b, lab.Ms(tb), i, ds[i])
	}
	name := fmt.Sprintf("m=%d rate=%g b_max=%d t_batch=%v", m, rate, b, tb)
	o.Sum(name, "epochs_and_signatures_per_s", "1/s", eps)
	o.Sum(name, "cp_cpu", "% of a core", cpu)
	o.Sum(name, "cp_bandwidth", "kB/s", bw)
	o.Sum(name, "added_delta", "ms", ds)
}
