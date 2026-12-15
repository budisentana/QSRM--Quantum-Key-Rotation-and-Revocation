// Package qsrm1: what does the revocation check add per RPC?
//
// Part A times State.Check alone and the memory of the sets. Part B measures
// unary RPC latency with the check off and on, for tokens and for QSAM; the
// configurations are interleaved within every repetition. Client and server
// share one process and talk TLS over loopback TCP. Every lookup is a miss,
// as it is for every accepted RPC.
package qsrm1

import (
	"context"
	"fmt"
	"math/rand/v2"
	"runtime"
	"time"

	"google.golang.org/grpc"

	"github.com/budisentana/qsrm/adapters/qsam"
	"github.com/budisentana/qsrm/adapters/qsam/pki"
	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/experiments/lab"
	"github.com/budisentana/qsrm/interceptor"
)

var sizes = []int{0, 1_000, 10_000, 100_000}

func randID(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rand.Uint32())
	}
	return b
}

// entries are tokens with 22-character ids (as QTIM's jti) and, one in ten,
// credentials.
func entries(n int) []epoch.Entry {
	es := make([]epoch.Entry, n)
	for i := range es {
		es[i] = epoch.Entry{Type: epoch.TypeToken, ID: randID(22), NotAfter: uint64(time.Now().Unix()) + 86400}
		if i%10 == 0 {
			es[i].Type, es[i].ID = epoch.TypeCred, randID(32)
		}
	}
	return es
}

func newIndex(kind string, n int) interceptor.Index {
	if kind == "bloom" {
		return interceptor.NewBloomSet(n)
	}
	return epoch.NewSet()
}

func heap() float64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapAlloc)
}

// state returns a fresh view that holds es and stays fresh for the run.
func state(kind string, es []epoch.Entry) *interceptor.State {
	s := lab.Must1(epoch.NewSigner(epoch.AlgEd25519, "cp", nil))
	st := interceptor.NewState(interceptor.Config{Trust: epoch.TrustStore{"cp": s.Public()}, Index: newIndex(kind, len(es)), Staleness: 24 * time.Hour})
	lab.Must(st.Apply(lab.Must1(epoch.Sign(s, 1, [32]byte{}, uint64(time.Now().Unix()), es))))
	return st
}

func Run(o *lab.Out, reps int, quick bool) {
	sz, loops, rpcs := sizes, 200_000, 1000
	if quick {
		sz, loops, rpcs = sizes[:2], 10_000, 50
	}
	ctx := context.Background()

	raw := o.Table("check.csv", "index", "size", "subject", "rep", "ns")
	type cfg struct {
		kind string
		size int
		st   *interceptor.State
	}
	var cfgs []cfg
	for _, n := range sz {
		es := entries(n)
		for _, k := range []string{"hash", "bloom"} {
			var mem []float64
			for range 5 {
				before := heap()
				ix := newIndex(k, n)
				for _, e := range es {
					ix.Add(e)
				}
				mem = append(mem, heap()-before)
				runtime.KeepAlive(ix)
			}
			o.Sum(fmt.Sprintf("index=%s size=%d", k, n), "set_memory", "B", mem)
			cfgs = append(cfgs, cfg{k, n, state(k, es)})
		}
	}
	subs := map[string][]interceptor.Subject{}
	for range 4096 {
		subs["token"] = append(subs["token"], interceptor.Subject{KeyID: "0123456789abcdef", JTI: string(randID(22))})
		subs["qsam"] = append(subs["qsam"], interceptor.Subject{KeyID: "lab-issuer", Cred: string(randID(32)), SID: "x"})
	}
	ns := map[string][]float64{}
	for rep := -1; rep < reps; rep++ { // -1 warms up
		for _, i := range rand.Perm(len(cfgs)) {
			c := cfgs[i]
			for _, sj := range []string{"token", "qsam"} {
				ss := subs[sj]
				t0 := time.Now()
				for j := range loops {
					if c.st.Check(ctx, ss[j&4095]) != nil {
						lab.Must(fmt.Errorf("miss was rejected"))
					}
				}
				v := float64(time.Since(t0).Nanoseconds()) / float64(loops)
				if rep >= 0 {
					raw.Row(c.kind, c.size, sj, rep, v)
					k := fmt.Sprintf("index=%s size=%d subject=%s", c.kind, c.size, sj)
					ns[k] = append(ns[k], v)
				}
			}
		}
	}
	for _, c := range cfgs {
		for _, sj := range []string{"token", "qsam"} {
			k := fmt.Sprintf("index=%s size=%d subject=%s", c.kind, c.size, sj)
			o.Sum(k, "check_time", "ns", ns[k])
		}
	}

	// Part B.
	p := lab.Must1(pki.New(false))
	ti, qi := lab.NewTokenIssuer(), lab.NewQSAMIssuer()
	type target struct {
		name string
		cc   *grpc.ClientConn
	}
	var targets []target
	add := func(name string, st *interceptor.State, ck interceptor.Checker) {
		a, _ := lab.TokenService(p, ti.Verifier(), ck, nil)
		targets = append(targets, target{name + " subject=token", lab.DialToken(p, a, &interceptor.Refresher{Source: lab.FixedToken(ti.Token(time.Hour))}, false)})
		a, _ = lab.QSAMService(p, qi.Enrol(lab.ServiceID), qi.Trust, &qsam.Server{State: st, Checker: ck})
		targets = append(targets, target{name + " subject=qsam", lab.DialQSAM(p, a, qi.Client(qi.Enrol("client"), nil))})
	}
	add("check=off", interceptor.NewState(interceptor.Config{}), interceptor.NoCheck{})
	for _, c := range cfgs {
		add(fmt.Sprintf("check=on index=%s size=%d", c.kind, c.size), c.st, c.st)
	}
	lat := o.Table("rpc.csv", "cell", "rep", "p50_us", "p99_us")
	p50, p99 := map[string][]float64{}, map[string][]float64{}
	for rep := -1; rep < reps; rep++ {
		for _, i := range rand.Perm(len(targets)) {
			t := targets[i]
			v := make([]float64, rpcs)
			for j := range v {
				t0 := time.Now()
				lab.Must(lab.Do(ctx, t.cc))
				v[j] = float64(time.Since(t0).Nanoseconds()) / 1000
			}
			if rep < 0 {
				continue
			}
			a, b := lab.Quantile(v, 0.5), lab.Quantile(v, 0.99)
			lat.Row(t.name, rep, a, b)
			p50[t.name] = append(p50[t.name], a)
			p99[t.name] = append(p99[t.name], b)
		}
	}
	for _, t := range targets {
		o.Sum(t.name, "rpc_p50", "us", p50[t.name])
		o.Sum(t.name, "rpc_p99", "us", p99[t.name])
	}
}
