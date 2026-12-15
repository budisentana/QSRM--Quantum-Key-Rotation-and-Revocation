// Package lab holds what the QSRM experiments share: result files and
// statistics, a control-plane process, services and clients for both
// credential kinds, and network emulation.
package lab

import (
	"encoding/csv"
	"fmt"
	"log"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Out is a run's result directory.
type Out struct {
	Dir string
	sum *Table
}

func NewOut(dir string) *Out {
	Must(os.MkdirAll(dir, 0o755))
	o := &Out{Dir: dir}
	o.sum = o.Table("summary.csv", "cell", "metric", "unit", "n", "median", "ci95_lo", "ci95_hi", "p99", "min", "max")
	return o
}

// Table is a CSV file that is flushed on every row.
type Table struct {
	mu sync.Mutex
	f  *os.File
	w  *csv.Writer
}

func (o *Out) Table(name string, header ...string) *Table {
	f, err := os.Create(filepath.Join(o.Dir, name))
	Must(err)
	t := &Table{f: f, w: csv.NewWriter(f)}
	Must(t.w.Write(header))
	t.w.Flush()
	return t
}

func (t *Table) Row(v ...any) {
	s := make([]string, len(v))
	for i, x := range v {
		switch x := x.(type) {
		case float64:
			s[i] = strconv.FormatFloat(x, 'g', 7, 64)
		default:
			s[i] = fmt.Sprint(x)
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	Must(t.w.Write(s))
	t.w.Flush()
	Must(t.w.Error())
}

// Sum writes the summary line of one metric: the median over repetitions
// with a 95% bootstrap confidence interval. Infinite values stand for
// "never happened within the observation window".
func (o *Out) Sum(cell, metric, unit string, v []float64) {
	if len(v) == 0 {
		o.sum.Row(cell, metric, unit, 0, "", "", "", "", "", "")
		return
	}
	lo, hi := MedianCI(v)
	m := Quantile(v, 0.5)
	o.sum.Row(cell, metric, unit, len(v), m, lo, hi, Quantile(v, 0.99), slices.Min(v), slices.Max(v))
	log.Printf("%-60s %-28s %.4g [%.4g, %.4g] %s", cell, metric, m, lo, hi, unit)
}

// Quantile with linear interpolation.
func Quantile(v []float64, q float64) float64 {
	s := slices.Clone(v)
	slices.Sort(s)
	p := q * float64(len(s)-1)
	i := int(p)
	if i+1 >= len(s) || s[i] == s[i+1] || p == float64(i) {
		return s[i]
	}
	if math.IsInf(s[i+1], 1) {
		return s[i+1]
	}
	return s[i] + (p-float64(i))*(s[i+1]-s[i])
}

// MedianCI is the 95% percentile bootstrap (2,000 resamples, fixed seed).
func MedianCI(v []float64) (lo, hi float64) {
	r := rand.New(rand.NewPCG(1, 2))
	meds, s := make([]float64, 2000), make([]float64, len(v))
	for i := range meds {
		for j := range s {
			s[j] = v[r.IntN(len(v))]
		}
		meds[i] = Quantile(s, 0.5)
	}
	return Quantile(meds, 0.025), Quantile(meds, 0.975)
}

func Must(err error) {
	if err != nil {
		log.Output(2, fmt.Sprintf("FATAL: %v", err))
		os.Exit(1)
	}
}

func Must1[T any](v T, err error) T {
	if err != nil {
		log.Output(2, fmt.Sprintf("FATAL: %v", err))
		os.Exit(1)
	}
	return v
}

func Ms(d time.Duration) float64 { return float64(d) / 1e6 }
