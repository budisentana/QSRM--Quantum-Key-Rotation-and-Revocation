package lab

import (
	"math"
	"testing"
)

func TestStats(t *testing.T) {
	v := []float64{5, 1, 4, 2, 3}
	if Quantile(v, 0.5) != 3 || Quantile(v, 0) != 1 || Quantile(v, 1) != 5 || Quantile(v, 0.25) != 2 {
		t.Fatal("quantiles")
	}
	inf := math.Inf(1)
	if m := Quantile([]float64{1, inf, inf}, 0.5); !math.IsInf(m, 1) {
		t.Fatal(m)
	}
	if m := Quantile([]float64{inf, inf, inf, inf}, 0.3); !math.IsInf(m, 1) {
		t.Fatal(m)
	}
	if lo, hi := MedianCI(v); lo > 3 || hi < 3 {
		t.Fatal(lo, hi)
	}
}
