package interceptor

import (
	"hash/maphash"
	"math/bits"

	"github.com/budisentana/qsrm/epoch"
)

// BloomSet is a Bloom filter in front of a hash set: a lookup of an id that
// is not revoked usually stops at the filter. Measured in QSRM1.
type BloomSet struct {
	set  *epoch.Set
	bits []uint64
	mask uint64
	cap  int
	seed maphash.Seed
}

const bloomK = 7 // with 10 or more bits per entry: below 1% false positives

// NewBloomSet sizes the filter for capacity entries; it grows when needed.
func NewBloomSet(capacity int) *BloomSet {
	b := &BloomSet{set: epoch.NewSet(), seed: maphash.MakeSeed()}
	b.resize(max(capacity, 64))
	return b
}

func (b *BloomSet) resize(capacity int) {
	n := uint64(1) << bits.Len64(uint64(capacity)*10-1) // bits, a power of two
	b.bits, b.mask, b.cap = make([]uint64, n/64), n-1, capacity
	for _, e := range b.set.Entries() {
		b.mark(e.Type, string(e.ID))
	}
}

func (b *BloomSet) hash(t epoch.Type, id string) (h1, h2 uint64) {
	h := maphash.String(b.seed, id) + uint64(t)*0x9e3779b97f4a7c15
	return h, bits.RotateLeft64(h, 32) | 1
}

func (b *BloomSet) mark(t epoch.Type, id string) {
	h, d := b.hash(t, id)
	for range bloomK {
		b.bits[(h&b.mask)/64] |= 1 << (h % 64)
		h += d
	}
}

func (b *BloomSet) Add(e epoch.Entry) bool {
	if !b.set.Add(e) {
		return false
	}
	if b.set.Len() > b.cap {
		b.resize(2 * b.cap)
	} else {
		b.mark(e.Type, string(e.ID))
	}
	return true
}

func (b *BloomSet) Has(t epoch.Type, id string) bool {
	h, d := b.hash(t, id)
	for range bloomK {
		if b.bits[(h&b.mask)/64]&(1<<(h%64)) == 0 {
			return false
		}
		h += d
	}
	return b.set.Has(t, id)
}

func (b *BloomSet) Len() int { return b.set.Len() }

// Prune rebuilds the filter if anything was dropped.
func (b *BloomSet) Prune(now, skew uint64) int {
	n := b.set.Prune(now, skew)
	if n > 0 {
		b.resize(b.cap)
	}
	return n
}
