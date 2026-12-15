package epoch

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"testing"
)

var algs = []string{AlgMLDSA44, AlgMLDSA65, AlgEd25519}

func newSigner(t testing.TB, alg, kid string) Signer {
	t.Helper()
	s, err := NewSigner(alg, kid, bytes.Repeat([]byte{7}, SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func trust(ss ...Signer) TrustStore {
	ts := TrustStore{}
	for _, s := range ss {
		ts[s.KID()] = s.Public()
	}
	return ts
}

func sampleEntries() []Entry {
	return []Entry{
		{TypeKey, []byte("issuer-1"), 2000},
		{TypeToken, []byte("jti-b"), 1500},
		{TypeCred, bytes.Repeat([]byte{0xab}, 32), 1800},
		{TypeToken, []byte("jti-a"), 1400},
	}
}

// chain signs n consecutive epochs starting at epoch 1.
func chain(t testing.TB, s Signer, n int) []*Epoch {
	t.Helper()
	var out []*Epoch
	var prev [32]byte
	for i := 1; i <= n; i++ {
		e, err := Sign(s, uint64(i), prev, uint64(1000+i), sampleEntries())
		if err != nil {
			t.Fatal(err)
		}
		prev = e.Hash()
		out = append(out, e)
	}
	return out
}

// TestTBSLayout rebuilds the signed bytes field by field from Section 4.2.
func TestTBSLayout(t *testing.T) {
	e := &Epoch{Number: 7, Prev: sha256.Sum256([]byte("p")), IssuedAt: 99,
		Entries: []Entry{{TypeToken, []byte("jti"), 5}}, SignerKID: "cp", SigAlg: AlgMLDSA65, Sig: []byte("sig")}
	u32 := func(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }
	u64 := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	want := bytes.Join([][]byte{
		[]byte("QSRM-EPOCH-v1"), u64(7), e.Prev[:], u64(99), u32(1),
		{1}, u32(3), []byte("jti"), u64(5),
		u32(2), []byte("cp"), u32(9), []byte("ML-DSA-65"),
	}, nil)
	if !bytes.Equal(e.TBS(), want) {
		t.Fatalf("tbs\n got %x\nwant %x", e.TBS(), want)
	}
	h := sha256.Sum256(append(append(want, u32(3)...), "sig"...))
	if e.Hash() != h {
		t.Fatal("epoch_hash is not H(tbs || lp(sig))")
	}
	// Pinned so that an accidental encoding change is caught.
	const golden = "3aef77820bed62dd" // computed independently with Python hashlib
	if got := hex.EncodeToString(h[:8]); got != golden {
		t.Fatalf("golden hash changed: %s", got)
	}
}

func TestRoundTrip(t *testing.T) {
	for _, alg := range algs {
		s := newSigner(t, alg, "cp-1")
		for _, entries := range [][]Entry{nil, sampleEntries()} {
			e, err := Sign(s, 3, [32]byte{1}, 1234, entries)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Unmarshal(e.Marshal())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Marshal(), e.Marshal()) || got.Hash() != e.Hash() {
				t.Fatalf("%s: round trip differs", alg)
			}
			if err := got.Verify(trust(s)); err != nil {
				t.Fatalf("%s: %v", alg, err)
			}
		}
	}
}

func TestUnmarshalMalformed(t *testing.T) {
	b := chain(t, newSigner(t, AlgEd25519, "cp"), 1)[0].Marshal()
	for i := range b {
		if _, err := Unmarshal(b[:i]); err == nil {
			t.Fatalf("accepted %d of %d bytes", i, len(b))
		}
	}
	if _, err := Unmarshal(append(b, 0)); err == nil {
		t.Fatal("accepted trailing byte")
	}
	// An entry count far beyond the data must not allocate or pass.
	bad := bytes.Clone(b)
	binary.BigEndian.PutUint32(bad[13+8+32+8:], math.MaxUint32)
	if _, err := Unmarshal(bad); err == nil {
		t.Fatal("accepted absurd entry count")
	}
}

func TestSignSortsEntries(t *testing.T) {
	e := chain(t, newSigner(t, AlgEd25519, "cp"), 1)[0]
	want := []string{"jti-a", "jti-b", string(bytes.Repeat([]byte{0xab}, 32)), "issuer-1"}
	for i, w := range want {
		if string(e.Entries[i].ID) != w {
			t.Fatalf("entry %d is %q, want %q", i, e.Entries[i].ID, w)
		}
	}
}

func TestChainAccepts(t *testing.T) {
	for _, alg := range algs {
		s := newSigner(t, alg, "cp")
		var c Chain
		for _, e := range chain(t, s, 4) {
			if err := c.Accept(e, trust(s), 1010, 2); err != nil {
				t.Fatalf("%s epoch %d: %v", alg, e.Number, err)
			}
		}
		if c.Last != 4 {
			t.Fatalf("last = %d", c.Last)
		}
	}
}

func TestTamperedEpochRejected(t *testing.T) {
	s := newSigner(t, AlgMLDSA65, "cp")
	mut := map[string]func(*Epoch){
		"number":     func(e *Epoch) { e.Number++ },
		"prev":       func(e *Epoch) { e.Prev[0] ^= 1 },
		"issued_at":  func(e *Epoch) { e.IssuedAt++ },
		"drop entry": func(e *Epoch) { e.Entries = e.Entries[1:] },
		"add entry":  func(e *Epoch) { e.Entries = append(e.Entries, Entry{TypeKey, []byte("z"), 1}) },
		"entry id":   func(e *Epoch) { e.Entries[0].ID = []byte("jti-x") },
		"entry type": func(e *Epoch) { e.Entries[0].Type = TypeCred },
		"not_after":  func(e *Epoch) { e.Entries[0].NotAfter-- },
		"sig":        func(e *Epoch) { e.Sig[10] ^= 1 },
		"short sig":  func(e *Epoch) { e.Sig = e.Sig[1:] },
		"sig_alg":    func(e *Epoch) { e.SigAlg = AlgMLDSA44 },
	}
	for name, f := range mut {
		e := chain(t, s, 1)[0]
		f(e)
		var c Chain
		if err := c.Accept(e, trust(s), 1010, 2); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: err = %v, want ErrSignature", name, err)
		}
		if c != (Chain{}) {
			t.Errorf("%s: chain moved", name)
		}
	}
}

func TestWrongKeyRejected(t *testing.T) {
	s := newSigner(t, AlgMLDSA65, "cp")
	other, err := NewSigner(AlgMLDSA65, "cp", bytes.Repeat([]byte{9}, SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	e := chain(t, s, 1)[0]
	var c Chain
	if err := c.Accept(e, trust(other), 1010, 2); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key: %v", err)
	}
	if err := c.Accept(e, trust(newSigner(t, AlgMLDSA65, "cp-2")), 1010, 2); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("unknown kid: %v", err)
	}
}

func TestReorderedMissingReplayed(t *testing.T) {
	s := newSigner(t, AlgEd25519, "cp")
	es, ts := chain(t, s, 3), trust(s)
	var c Chain
	if err := c.Accept(es[1], ts, 1010, 2); !errors.Is(err, ErrGap) {
		t.Fatalf("epoch 2 first: %v", err)
	}
	if err := c.Accept(es[0], ts, 1010, 2); err != nil {
		t.Fatal(err)
	}
	if err := c.Accept(es[2], ts, 1010, 2); !errors.Is(err, ErrGap) {
		t.Fatalf("missing epoch 2: %v", err)
	}
	if err := c.Accept(es[0], ts, 1010, 2); !errors.Is(err, ErrOld) {
		t.Fatalf("replay: %v", err)
	}
	// Right number, validly signed, but on another history.
	fork, err := Sign(s, 2, [32]byte{5}, 1002, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Accept(fork, ts, 1010, 2); !errors.Is(err, ErrFork) {
		t.Fatalf("fork: %v", err)
	}
}

func TestFutureEpochRejected(t *testing.T) {
	s := newSigner(t, AlgEd25519, "cp")
	e := chain(t, s, 1)[0] // issued_at 1001
	var c Chain
	if err := c.Accept(e, trust(s), 998, 2); !errors.Is(err, ErrFuture) {
		t.Fatalf("got %v", err)
	}
	if err := c.Accept(e, trust(s), 999, 2); err != nil {
		t.Fatalf("within skew: %v", err)
	}
}

func TestSnapshot(t *testing.T) {
	s := newSigner(t, AlgMLDSA65, "cp")
	es := chain(t, s, 3)
	snap, err := SignSnapshot(s, 2, es[1].Hash(), sampleEntries())
	if err != nil {
		t.Fatal(err)
	}
	var c Chain
	if err := c.AcceptSnapshot(snap, trust(s)); err != nil {
		t.Fatal(err)
	}
	if err := c.Accept(es[2], trust(s), 1010, 2); err != nil {
		t.Fatalf("epoch after snapshot: %v", err)
	}
	if err := c.AcceptSnapshot(snap, trust(s)); !errors.Is(err, ErrOld) {
		t.Fatalf("replayed older snapshot: %v", err)
	}
	snap.Entries = snap.Entries[1:]
	var c2 Chain
	if err := c2.AcceptSnapshot(snap, trust(s)); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered snapshot: %v", err)
	}
}

// An epoch signature must never verify as a snapshot or the reverse.
func TestDomainSeparation(t *testing.T) {
	a, b := (&Epoch{}).TBS(), (&Snapshot{}).TBS()
	if bytes.HasPrefix(a, []byte("QSRM-SNAP")) || bytes.HasPrefix(b, []byte("QSRM-EPOCH")) {
		t.Fatal("labels")
	}
}

func TestExpired(t *testing.T) {
	const skew = 2
	tok := Entry{TypeToken, []byte("j"), 1000}
	if Expired(tok, 1002, skew) || !Expired(tok, 1003, skew) {
		t.Fatal("token entry must live exactly to not_after + skew")
	}
	// QSAM accepts a credential until not_after + 60 s, so its revocation
	// must not be dropped before that.
	for _, ty := range []Type{TypeCred, TypeKey} {
		e := Entry{ty, []byte("c"), 1000}
		if Expired(e, 1000+QSAMClockSkew+skew, skew) || !Expired(e, 1001+QSAMClockSkew+skew, skew) {
			t.Fatalf("type %d: wrong retention", ty)
		}
	}
	if Expired(Entry{TypeKey, []byte("k"), math.MaxUint64}, math.MaxUint64, skew) {
		t.Fatal("overflow")
	}
}

func TestSet(t *testing.T) {
	s := NewSet()
	for _, e := range sampleEntries() {
		if !s.Add(e) {
			t.Fatal("new entry reported as known")
		}
	}
	if s.Add(Entry{TypeToken, []byte("jti-a"), 1400}) {
		t.Fatal("duplicate reported as new")
	}
	if !s.Add(Entry{TypeToken, []byte("jti-a"), 1450}) {
		t.Fatal("longer not_after must count as a change")
	}
	if !s.Has(TypeToken, "jti-a") || s.Has(TypeCred, "jti-a") || s.Has(TypeToken, "nope") {
		t.Fatal("Has")
	}
	if n := s.Prune(1460, 2); n != 1 || s.Has(TypeToken, "jti-a") || s.Len() != 3 {
		t.Fatalf("prune removed %d, len %d", n, s.Len())
	}
	es := s.Entries()
	for i := 1; i < len(es); i++ {
		if compare(es[i-1], es[i]) >= 0 {
			t.Fatal("Entries not sorted")
		}
	}
}

func BenchmarkSign(b *testing.B) {
	for _, alg := range algs {
		s := newSigner(b, alg, "cp")
		b.Run(alg, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := Sign(s, 1, [32]byte{}, 1, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, alg := range algs {
		s := newSigner(b, alg, "cp")
		e, _ := Sign(s, 1, [32]byte{}, 1, nil)
		ts := trust(s)
		b.Run(alg, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if err := e.Verify(ts); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
