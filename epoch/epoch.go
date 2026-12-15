// Package epoch implements signed revocation epochs (docs/protocol.md,
// Sections 3 and 4): entry, epoch and snapshot encoding, signing,
// verification, the hash chain, and the revocation set. It has no gRPC
// dependency.
package epoch

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
)

// Type says what an Entry revokes.
type Type uint8

const (
	TypeToken Type = 1 // ID is the token's jti
	TypeCred  Type = 2 // ID is H(cred.tbs || lp(cred.sig)) of a QSAM credential
	TypeKey   Type = 3 // ID is the issuer key id (kid or QSAM issuer_id)
)

const (
	labelEpoch = "QSRM-EPOCH-v1"
	labelSnap  = "QSRM-SNAP-v1"

	// QSAMClockSkew is the tolerance, in seconds, that QSAM applies to a
	// credential's not_after (QSAM protocol, Section 3.3).
	QSAMClockSkew = 60

	minEntry = 1 + 4 + 8 // bytes of an encoded entry with an empty id
)

// Verification errors.
var (
	ErrMalformed     = errors.New("epoch: malformed encoding")
	ErrUnknownSigner = errors.New("epoch: unknown signer_kid")
	ErrSignature     = errors.New("epoch: bad signature")
	ErrGap           = errors.New("epoch: epochs are missing")
	ErrOld           = errors.New("epoch: not newer than the current state")
	ErrFork          = errors.New("epoch: prev does not match the last epoch")
	ErrFuture        = errors.New("epoch: issued in the future")
)

// Entry says that one thing must no longer be accepted (Section 3).
type Entry struct {
	Type     Type
	ID       []byte
	NotAfter uint64 // Unix seconds
}

func compare(a, b Entry) int {
	if c := cmp.Compare(a.Type, b.Type); c != 0 {
		return c
	}
	return bytes.Compare(a.ID, b.ID)
}

// Retention is how many seconds past not_after an entry of type t must be
// kept. The revoked object has to be rejected as expired by everyone before
// its entry goes: tokens are accepted until exp + skew, QSAM credentials
// until not_after + 60 s by a clock that may be off by skew.
func Retention(t Type, skew uint64) uint64 {
	if t == TypeToken {
		return skew
	}
	return skew + QSAMClockSkew
}

// Expired reports whether e may be dropped at Unix time now.
func Expired(e Entry, now, skew uint64) bool {
	r := Retention(e.Type, skew)
	return e.NotAfter <= math.MaxUint64-r && now > e.NotAfter+r
}

// Epoch is one signed batch of revocations; without entries it is a
// heartbeat (Section 4.1).
type Epoch struct {
	Number    uint64
	Prev      [32]byte
	IssuedAt  uint64 // Unix seconds
	Entries   []Entry
	SignerKID string
	SigAlg    string
	Sig       []byte
}

// TBS returns the signed bytes of Section 4.2.
func (e *Epoch) TBS() []byte {
	b := make([]byte, 0, 128+entriesSize(e.Entries))
	b = append(b, labelEpoch...)
	b = binary.BigEndian.AppendUint64(b, e.Number)
	b = append(b, e.Prev[:]...)
	b = binary.BigEndian.AppendUint64(b, e.IssuedAt)
	return appendTail(b, e.Entries, e.SignerKID, e.SigAlg)
}

// Marshal returns tbs || lp(sig), the bytes epoch_hash covers. It is also
// the control plane's on-disk form.
func (e *Epoch) Marshal() []byte { return appendLP(e.TBS(), e.Sig) }

// Hash is epoch_hash = H(tbs || lp(sig)).
func (e *Epoch) Hash() [32]byte { return sha256.Sum256(e.Marshal()) }

// Verify checks the signature only; Chain.Accept does every check.
func (e *Epoch) Verify(trust TrustStore) error {
	return trust.verify(e.SignerKID, e.SigAlg, e.TBS(), e.Sig)
}

// Sign builds and signs an epoch. It sorts a copy of entries.
func Sign(s Signer, number uint64, prev [32]byte, issuedAt uint64, entries []Entry) (*Epoch, error) {
	e := &Epoch{Number: number, Prev: prev, IssuedAt: issuedAt, Entries: sorted(entries),
		SignerKID: s.KID(), SigAlg: s.Alg()}
	var err error
	e.Sig, err = s.Sign(e.TBS())
	return e, err
}

// Unmarshal parses the output of Marshal. It does not verify.
func Unmarshal(b []byte) (*Epoch, error) {
	r := reader{buf: b}
	if string(r.take(len(labelEpoch))) != labelEpoch {
		return nil, ErrMalformed
	}
	e := &Epoch{Number: r.u64()}
	copy(e.Prev[:], r.take(32))
	e.IssuedAt = r.u64()
	n := r.u32()
	if uint64(n)*minEntry > uint64(len(r.buf)) {
		return nil, ErrMalformed
	}
	for range n {
		var en Entry
		if t := r.take(1); t != nil {
			en.Type = Type(t[0])
		}
		en.ID = bytes.Clone(r.lp())
		en.NotAfter = r.u64()
		e.Entries = append(e.Entries, en)
	}
	e.SignerKID, e.SigAlg = string(r.lp()), string(r.lp())
	e.Sig = bytes.Clone(r.lp())
	if r.bad || len(r.buf) != 0 {
		return nil, ErrMalformed
	}
	return e, nil
}

// Snapshot is the full live revocation set at one epoch (Section 4.4).
type Snapshot struct {
	Number    uint64
	EpochHash [32]byte
	Entries   []Entry
	SignerKID string
	SigAlg    string
	Sig       []byte
}

func (s *Snapshot) TBS() []byte {
	b := make([]byte, 0, 128+entriesSize(s.Entries))
	b = append(b, labelSnap...)
	b = binary.BigEndian.AppendUint64(b, s.Number)
	b = append(b, s.EpochHash[:]...)
	return appendTail(b, s.Entries, s.SignerKID, s.SigAlg)
}

// SignSnapshot builds and signs a snapshot. It sorts a copy of entries.
func SignSnapshot(s Signer, number uint64, epochHash [32]byte, entries []Entry) (*Snapshot, error) {
	sn := &Snapshot{Number: number, EpochHash: epochHash, Entries: sorted(entries),
		SignerKID: s.KID(), SigAlg: s.Alg()}
	var err error
	sn.Sig, err = s.Sign(sn.TBS())
	return sn, err
}

// Chain is a service's position in the epoch chain.
type Chain struct {
	Last uint64
	Hash [32]byte
}

// Accept runs the checks of Section 4.5 and advances the chain if all hold.
// now and skew are in seconds. ErrGap means the caller must fetch the
// missing epochs; an epoch is never skipped.
func (c *Chain) Accept(e *Epoch, trust TrustStore, now, skew uint64) error {
	if err := e.Verify(trust); err != nil {
		return err
	}
	switch {
	case e.Number <= c.Last:
		return ErrOld
	case e.Number > c.Last+1:
		return fmt.Errorf("%w: have %d, got %d", ErrGap, c.Last, e.Number)
	case e.Prev != c.Hash:
		return ErrFork
	case e.IssuedAt > now+skew:
		return ErrFuture
	}
	c.Last, c.Hash = e.Number, e.Hash()
	return nil
}

// AcceptSnapshot moves the chain to a verified snapshot that is newer than
// the current position.
func (c *Chain) AcceptSnapshot(s *Snapshot, trust TrustStore) error {
	if err := trust.verify(s.SignerKID, s.SigAlg, s.TBS(), s.Sig); err != nil {
		return err
	}
	if s.Number <= c.Last {
		return ErrOld
	}
	c.Last, c.Hash = s.Number, s.EpochHash
	return nil
}

func sorted(es []Entry) []Entry {
	out := slices.Clone(es)
	slices.SortFunc(out, compare)
	return out
}

func entriesSize(es []Entry) int {
	n := 0
	for _, e := range es {
		n += minEntry + len(e.ID)
	}
	return n
}

// appendTail appends the part shared by tbs and tbs_snap.
func appendTail(b []byte, es []Entry, kid, alg string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(es)))
	for _, e := range es {
		b = append(b, byte(e.Type))
		b = appendLP(b, e.ID)
		b = binary.BigEndian.AppendUint64(b, e.NotAfter)
	}
	b = appendLP(b, []byte(kid))
	return appendLP(b, []byte(alg))
}

func appendLP(b, x []byte) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(x))), x...)
}

// reader is a bounds-checked cursor; after the first error bad stays set.
type reader struct {
	buf []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.buf) {
		r.bad = true
		return nil
	}
	out := r.buf[:n]
	r.buf = r.buf[n:]
	return out
}

func (r *reader) u32() uint32 {
	if b := r.take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (r *reader) u64() uint64 {
	if b := r.take(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func (r *reader) lp() []byte { return r.take(int(r.u32())) }
