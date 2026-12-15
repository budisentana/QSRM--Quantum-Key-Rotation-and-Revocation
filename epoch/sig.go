package epoch

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Epoch signature algorithms. AlgMLDSA65 is the default; Ed25519 is a
// classical reference point only.
const (
	AlgMLDSA44 = "ML-DSA-44"
	AlgMLDSA65 = "ML-DSA-65"
	AlgEd25519 = "Ed25519"
)

// SeedSize is the size of the seed a signing key is derived from, for every
// algorithm.
const SeedSize = 32

// Signer holds the control plane's epoch-signing key.
type Signer interface {
	KID() string
	Alg() string
	Sign(msg []byte) ([]byte, error)
	Public() PublicKey
}

// PublicKey is a trusted control-plane key (cp_pk).
type PublicKey struct {
	Alg    string
	Bytes  []byte
	verify func(msg, sig []byte) bool
}

// TrustStore maps signer_kid to the control-plane key trusted for it.
type TrustStore map[string]PublicKey

// verify requires the message's algorithm to be the key's own, so a message
// cannot choose how it is checked.
func (ts TrustStore) verify(kid, alg string, msg, sig []byte) error {
	k, ok := ts[kid]
	if !ok {
		return fmt.Errorf("%w %q", ErrUnknownSigner, kid)
	}
	if alg != k.Alg || !k.verify(msg, sig) {
		return ErrSignature
	}
	return nil
}

type signer struct {
	kid  string
	pub  PublicKey
	sign func([]byte) ([]byte, error)
}

func (s *signer) KID() string                     { return s.kid }
func (s *signer) Alg() string                     { return s.pub.Alg }
func (s *signer) Public() PublicKey               { return s.pub }
func (s *signer) Sign(msg []byte) ([]byte, error) { return s.sign(msg) }

// NewSigner derives a signing key from seed (SeedSize bytes), or generates
// one when seed is nil. ML-DSA signatures are hedged, with an empty context.
func NewSigner(alg, kid string, seed []byte) (Signer, error) {
	var sd [SeedSize]byte
	if seed == nil {
		if _, err := rand.Read(sd[:]); err != nil {
			return nil, err
		}
	} else if copy(sd[:], seed); len(seed) != SeedSize {
		return nil, fmt.Errorf("epoch: seed must be %d bytes", SeedSize)
	}
	s := &signer{kid: kid}
	var pk []byte
	switch alg {
	case AlgMLDSA44:
		p, sk := mldsa44.NewKeyFromSeed(&sd)
		pk = p.Bytes()
		s.sign = func(m []byte) ([]byte, error) {
			sig := make([]byte, mldsa44.SignatureSize)
			return sig, mldsa44.SignTo(sk, m, nil, true, sig)
		}
	case AlgMLDSA65:
		p, sk := mldsa65.NewKeyFromSeed(&sd)
		pk = p.Bytes()
		s.sign = func(m []byte) ([]byte, error) {
			sig := make([]byte, mldsa65.SignatureSize)
			return sig, mldsa65.SignTo(sk, m, nil, true, sig)
		}
	case AlgEd25519:
		sk := ed25519.NewKeyFromSeed(sd[:])
		pk = sk.Public().(ed25519.PublicKey)
		s.sign = func(m []byte) ([]byte, error) { return ed25519.Sign(sk, m), nil }
	default:
		return nil, fmt.Errorf("epoch: unsupported algorithm %q", alg)
	}
	var err error
	s.pub, err = ParsePublicKey(alg, pk)
	return s, err
}

// ParsePublicKey decodes a control-plane public key.
func ParsePublicKey(alg string, b []byte) (PublicKey, error) {
	k := PublicKey{Alg: alg, Bytes: append([]byte(nil), b...)}
	switch alg {
	case AlgMLDSA44:
		pk := new(mldsa44.PublicKey)
		if err := pk.UnmarshalBinary(b); err != nil {
			return k, fmt.Errorf("epoch: %w", err)
		}
		k.verify = func(m, sig []byte) bool { return mldsa44.Verify(pk, m, nil, sig) }
	case AlgMLDSA65:
		pk := new(mldsa65.PublicKey)
		if err := pk.UnmarshalBinary(b); err != nil {
			return k, fmt.Errorf("epoch: %w", err)
		}
		k.verify = func(m, sig []byte) bool { return mldsa65.Verify(pk, m, nil, sig) }
	case AlgEd25519:
		if len(b) != ed25519.PublicKeySize {
			return k, fmt.Errorf("epoch: bad Ed25519 public key length %d", len(b))
		}
		k.verify = func(m, sig []byte) bool { return ed25519.Verify(k.Bytes, m, sig) }
	default:
		return k, fmt.Errorf("epoch: unsupported algorithm %q", alg)
	}
	return k, nil
}
