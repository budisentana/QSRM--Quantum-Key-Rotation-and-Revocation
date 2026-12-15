package qtim

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/budisentana/qsrm/controlplane"
	"github.com/budisentana/qtim/verifier"
)

// Issuer is an in-process single-key ML-DSA-65 issuer on upstream CIRCL. Its
// tokens have QTIM's format. It implements controlplane.Rotator.
type Issuer struct {
	name string

	mu     sync.RWMutex
	keys   map[string]*mldsa65.PrivateKey
	active string
}

func NewIssuer(name string) *Issuer {
	return &Issuer{name: name, keys: map[string]*mldsa65.PrivateKey{}}
}

func (i *Issuer) Generate(context.Context) (controlplane.KeyInfo, error) {
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return controlplane.KeyInfo{}, err
	}
	kid := verifier.KID(pk.Bytes())
	i.mu.Lock()
	i.keys[kid] = sk
	i.mu.Unlock()
	return controlplane.KeyInfo{Kid: kid, Alg: "ML-DSA-65", PK: pk.Bytes(), Status: controlplane.StatusPublished}, nil
}

func (i *Issuer) Activate(_ context.Context, kid string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.keys[kid] == nil {
		return fmt.Errorf("qtim: unknown kid %q", kid)
	}
	i.active = kid
	return nil
}

// Issue signs a token with the active key.
func (i *Issuer) Issue(sub, aud string, ttl time.Duration) (string, error) {
	var jti [16]byte
	if _, err := rand.Read(jti[:]); err != nil {
		return "", err
	}
	now := time.Now()
	claims, err := json.Marshal(map[string]any{"iss": i.name, "sub": sub, "aud": aud,
		"iat": now.Unix(), "exp": now.Add(ttl).Unix(), "jti": base64.RawURLEncoding.EncodeToString(jti[:])})
	if err != nil {
		return "", err
	}
	i.mu.RLock()
	kid := i.active
	i.mu.RUnlock()
	return i.sign(kid, claims)
}

func (i *Issuer) sign(kid string, claims []byte) (string, error) {
	i.mu.RLock()
	sk := i.keys[kid]
	i.mu.RUnlock()
	if sk == nil {
		return "", fmt.Errorf("qtim: no active key")
	}
	b64 := base64.RawURLEncoding
	msg := b64.EncodeToString(fmt.Appendf(nil, `{"alg":"ML-DSA-65","kid":%q,"typ":"JWT"}`, kid)) + "." + b64.EncodeToString(claims)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, []byte(msg), nil, true, sig); err != nil {
		return "", err
	}
	return msg + "." + b64.EncodeToString(sig), nil
}
