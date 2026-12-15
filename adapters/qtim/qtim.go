// Package qtim connects QSRM to QTIM tokens: compact JWS signed with
// ML-DSA, with kid in the header and jti and exp in the claims. Signatures
// are checked by QTIM's verifier module, on upstream CIRCL.
package qtim

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"

	"github.com/budisentana/qsrm/controlplane"
	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/interceptor"
	"github.com/budisentana/qsrm/qsrmpb"
	"github.com/budisentana/qtim/verifier"
)

var (
	ErrNoToken  = errors.New("qtim: no bearer token")
	ErrNoJTI    = errors.New("qtim: token has no jti and could not be revoked")
	ErrAudience = errors.New("qtim: wrong audience")
)

// KeySet holds the issuer keys of the control plane's key-set document.
type KeySet struct {
	// OnUnknown, if set, is called when a token names an unknown kid, at
	// most once per MinRefetch, and should refresh the set.
	OnUnknown  func(ctx context.Context)
	MinRefetch time.Duration // 0: 1 s, as in QTIM

	mu   sync.RWMutex
	keys map[string]*verifier.PublicKey // nil value: revoked

	rmu  sync.Mutex
	last time.Time
}

func NewKeySet() *KeySet { return &KeySet{} }

// Install replaces the set with a key-set document.
func (k *KeySet) Install(doc []byte) error {
	var d struct {
		Keys []struct{ Kid, Alg, PK, Status string }
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		return fmt.Errorf("qtim: key set: %w", err)
	}
	keys := make(map[string]*verifier.PublicKey, len(d.Keys))
	for _, e := range d.Keys {
		raw, err := base64.RawURLEncoding.DecodeString(e.PK)
		if err != nil {
			return fmt.Errorf("qtim: key set: kid %q: %w", e.Kid, err)
		}
		if verifier.KID(raw) != e.Kid {
			return fmt.Errorf("qtim: key set: kid %q does not match its key", e.Kid)
		}
		if e.Status == controlplane.StatusRevoked {
			keys[e.Kid] = nil
			continue
		}
		if keys[e.Kid], err = verifier.ParseKey(e.Alg, raw); err != nil {
			return fmt.Errorf("qtim: key set: kid %q: %w", e.Kid, err)
		}
	}
	k.mu.Lock()
	k.keys = keys
	k.mu.Unlock()
	return nil
}

func (k *KeySet) get(kid string) (*verifier.PublicKey, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	pk, ok := k.keys[kid]
	return pk, ok
}

// Has reports whether tokens under kid are accepted.
func (k *KeySet) Has(kid string) bool { pk, _ := k.get(kid); return pk != nil }

func (k *KeySet) lookup(ctx context.Context, kid string) (*verifier.PublicKey, error) {
	pk, ok := k.get(kid)
	if !ok && k.OnUnknown != nil {
		k.rmu.Lock()
		min := k.MinRefetch
		if min == 0 {
			min = time.Second
		}
		if pk, ok = k.get(kid); !ok && time.Since(k.last) >= min {
			k.last = time.Now()
			k.OnUnknown(ctx)
			pk, ok = k.get(kid)
		}
		k.rmu.Unlock()
	}
	switch {
	case !ok:
		return nil, &interceptor.Rejection{Reason: interceptor.UnknownKey}
	case pk == nil:
		return nil, &interceptor.Rejection{Reason: interceptor.Revoked}
	}
	return pk, nil
}

// Follow keeps the set up to date until ctx ends: by push (Watch) or, with
// pull > 0, by fetching it every pull. onInstall, if set, sees every
// installed version.
func (k *KeySet) Follow(ctx context.Context, cc grpc.ClientConnInterface, pull time.Duration, onInstall func(version uint64)) {
	cl := qsrmpb.NewKeySetClient(cc)
	install := func(d *qsrmpb.KeySetDoc) {
		if k.Install(d.GetJson()) == nil && onInstall != nil {
			onInstall(d.GetVersion())
		}
	}
	wait := func(d time.Duration) {
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
	for ctx.Err() == nil {
		if pull > 0 {
			if d, err := cl.Get(ctx, &qsrmpb.KeySetRequest{}); err == nil {
				install(d)
			}
			wait(pull)
			continue
		}
		if w, err := cl.Watch(ctx, &qsrmpb.KeySetRequest{}); err == nil {
			for {
				d, err := w.Recv()
				if err != nil {
					break
				}
				install(d)
			}
		}
		wait(100 * time.Millisecond)
	}
}

// Fetch returns an OnUnknown function that gets the set over cc.
func (k *KeySet) Fetch(cc grpc.ClientConnInterface) func(context.Context) {
	return func(ctx context.Context) {
		if d, err := qsrmpb.NewKeySetClient(cc).Get(ctx, &qsrmpb.KeySetRequest{}); err == nil {
			_ = k.Install(d.GetJson())
		}
	}
}

// Verifier checks a service's incoming tokens.
type Verifier struct {
	Keys     *KeySet
	Audience string           // required aud; "" accepts any
	Skew     int64            // seconds; 0: 2, the same as QSRM's skew
	Now      func() time.Time // nil: time.Now
}

// Authenticate is an interceptor.Authenticator.
func (v *Verifier) Authenticate(ctx context.Context, _ string) (interceptor.Subject, error) {
	var sub interceptor.Subject
	tok := interceptor.BearerToken(ctx)
	if tok == "" {
		return sub, ErrNoToken
	}
	_, kid, err := verifier.Header(tok)
	if err != nil {
		return sub, err
	}
	pk, err := v.Keys.lookup(ctx, kid)
	if err != nil {
		return sub, err
	}
	claims, err := verifier.Verify(pk, tok)
	if err != nil {
		return sub, err
	}
	var c struct{ Aud, Jti string }
	if err := json.Unmarshal(claims, &c); err != nil {
		return sub, err
	}
	// From here on the signature is good: name the token in errors too.
	sub = interceptor.Subject{KeyID: kid, JTI: c.Jti}
	skew, now := v.Skew, time.Now
	if skew == 0 {
		skew = 2
	}
	if v.Now != nil {
		now = v.Now
	}
	if err := verifier.CheckTime(claims, now().Unix(), skew); err != nil {
		return sub, err
	}
	switch {
	case v.Audience != "" && c.Aud != v.Audience:
		return sub, ErrAudience
	case c.Jti == "":
		return sub, ErrNoJTI
	}
	return sub, nil
}

// claims reads a token's jti and exp without checking it.
func claims(tok string) (jti string, exp int64, err error) {
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return "", 0, verifier.ErrMalformed
	}
	b, err := base64.RawURLEncoding.DecodeString(p[1])
	if err != nil {
		return "", 0, verifier.ErrMalformed
	}
	var c struct {
		Jti string
		Exp int64
	}
	if json.Unmarshal(b, &c) != nil || c.Exp <= 0 {
		return "", 0, verifier.ErrMalformed
	}
	return c.Jti, c.Exp, nil
}

// TokenEntry is the revocation entry for a token.
func TokenEntry(tok string) (epoch.Entry, error) {
	jti, exp, err := claims(tok)
	if err == nil && jti == "" {
		err = ErrNoJTI
	}
	return epoch.Entry{Type: epoch.TypeToken, ID: []byte(jti), NotAfter: uint64(exp)}, err
}

// TokenCache is an interceptor.TokenSource that holds one token and fetches
// another shortly before it expires or once it is invalidated. Callers that
// need a new token at the same time share one Issue call.
type TokenCache struct {
	Issue  func(ctx context.Context) (string, error)
	Margin time.Duration // 0: 1 s

	mu  sync.Mutex // held during Issue
	tok string
	exp time.Time
}

func (c *TokenCache) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	margin := c.Margin
	if margin == 0 {
		margin = time.Second
	}
	if c.tok != "" && time.Until(c.exp) > margin {
		return c.tok, nil
	}
	tok, err := c.Issue(ctx)
	if err != nil {
		return "", err
	}
	_, exp, err := claims(tok)
	if err != nil {
		return "", err
	}
	c.tok, c.exp = tok, time.Unix(exp, 0)
	return tok, nil
}

func (c *TokenCache) Invalidate(tok string) {
	c.mu.Lock()
	if c.tok == tok {
		c.tok = ""
	}
	c.mu.Unlock()
}
