package qtim

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/metadata"

	"github.com/budisentana/qsrm/controlplane"
	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/interceptor"
	"github.com/budisentana/qtim/verifier"
)

func issuer(t testing.TB) (*Issuer, controlplane.KeyInfo) {
	t.Helper()
	is := NewIssuer("test")
	ki, err := is.Generate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := is.Activate(context.Background(), ki.Kid); err != nil {
		t.Fatal(err)
	}
	ki.Status = controlplane.StatusActive
	return is, ki
}

func docOf(kis ...controlplane.KeyInfo) []byte {
	k := controlplane.NewKeys()
	for _, ki := range kis {
		k.Put(ki)
	}
	d, _ := k.Doc()
	return d
}

func in(tok string) context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+tok))
}

// Tokens must verify with QTIM's own verifier, on upstream CIRCL.
func TestIssuerMatchesQTIM(t *testing.T) {
	is, ki := issuer(t)
	tok, err := is.Issue("a", "b", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := verifier.ParseKey(ki.Alg, ki.PK)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(pk, tok); err != nil {
		t.Fatal(err)
	}
	if verifier.KID(ki.PK) != ki.Kid {
		t.Fatal("kid")
	}
}

func TestAuthenticate(t *testing.T) {
	is, ki := issuer(t)
	ks := NewKeySet()
	if err := ks.Install(docOf(ki)); err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Keys: ks, Audience: "svc"}
	tok, _ := is.Issue("cli", "svc", time.Minute)
	sub, err := v.Authenticate(in(tok), "")
	if err != nil || sub.KeyID != ki.Kid || len(sub.JTI) < 16 || sub.Cred != "" {
		t.Fatalf("%+v, %v", sub, err)
	}
	other, _ := is.Issue("cli", "elsewhere", time.Minute)
	old, _ := is.Issue("cli", "svc", -time.Minute)
	p := strings.Split(tok, ".")
	forged := p[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"aud":"svc","jti":"x","exp":99999999999}`)) + "." + p[2]
	for name, bad := range map[string]string{"audience": other, "expired": old, "forged": forged, "garbage": "x", "none": ""} {
		if _, err := v.Authenticate(in(bad), ""); err == nil || interceptor.ReasonOf(err) != "" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if b, err := is.sign(ki.Kid, []byte(`{"aud":"svc","exp":99999999999}`)); err != nil {
		t.Fatal(err)
	} else if _, err := v.Authenticate(in(b), ""); !errors.Is(err, ErrNoJTI) {
		t.Fatalf("a token without jti cannot be revoked, so it must not pass: %v", err)
	}
}

func TestKeyStatuses(t *testing.T) {
	is, ki := issuer(t)
	tok, _ := is.Issue("cli", "svc", time.Minute)
	for st, want := range map[string]interceptor.Reason{
		controlplane.StatusPublished: "", controlplane.StatusActive: "", controlplane.StatusRetiring: "",
		controlplane.StatusRevoked: interceptor.Revoked,
	} {
		ki.Status = st
		ks := NewKeySet()
		if err := ks.Install(docOf(ki)); err != nil {
			t.Fatal(err)
		}
		_, err := (&Verifier{Keys: ks, Audience: "svc"}).Authenticate(in(tok), "")
		if interceptor.ReasonOf(err) != want || (want == "") != (err == nil) {
			t.Errorf("%s: %v", st, err)
		}
	}
	_, err := (&Verifier{Keys: NewKeySet(), Audience: "svc"}).Authenticate(in(tok), "")
	if interceptor.ReasonOf(err) != interceptor.UnknownKey {
		t.Fatal(err)
	}
	// A document whose kid does not match its key is refused as a whole.
	ki.PK = append([]byte(nil), ki.PK...)
	ki.PK[0] ^= 1
	if err := NewKeySet().Install(docOf(ki)); err == nil {
		t.Fatal("kid mismatch accepted")
	}
}

func TestUnknownKidRefreshes(t *testing.T) {
	is, ki := issuer(t)
	tok, _ := is.Issue("cli", "svc", time.Minute)
	ks := NewKeySet()
	var n atomic.Int64
	ks.OnUnknown = func(context.Context) { n.Add(1); ks.Install(docOf(ki)) }
	v := &Verifier{Keys: ks, Audience: "svc"}
	for range 3 {
		if _, err := v.Authenticate(in(tok), ""); err != nil {
			t.Fatal(err)
		}
	}
	if n.Load() != 1 {
		t.Fatalf("%d refreshes", n.Load())
	}
}

func TestTokenCache(t *testing.T) {
	is, _ := issuer(t)
	var n atomic.Int64
	c := &TokenCache{Issue: func(context.Context) (string, error) {
		n.Add(1)
		time.Sleep(10 * time.Millisecond)
		return is.Issue("a", "b", time.Minute)
	}}
	get := func() string {
		tok, err := c.Token(context.Background())
		if err != nil {
			t.Error(err)
		}
		return tok
	}
	burst := func() {
		var wg sync.WaitGroup
		for range 20 {
			wg.Add(1)
			go func() { defer wg.Done(); get() }()
		}
		wg.Wait()
	}
	burst()
	if n.Load() != 1 {
		t.Fatalf("%d issues for one token", n.Load())
	}
	old := get()
	var wg sync.WaitGroup
	for range 20 { // every waiting RPC reports the same dead token
		wg.Add(1)
		go func() { defer wg.Done(); c.Invalidate(old); get() }()
	}
	wg.Wait()
	if n.Load() != 2 || get() == old {
		t.Fatalf("%d issues after invalidation", n.Load())
	}
}

func TestRevocationEntry(t *testing.T) {
	is, _ := issuer(t)
	tok, _ := is.Issue("a", "b", time.Minute)
	e, err := TokenEntry(tok)
	if err != nil || e.Type != epoch.TypeToken || len(e.ID) == 0 || e.NotAfter < uint64(time.Now().Unix())+58 {
		t.Fatalf("%+v %v", e, err)
	}
}
