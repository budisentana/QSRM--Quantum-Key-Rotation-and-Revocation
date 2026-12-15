package lab

import (
	"context"
	"time"

	"google.golang.org/grpc/metadata"

	"github.com/budisentana/qsam/qsam/credential"
	"github.com/budisentana/qsam/qsam/handshake"
	"github.com/budisentana/qsrm/adapters/qsam"
	"github.com/budisentana/qsrm/adapters/qtim"
	"github.com/budisentana/qsrm/controlplane"
)

// ServiceID is the name of every experiment service: token audience and
// QSAM service_id.
const ServiceID = "svc"

// FixedToken is a TokenSource with one token.
type FixedToken string

func (f FixedToken) Token(context.Context) (string, error) { return string(f), nil }
func (FixedToken) Invalidate(string)                       {}

func WithToken(ctx context.Context, tok string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tok)
}

// TokenIssuer is a single-key ML-DSA-65 issuer with its key set installed.
type TokenIssuer struct {
	*qtim.Issuer
	Kid  string
	Keys *qtim.KeySet
}

func NewTokenIssuer() *TokenIssuer {
	i := &TokenIssuer{Issuer: qtim.NewIssuer("lab"), Keys: qtim.NewKeySet()}
	ki := Must1(i.Generate(context.Background()))
	Must(i.Activate(context.Background(), ki.Kid))
	ki.Status = controlplane.StatusActive
	ks := controlplane.NewKeys()
	ks.Put(ki)
	doc, _ := ks.Doc()
	Must(i.Keys.Install(doc))
	i.Kid = ki.Kid
	return i
}

func (i *TokenIssuer) Verifier() *qtim.Verifier {
	return &qtim.Verifier{Keys: i.Keys, Audience: ServiceID}
}

func (i *TokenIssuer) Token(ttl time.Duration) string {
	return Must1(i.Issue("client", ServiceID, ttl))
}

// QSAMIssuer is an ML-DSA-65 credential issuer with its trust store.
type QSAMIssuer struct {
	*credential.CA
	Trust credential.TrustStore
}

func NewQSAMIssuer() *QSAMIssuer {
	ca := Must1(credential.NewCA("lab-issuer"))
	return &QSAMIssuer{ca, credential.TrustStore{"lab-issuer": ca.PublicKey()}}
}

func (i *QSAMIssuer) Enrol(name string) handshake.Identity {
	return Must1(qsam.Enrol(i.CA, name, 24*time.Hour))
}

// Client returns a QSAM client; enrol as in qsam.NewClient.
func (i *QSAMIssuer) Client(id handshake.Identity, enrol func(context.Context) (handshake.Identity, error)) *qsam.Client {
	return Must1(qsam.NewClient(handshake.ClientConfig{Identity: id, Trust: i.Trust, ServerID: ServiceID}, enrol))
}
