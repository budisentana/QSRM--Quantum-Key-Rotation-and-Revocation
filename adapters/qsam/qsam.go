// Package qsam connects QSRM to QSAM sessions. It uses only QSAM's public
// API and needs no change to QSAM:
//
//   - the server side watches the Establish RPC pass through the interceptor
//     chain, which shows both the peer credential and the new sid, and keeps
//     the sid in interceptor.State; an evicted sid is rejected after QSAM's
//     own tag check;
//   - the client side can change its credential on an open connection (R4),
//     because a QSAM server accepts any valid credential in a rekey.
//
// QSAM's optional body-binding and response-tag modes are not supported on
// the client side.
package qsam

import (
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/budisentana/qsam/qsam/credential"
	"github.com/budisentana/qsam/qsam/handshake"
	qsamicpt "github.com/budisentana/qsam/qsam/interceptor"
	"github.com/budisentana/qsam/qsam/qsampb"
	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/interceptor"
)

// Enrol makes a fresh ML-KEM key and a credential for it.
func Enrol(s credential.Signer, serviceID string, validFor time.Duration) (handshake.Identity, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return handshake.Identity{}, err
	}
	now := time.Now()
	c, err := credential.Issue(s, serviceID, dk.EncapsulationKey().Bytes(), now.Add(-time.Minute), now.Add(validFor))
	return handshake.Identity{Credential: c, DecapsulationKey: dk}, err
}

// CredentialEntry is the revocation entry for a credential: its id is
// H(cred.tbs || lp(cred.sig)).
func CredentialEntry(c *credential.Credential) (epoch.Entry, error) {
	enc, err := c.Marshal()
	if err != nil {
		return epoch.Entry{}, err
	}
	h := sha256.Sum256(enc)
	return epoch.Entry{Type: epoch.TypeCred, ID: h[:], NotAfter: c.NotAfter}, nil
}

// Server puts QSRM behind a QSAM server.
type Server struct {
	QSAM  *handshake.Server
	State *interceptor.State // holds the sessions, whatever Checker is
	// Checker decides about revocation; nil: State.
	Checker    interceptor.Checker
	Conns      *interceptor.ConnRegistry // nil: a new one
	OnDecision func(interceptor.Decision)
	// OnRefused, if set, is called when a handshake is refused because its
	// credential or issuer is revoked. No RPC was decided, so OnDecision is
	// not called.
	OnRefused func(interceptor.Decision)
}

// Options returns all server options, QSAM's included. Also call
// QSAM.Register on the server.
func (s *Server) Options(tc credentials.TransportCredentials) []grpc.ServerOption {
	if s.Conns == nil {
		s.Conns = interceptor.NewConnRegistry()
	}
	if s.Checker == nil {
		s.Checker = s.State
	}
	s.Conns.OnClose = s.State.DropConn
	g := &interceptor.Guard{Auth: s.authenticate, Checker: s.Checker, Exempt: handshake.IsExempt, OnDecision: s.OnDecision}
	opts := qsamicpt.ServerOptions(s.QSAM, s.Conns.Credentials(tc))
	opts = append(opts, grpc.ChainUnaryInterceptor(s.bind))
	return append(opts, g.ServerOptions()...)
}

// authenticate runs after QSAM accepted the tag, so the sid is genuine.
func (s *Server) authenticate(ctx context.Context, _ string) (interceptor.Subject, error) {
	v := metadata.ValueFromIncomingContext(ctx, qsamicpt.MDSID)
	if len(v) != 1 {
		return interceptor.Subject{}, status.Error(codes.Unauthenticated, "qsrm: no sid")
	}
	return s.State.SessionSubject(v[0])
}

// bind records the session a handshake creates, unless its credential is
// revoked.
func (s *Server) bind(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
	est, ok := req.(*qsampb.EstablishRequest)
	if !ok {
		return h(ctx, req)
	}
	resp, err := h(ctx, req)
	if err != nil {
		return nil, err
	}
	er, ok := resp.(*qsampb.EstablishResponse)
	p, ok2 := peer.FromContext(ctx)
	if !ok || !ok2 {
		return nil, status.Error(codes.Internal, "qsrm: unexpected handshake response")
	}
	a := est.GetCredA()
	ent, err := CredentialEntry(&credential.Credential{Version: uint8(a.GetVersion()), ServiceID: a.GetServiceId(),
		KEMAlg: a.GetKemAlg(), EK: a.GetEk(), NotBefore: a.GetNotBefore(), NotAfter: a.GetNotAfter(),
		IssuerID: a.GetIssuerId(), SigAlg: a.GetSigAlg(), Sig: a.GetSig()})
	if err == nil {
		err = s.State.AddSession(interceptor.Session{SID: string(er.GetSid()), Cred: string(ent.ID),
			Issuer: a.GetIssuerId(), NotAfter: a.GetNotAfter(), Conn: p.Addr.String()})
		if err != nil && s.OnRefused != nil {
			s.OnRefused(interceptor.Decision{At: time.Now(), Err: err,
				Subject: interceptor.Subject{KeyID: a.GetIssuerId(), Cred: string(ent.ID)}})
		}
	}
	if err != nil {
		if r := interceptor.ReasonOf(err); r != "" {
			grpc.SetTrailer(ctx, metadata.Pairs(interceptor.MDReason, string(r)))
		}
		return nil, status.Error(codes.Unauthenticated, "qsrm: unauthenticated")
	}
	return resp, nil
}

// Client is a QSAM client for one grpc.ClientConn whose credential can
// change while the connection stays open.
type Client struct {
	cfg   handshake.ClientConfig
	first *handshake.Client // owns the transport credentials
	cur   atomic.Pointer[handshake.Client]
	enrol func(context.Context) (handshake.Identity, error)
	mu    sync.Mutex // one change of credential at a time
	conn  atomic.Pointer[trackedConn]
	next  atomic.Pointer[handshake.Client] // takes over with the next connection

	// OnRetry is for measurements.
	OnRetry func(interceptor.Reason)
}

// Moved is the OnRetry reason when gRPC had changed to a new connection, on
// which the session does not exist.
const Moved interceptor.Reason = "moved"

// NewClient returns a client for cfg. enrol, if not nil, supplies a new
// identity when the server rejects the current one as revoked.
func NewClient(cfg handshake.ClientConfig, enrol func(context.Context) (handshake.Identity, error)) (*Client, error) {
	if cfg.Mode != (handshake.Mode{}) {
		return nil, errors.New("qsrm: QSAM's optional modes are not supported")
	}
	hc, err := handshake.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	c := &Client{cfg: cfg, first: hc, enrol: enrol}
	c.cur.Store(hc)
	return c, nil
}

// DialOptions returns everything the ClientConn needs.
func (c *Client) DialOptions(tc credentials.TransportCredentials) []grpc.DialOption {
	return []grpc.DialOption{
		grpc.WithTransportCredentials(clientCreds{c.first.Credentials(tc), c}),
		grpc.WithChainUnaryInterceptor(c.unary),
		grpc.WithChainStreamInterceptor(c.stream),
	}
}

// Rotate is R4: it runs a handshake with the new identity on the open
// connection and then switches to it. RPCs continue on the old session
// meanwhile; the server keeps that for QSAM's grace period.
func (c *Client) Rotate(ctx context.Context, cc grpc.ClientConnInterface, id handshake.Identity) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rotate(ctx, cc, id)
}

func (c *Client) rotate(ctx context.Context, cc grpc.ClientConnInterface, id handshake.Identity) error {
	cfg := c.cfg
	cfg.Identity = id
	hc, err := handshake.NewClient(cfg)
	if err != nil {
		return err
	}
	if _, err := hc.Session(ctx, cc); err != nil {
		return err
	}
	c.cur.Store(hc)
	return nil
}

// SetIdentity switches to id without a handshake; the next RPC runs one.
func (c *Client) SetIdentity(id handshake.Identity) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cfg := c.cfg
	cfg.Identity = id
	hc, err := handshake.NewClient(cfg)
	if err == nil {
		c.cur.Store(hc)
	}
	return err
}

// SetNextIdentity is for R3: the client changes to id when it makes its next
// connection, for example after a GOAWAY. Until then the current session
// stays in use.
func (c *Client) SetNextIdentity(id handshake.Identity) error {
	cfg := c.cfg
	cfg.Identity = id
	hc, err := handshake.NewClient(cfg)
	if err == nil {
		c.next.Store(hc)
	}
	return err
}

// reenrol replaces the identity of used, unless another RPC already did.
func (c *Client) reenrol(ctx context.Context, cc grpc.ClientConnInterface, used *handshake.Client) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur.Load() != used {
		return nil
	}
	id, err := c.enrol(ctx)
	if err != nil {
		return err
	}
	return c.rotate(ctx, cc, id)
}

func tag(ctx context.Context, s *handshake.ClientSession, method string) context.Context {
	seq, t := s.Next(method, nil)
	sid := s.SID()
	return metadata.AppendToOutgoingContext(ctx, qsamicpt.MDSID, string(sid[:]),
		qsamicpt.MDSeq, string(binary.BigEndian.AppendUint64(nil, seq)), qsamicpt.MDTag, string(t[:]))
}

const retries = 4

// unary retries only RPCs that the server rejected before their handler.
func (c *Client) unary(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	if handshake.IsExempt(method) {
		return invoke(ctx, method, req, reply, cc, opts...)
	}
	opts = opts[:len(opts):len(opts)]
	backoff, moved, renewed := 20*time.Millisecond, false, false
	for n := 0; ; n++ {
		hc := c.cur.Load()
		s, err := hc.Session(ctx, cc)
		var reason interceptor.Reason
		if err != nil {
			// The handshake hides its trailer. With a valid setup,
			// UNAUTHENTICATED here means the credential was refused.
			if status.Code(err) != codes.Unauthenticated {
				return err
			}
			reason = interceptor.Revoked
		} else {
			var p peer.Peer
			var tr metadata.MD
			err = invoke(tag(ctx, s, method), method, req, reply, cc, append(opts, grpc.Peer(&p), grpc.Trailer(&tr))...)
			if status.Code(err) != codes.Unauthenticated {
				return err
			}
			if s.OnOtherConn(p.AuthInfo) && !moved {
				moved = true // gRPC changed connections; the sid is unknown there
				hc.InvalidateIf(s)
				if c.OnRetry != nil {
					c.OnRetry(Moved)
				}
				continue
			}
			reason = interceptor.TrailerReason(tr)
		}
		switch {
		case reason == interceptor.Revoked && c.enrol != nil && !renewed:
			renewed = true
			if e := c.reenrol(ctx, cc, hc); e != nil {
				return e
			}
		case reason == interceptor.Stale && n < retries:
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return err
			}
			backoff *= 2
		default:
			return err
		}
		if c.OnRetry != nil {
			c.OnRetry(reason)
		}
	}
}

func (c *Client) stream(ctx context.Context, d *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	if !handshake.IsExempt(method) {
		s, err := c.cur.Load().Session(ctx, cc)
		if err != nil {
			return nil, err
		}
		ctx = tag(ctx, s, method)
	}
	return streamer(ctx, d, cc, method, opts...)
}

// clientCreds drops the current session when the newest connection closes
// or is replaced; QSAM itself only does this for the first handshake.Client.
type clientCreds struct {
	credentials.TransportCredentials
	c *Client
}

type trackedConn struct {
	net.Conn
	c    *Client
	once sync.Once
}

func (t *trackedConn) Close() error {
	t.once.Do(func() {
		if t.c.conn.CompareAndSwap(t, nil) {
			t.c.cur.Load().Invalidate()
		}
	})
	return t.Conn.Close()
}

func (cc clientCreds) ClientHandshake(ctx context.Context, authority string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, ai, err := cc.TransportCredentials.ClientHandshake(ctx, authority, raw)
	if err != nil {
		return nil, nil, err
	}
	t := &trackedConn{Conn: conn, c: cc.c}
	old := cc.c.conn.Swap(t)
	if hc := cc.c.next.Swap(nil); hc != nil {
		cc.c.cur.Store(hc) // has no session yet
	} else if old != nil { // reconnected after a GOAWAY
		// Invalidate in the background: Session holds QSAM's lock while a
		// handshake waits for this very connection.
		go cc.c.cur.Load().Invalidate()
	}
	return t, ai, nil
}

func (cc clientCreds) Clone() credentials.TransportCredentials {
	return clientCreds{cc.TransportCredentials.Clone(), cc.c}
}
