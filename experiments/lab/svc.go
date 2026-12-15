package lab

import (
	"context"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	hpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/budisentana/qsam/qsam/credential"
	"github.com/budisentana/qsam/qsam/handshake"
	"github.com/budisentana/qsrm/adapters/qsam"
	"github.com/budisentana/qsrm/adapters/qsam/pki"
	"github.com/budisentana/qsrm/adapters/qtim"
	"github.com/budisentana/qsrm/interceptor"
)

// The application service: Do is unary, Ticks sends a message every Tick
// until the stream ends. Both use the health messages, to need no proto.
const (
	DoMethod    = "/lab.Echo/Do"
	TicksMethod = "/lab.Echo/Ticks"
)

var Tick = 10 * time.Millisecond

var ticksDesc = grpc.StreamDesc{StreamName: "Ticks", ServerStreams: true, Handler: func(_ any, ss grpc.ServerStream) error {
	if err := ss.RecvMsg(&hpb.HealthCheckRequest{}); err != nil {
		return err
	}
	t := time.NewTicker(Tick)
	defer t.Stop()
	for {
		if err := ss.SendMsg(&hpb.HealthCheckResponse{}); err != nil {
			return err
		}
		select {
		case <-t.C:
		case <-ss.Context().Done():
			return ss.Context().Err()
		}
	}
}}

var echoDesc = grpc.ServiceDesc{ServiceName: "lab.Echo", HandlerType: (*any)(nil), Streams: []grpc.StreamDesc{ticksDesc},
	Methods: []grpc.MethodDesc{{MethodName: "Do", Handler: func(_ any, ctx context.Context, dec func(any) error, icpt grpc.UnaryServerInterceptor) (any, error) {
		req := &hpb.HealthCheckRequest{}
		if err := dec(req); err != nil {
			return nil, err
		}
		h := func(context.Context, any) (any, error) { return &hpb.HealthCheckResponse{}, nil }
		if icpt == nil {
			return h(ctx, req)
		}
		return icpt(ctx, req, &grpc.UnaryServerInfo{FullMethod: DoMethod}, h)
	}}}}

// Do calls the unary method.
func Do(ctx context.Context, cc *grpc.ClientConn, opts ...grpc.CallOption) error {
	return cc.Invoke(ctx, DoMethod, &hpb.HealthCheckRequest{Service: "0123456789abcdef"}, &hpb.HealthCheckResponse{}, opts...)
}

// Stream is an open Ticks stream.
type Stream struct{ grpc.ClientStream }

func (s Stream) Recv() error { return s.RecvMsg(&hpb.HealthCheckResponse{}) }

func Ticks(ctx context.Context, cc *grpc.ClientConn, opts ...grpc.CallOption) (Stream, error) {
	st, err := cc.NewStream(ctx, &ticksDesc, TicksMethod, opts...)
	if err != nil {
		return Stream{}, err
	}
	if err := st.SendMsg(&hpb.HealthCheckRequest{}); err != nil {
		return Stream{}, err
	}
	return Stream{st}, st.CloseSend()
}

func serve(opts []grpc.ServerOption, reg func(*grpc.Server)) (string, func()) {
	gs := grpc.NewServer(opts...)
	gs.RegisterService(&echoDesc, struct{}{})
	if reg != nil {
		reg(gs)
	}
	lis := Must1(net.Listen("tcp", "127.0.0.1:0"))
	go gs.Serve(lis)
	return lis.Addr().String(), gs.Stop
}

// TokenService starts a service that accepts bearer tokens.
func TokenService(p *pki.PKI, v *qtim.Verifier, ck interceptor.Checker, on func(interceptor.Decision)) (addr string, stop func()) {
	g := &interceptor.Guard{Auth: v.Authenticate, Checker: ck, OnDecision: on}
	return serve(append(g.ServerOptions(), grpc.Creds(credentials.NewTLS(p.Server()))), nil)
}

// QSAMService starts a service that accepts QSAM sessions.
func QSAMService(p *pki.PKI, id handshake.Identity, trust credential.TrustStore, s *qsam.Server) (addr string, stop func()) {
	s.QSAM = Must1(handshake.NewServer(handshake.ServerConfig{Identity: id, Trust: trust}))
	return serve(s.Options(credentials.NewTLS(p.Server())), func(gs *grpc.Server) { s.QSAM.Register(gs) })
}

// DialToken connects with a token source; retry says whether rejected RPCs
// are retried with a new token.
func DialToken(p *pki.PKI, addr string, r *interceptor.Refresher, retry bool) *grpc.ClientConn {
	u := r.Unary()
	if !retry {
		u = func(ctx context.Context, m string, req, rep any, cc *grpc.ClientConn, inv grpc.UnaryInvoker, o ...grpc.CallOption) error {
			tok, err := r.Source.Token(ctx)
			if err != nil {
				return err
			}
			return inv(WithToken(ctx, tok), m, req, rep, cc, o...)
		}
	}
	return Must1(grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(p.Client())),
		grpc.WithChainUnaryInterceptor(u), grpc.WithChainStreamInterceptor(r.Stream())))
}

// DialQSAM connects with a QSAM client.
func DialQSAM(p *pki.PKI, addr string, c *qsam.Client) *grpc.ClientConn {
	return Must1(grpc.NewClient(addr, c.DialOptions(credentials.NewTLS(p.Client()))...))
}
