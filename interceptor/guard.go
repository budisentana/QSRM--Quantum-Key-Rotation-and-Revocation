package interceptor

import (
	"context"
	"errors"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// MDReason is the trailer of Section 6.4.
const MDReason = "qsrm-reason"

// Authenticator runs the credential's own check (token signature and expiry,
// or the QSAM tag) and returns what it names. If it returns a *Rejection,
// the client sees its reason.
type Authenticator func(ctx context.Context, method string) (Subject, error)

// Checker decides about revocation: *State (V2, V3, V5), *RemoteChecker
// (V4) or NoCheck (V1).
type Checker interface {
	Check(ctx context.Context, sub Subject) error
	Open(ctx context.Context, sub Subject, cancel func(error)) (release func(), err error)
}

// NoCheck accepts everything: credentials live until they expire (V1).
type NoCheck struct{}

func (NoCheck) Check(context.Context, Subject) error { return nil }
func (NoCheck) Open(context.Context, Subject, func(error)) (func(), error) {
	return func() {}, nil
}

// Decision is one verdict of a Guard, for measurements.
type Decision struct {
	At      time.Time
	Subject Subject
	Stream  bool
	Ended   bool // an open stream was cancelled
	Err     error
}

// Guard is the QSRM server interceptor pair.
type Guard struct {
	Auth    Authenticator
	Checker Checker
	// Exempt methods are passed through unchecked. The control plane's own
	// services always are.
	Exempt     func(method string) bool
	OnDecision func(Decision)
}

// ServerOptions installs the guard. With QSAM, add them after QSAM's own.
func (g *Guard) ServerOptions() []grpc.ServerOption {
	return []grpc.ServerOption{grpc.ChainUnaryInterceptor(g.Unary()), grpc.ChainStreamInterceptor(g.Stream())}
}

type subjectKey struct{}

// SubjectFromContext returns the checked credential inside a handler.
func SubjectFromContext(ctx context.Context) (Subject, bool) {
	s, ok := ctx.Value(subjectKey{}).(Subject)
	return s, ok
}

func (g *Guard) exempt(m string) bool {
	return strings.HasPrefix(m, "/qsrm.v1.Revocation/") || strings.HasPrefix(m, "/qsrm.v1.KeySet/") ||
		g.Exempt != nil && g.Exempt(m)
}

func (g *Guard) decided(d Decision) {
	if g.OnDecision != nil {
		d.At = time.Now()
		g.OnDecision(d)
	}
}

// toStatus hides everything but the reason.
func toStatus(err error) (error, metadata.MD) {
	if r := ReasonOf(err); r != "" {
		return status.Error(codes.Unauthenticated, "qsrm: unauthenticated"), metadata.Pairs(MDReason, string(r))
	}
	if c := status.Code(err); c != codes.Unknown {
		return err, nil
	}
	return status.Error(codes.Unauthenticated, "qsrm: unauthenticated"), nil
}

func (g *Guard) Unary() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		if g.exempt(info.FullMethod) {
			return h(ctx, req)
		}
		sub, err := g.Auth(ctx, info.FullMethod)
		if err == nil {
			err = g.Checker.Check(ctx, sub)
		}
		g.decided(Decision{Subject: sub, Err: err})
		if err != nil {
			err, md := toStatus(err)
			if md != nil {
				grpc.SetTrailer(ctx, md)
			}
			return nil, err
		}
		return h(context.WithValue(ctx, subjectKey{}, sub), req)
	}
}

// Stream checks a stream when it opens and ends it when its credential is
// revoked. The handler runs in its own goroutine, so the stream ends even if
// the handler ignores its context; gRPC then fails the handler's pending
// Send or Recv.
func (g *Guard) Stream() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
		if g.exempt(info.FullMethod) {
			return h(srv, ss)
		}
		reject := func(err error) error {
			err, md := toStatus(err)
			if md != nil {
				ss.SetTrailer(md)
			}
			return err
		}
		ctx, cancel := context.WithCancelCause(ss.Context())
		defer cancel(nil)
		sub, err := g.Auth(ctx, info.FullMethod)
		var release func()
		if err == nil {
			release, err = g.Checker.Open(ctx, sub, func(err error) { cancel(err) })
		}
		g.decided(Decision{Subject: sub, Stream: true, Err: err})
		if err != nil {
			return reject(err)
		}
		defer release()

		type result struct {
			err   error
			panic any
		}
		done := make(chan result, 1)
		go func() {
			r := result{panic: errExited}
			defer func() {
				if p := recover(); p != nil {
					r.panic = p
				}
				done <- r
			}()
			r.err = h(srv, &guardedStream{ss, context.WithValue(ctx, subjectKey{}, sub)})
			r.panic = nil
		}()
		select {
		case r := <-done:
			if r.panic != nil {
				panic(r.panic) // on the interceptor's goroutine, as without QSRM
			}
			if rej := context.Cause(ctx); ReasonOf(rej) != "" { // both at once
				g.decided(Decision{Subject: sub, Stream: true, Ended: true, Err: rej})
				return reject(rej)
			}
			return r.err
		case <-ctx.Done():
			cause := context.Cause(ctx)
			if ReasonOf(cause) == "" { // the client went away: normal end
				r := <-done
				if r.panic != nil {
					panic(r.panic)
				}
				return r.err
			}
			g.decided(Decision{Subject: sub, Stream: true, Ended: true, Err: cause})
			return reject(cause)
		}
	}
}

var errExited = errors.New("qsrm: stream handler exited without returning")

type guardedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *guardedStream) Context() context.Context { return s.ctx }

func (s *guardedStream) live() error {
	if c := context.Cause(s.ctx); ReasonOf(c) != "" {
		err, _ := toStatus(c)
		return err
	}
	return nil
}

func (s *guardedStream) SendMsg(m any) error {
	if err := s.live(); err != nil {
		return err
	}
	return s.ServerStream.SendMsg(m)
}

func (s *guardedStream) RecvMsg(m any) error {
	if err := s.live(); err != nil {
		return err
	}
	return s.ServerStream.RecvMsg(m)
}

// BearerToken returns the RPC's single bearer token, or "".
func BearerToken(ctx context.Context) string {
	v := metadata.ValueFromIncomingContext(ctx, "authorization")
	if len(v) != 1 {
		return ""
	}
	tok, ok := strings.CutPrefix(v[0], "Bearer ")
	if !ok {
		return ""
	}
	return tok
}
