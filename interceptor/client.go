package interceptor

import (
	"context"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

// TokenSource supplies a client's bearer token.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
	// Invalidate says that tok was rejected as revoked; the next Token call
	// must return another one.
	Invalidate(tok string)
}

// TrailerReason reads qsrm-reason from an RPC's trailer.
func TrailerReason(md metadata.MD) Reason {
	if v := md.Get(MDReason); len(v) == 1 {
		return Reason(v[0])
	}
	return ""
}

// Refresher is the client side of Section 6.4: it attaches the token and
// reacts to a rejection. Retrying is safe, since a rejected RPC never
// reached its handler. Streams are only given the token.
type Refresher struct {
	Source TokenSource
	// Retries after "stale" or "unknown-key", with a doubling backoff that
	// starts at 20 ms. 0: 4. After "revoked" there is one retry.
	Retries int
	// OnRetry is for measurements.
	OnRetry func(Reason)
}

func (r *Refresher) Unary() grpc.UnaryClientInterceptor {
	retries := r.Retries
	if retries == 0 {
		retries = 4
	}
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		backoff, refreshed := 20*time.Millisecond, false
		opts = opts[:len(opts):len(opts)]
		for n := 0; ; n++ {
			tok, err := r.Source.Token(ctx)
			if err != nil {
				return err
			}
			var tr metadata.MD
			err = invoke(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tok), method, req, reply, cc, append(opts, grpc.Trailer(&tr))...)
			if err == nil {
				return nil
			}
			reason := TrailerReason(tr)
			switch {
			case reason == Revoked && !refreshed:
				refreshed = true
				r.Source.Invalidate(tok)
			case (reason == Stale || reason == UnknownKey) && n < retries:
				if sleep(ctx, backoff); ctx.Err() != nil {
					return err
				}
				backoff *= 2
			default:
				return err
			}
			if r.OnRetry != nil {
				r.OnRetry(reason)
			}
		}
	}
}

func (r *Refresher) Stream() grpc.StreamClientInterceptor {
	return func(ctx context.Context, d *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
		tok, err := r.Source.Token(ctx)
		if err != nil {
			return nil, err
		}
		return streamer(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tok), d, cc, method, opts...)
	}
}
