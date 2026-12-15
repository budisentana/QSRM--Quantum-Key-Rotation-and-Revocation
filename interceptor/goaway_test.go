package interceptor

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"
)

type sink struct {
	net.Conn
	buf bytes.Buffer
}

func (s *sink) Write(p []byte) (int, error) { return s.buf.Write(p) }

// GOAWAY may only go between two HTTP/2 frames, wherever Write calls split
// them.
func TestGoAwayAtFrameBoundary(t *testing.T) {
	frame := func(n int, fill byte) []byte {
		return append([]byte{0, byte(n >> 8), byte(n), 0, 0, 0, 0, 0, 1}, bytes.Repeat([]byte{fill}, n)...)
	}
	data := append(append(frame(20, 1), frame(0, 0)...), frame(300, 2)...)
	for cut := 0; cut <= len(data); cut++ {
		s := &sink{}
		c := &Conn{Conn: s}
		c.Write(data[:cut])
		if err := c.GoAway(); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Write(data[cut:]); n != len(data)-cut || err != nil {
			t.Fatal(n, err)
		}
		// Parse the result: the original frames plus exactly one GOAWAY.
		out, rest, goaways := s.buf.Bytes(), []byte(nil), 0
		for len(out) > 0 {
			n := 9 + int(out[0])<<16 + int(out[1])<<8 + int(out[2])
			if n > len(out) {
				t.Fatalf("cut %d: broken framing", cut)
			}
			if out[3] == 7 {
				goaways++
			} else {
				rest = append(rest, out[:n]...)
			}
			out = out[n:]
		}
		if goaways != 1 || !bytes.Equal(rest, data) {
			t.Fatalf("cut %d: %d GOAWAYs", cut, goaways)
		}
	}
}

// GoAway moves the client to a new connection without failing anything: the
// open stream finishes on the old connection, new RPCs use a new one.
func TestGoAwayReconnects(t *testing.T) {
	reg := NewConnRegistry()
	closed := make(chan string, 4)
	reg.OnClose = func(a string) { closed <- a }
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer(grpc.Creds(reg.Credentials(fakeTLS{insecure.NewCredentials()})))
	healthpb.RegisterHealthServer(gs, health.NewServer())
	go gs.Serve(lis)
	defer gs.Stop()
	cc, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	cl := healthpb.NewHealthClient(cc)
	ctx, cancel := context.WithTimeout(bg, 5*time.Second)
	defer cancel()
	local := func() string {
		var p peer.Peer
		if _, err := cl.Check(ctx, &healthpb.HealthCheckRequest{}, grpc.Peer(&p), grpc.WaitForReady(true)); err != nil {
			t.Fatal(err)
		}
		return p.LocalAddr.String()
	}
	first := local()
	wctx, wcancel := context.WithCancel(ctx)
	w, err := cl.Watch(wctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Recv(); err != nil {
		t.Fatal(err)
	}
	if !reg.GoAway(first) || reg.GoAway("nobody") {
		t.Fatal("GoAway result")
	}
	eventually(t, "new connection", func() bool { return local() != first })
	select {
	case <-closed:
		t.Fatal("old connection closed under an open stream")
	case <-time.After(50 * time.Millisecond):
	}
	wcancel()
	if a := <-closed; a != first {
		t.Fatalf("closed %s, want %s", a, first)
	}
}

// fakeTLS makes plaintext credentials usable as server credentials here.
type fakeTLS struct {
	credentials.TransportCredentials
}

func (f fakeTLS) Clone() credentials.TransportCredentials { return f }
