package interceptor

import (
	"net"
	"sync"

	"google.golang.org/grpc/credentials"
)

// grpc-go cannot send GOAWAY on one server connection. Conn does it from
// outside: it follows the HTTP/2 framing of the server's writes and inserts
// the frame between two others. The frame carries the highest stream id, so
// the client finishes its open streams and opens a new connection for the
// next RPC; it closes the old one when the last stream ends.

// goAwayFrame: length 8, type 7, no flags, stream 0; last-stream-id 2^31-1,
// NO_ERROR.
var goAwayFrame = []byte{0, 0, 8, 7, 0, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 0}

// Conn is a server connection, above TLS.
type Conn struct {
	net.Conn
	once    sync.Once
	onClose func()

	mu      sync.Mutex
	hdr     [9]byte
	nhdr    int // header bytes seen of the current frame
	left    int // payload bytes left of the current frame
	pending bool
}

// next returns how many bytes of p lie before the next frame boundary (all
// of p if there is none) and updates the framing state.
func (c *Conn) next(p []byte) int {
	n := 0
	for n < len(p) {
		if c.nhdr < 9 {
			k := copy(c.hdr[c.nhdr:], p[n:])
			c.nhdr += k
			n += k
			if c.nhdr < 9 {
				return n
			}
			c.left = int(c.hdr[0])<<16 | int(c.hdr[1])<<8 | int(c.hdr[2])
		}
		k := min(c.left, len(p)-n)
		c.left -= k
		n += k
		if c.left == 0 {
			c.nhdr = 0
			return n
		}
	}
	return n
}

func (c *Conn) atBoundary() bool { return c.nhdr == 0 }

func (c *Conn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.pending {
		for rest := p; len(rest) > 0; {
			rest = rest[c.next(rest):]
		}
		return c.Conn.Write(p)
	}
	n := c.next(p)
	w, err := c.Conn.Write(p[:n])
	if err != nil {
		return w, err
	}
	if c.atBoundary() {
		c.pending = false
		if _, err := c.Conn.Write(goAwayFrame); err != nil {
			return w, err
		}
	}
	for rest := p[n:]; len(rest) > 0; {
		rest = rest[c.next(rest):]
	}
	if n < len(p) {
		m, err := c.Conn.Write(p[n:])
		return w + m, err
	}
	return w, nil
}

// GoAway asks the client to move to a new connection.
func (c *Conn) GoAway() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.atBoundary() {
		c.pending = true
		return nil
	}
	_, err := c.Conn.Write(goAwayFrame)
	return err
}

func (c *Conn) Close() error {
	if c.onClose != nil {
		c.once.Do(c.onClose)
	}
	return c.Conn.Close()
}

// ConnRegistry tracks a server's open connections by remote address, which
// is what peer.FromContext reports inside an RPC.
type ConnRegistry struct {
	// OnClose, if set before serving, is called when a connection closes.
	OnClose func(remote string)

	mu    sync.Mutex
	conns map[string]*Conn
}

func NewConnRegistry() *ConnRegistry { return &ConnRegistry{conns: map[string]*Conn{}} }

// GoAway sends GOAWAY on one connection and reports whether it is known.
func (r *ConnRegistry) GoAway(remote string) bool {
	r.mu.Lock()
	c := r.conns[remote]
	r.mu.Unlock()
	return c != nil && c.GoAway() == nil
}

// Credentials wraps the server's TLS credentials. The AuthInfo is passed on
// unchanged, so QSAM can wrap the result again.
func (r *ConnRegistry) Credentials(tc credentials.TransportCredentials) credentials.TransportCredentials {
	return regCreds{tc, r}
}

type regCreds struct {
	credentials.TransportCredentials
	r *ConnRegistry
}

func (c regCreds) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, ai, err := c.TransportCredentials.ServerHandshake(raw)
	if err != nil {
		return nil, nil, err
	}
	addr := conn.RemoteAddr().String()
	w := &Conn{Conn: conn}
	w.onClose = func() {
		c.r.mu.Lock()
		if c.r.conns[addr] == w {
			delete(c.r.conns, addr)
		}
		c.r.mu.Unlock()
		if c.r.OnClose != nil {
			c.r.OnClose(addr)
		}
	}
	c.r.mu.Lock()
	c.r.conns[addr] = w
	c.r.mu.Unlock()
	return w, ai, nil
}

func (c regCreds) Clone() credentials.TransportCredentials {
	return regCreds{c.TransportCredentials.Clone(), c.r}
}
