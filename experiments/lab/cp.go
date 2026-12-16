package lab

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/budisentana/qsrm/adapters/qsam/pki"
	"github.com/budisentana/qsrm/controlplane"
	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/interceptor"
	"github.com/budisentana/qsrm/qsrmpb"
	"github.com/budisentana/qsrm/wire"
)

// BinDir holds qsrm-cp and the QTIM binaries.
var BinDir = "bin"

// CP is a control plane in its own process.
type CP struct {
	Addr  string
	Trust epoch.TrustStore
	Admin qsrmpb.AdminClient
	PKI   *pki.PKI

	args []string
	cmd  *exec.Cmd
	dir  string
	acc  *grpc.ClientConn
}

// FreePort returns a port that was free a moment ago on ip.
func FreePort(ip string) string {
	l := Must1(net.Listen("tcp", ip+":0"))
	defer l.Close()
	return l.Addr().String()
}

// StartCP starts qsrm-cp with extra flags. ip is the address of the
// Revocation service; Admin is always on 127.0.0.1.
func StartCP(p *pki.PKI, ip string, flags ...string) *CP {
	dir := Must1(os.MkdirTemp("", "qsrm-cp-"))
	c := &CP{Addr: FreePort(ip), PKI: p, dir: dir}
	admin := FreePort("127.0.0.1")
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	Must(p.WritePEM(cert, key))
	c.args = append([]string{"-listen", c.Addr, "-admin", admin, "-cert", cert, "-key", key,
		"-seed", filepath.Join(dir, "seed"), "-store", filepath.Join(dir, "epochs.log")}, flags...)
	c.Start()
	c.acc = Must1(grpc.NewClient(admin, grpc.WithTransportCredentials(credentials.NewTLS(p.Client())),
		grpc.WithDefaultCallOptions(grpc.WaitForReady(true))))
	c.Admin = qsrmpb.NewAdminClient(c.acc)
	return c
}

// Start runs the process and waits until it serves.
func (c *CP) Start() {
	c.cmd = exec.Command(filepath.Join(BinDir, "qsrm-cp"), c.args...)
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	c.cmd.Stderr = os.Stderr
	out := Must1(c.cmd.StdoutPipe())
	Must(c.cmd.Start())
	line := Must1(bufio.NewReader(out).ReadString('\n'))
	var k struct{ Kid, Alg, PK string }
	Must(json.Unmarshal([]byte(line), &k))
	pk := Must1(epoch.ParsePublicKey(k.Alg, Must1(base64.RawURLEncoding.DecodeString(k.PK))))
	c.Trust = epoch.TrustStore{k.Kid: pk}
}

// Kill stops the process without warning.
func (c *CP) Kill() {
	c.cmd.Process.Kill()
	c.cmd.Wait()
}

func (c *CP) Stop() {
	c.acc.Close()
	c.Kill()
	os.RemoveAll(c.dir)
}

// Revoke returns T, the time the control plane accepted the entries.
func (c *CP) Revoke(es ...epoch.Entry) time.Time {
	req := &qsrmpb.RevokeRequest{}
	for _, e := range es {
		req.Entries = append(req.Entries, wire.EntryToProto(e))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r := Must1(c.Admin.Revoke(ctx, req))
	return time.Unix(0, int64(r.AcceptedAtUnixNano))
}

// CPU is the process's CPU time so far, from the scheduler's nanosecond
// counters of its threads.
func (c *CP) CPU() time.Duration {
	var sum int64
	fs, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/schedstat", c.cmd.Process.Pid))
	for _, f := range fs {
		if b, err := os.ReadFile(f); err == nil {
			n, _ := strconv.ParseInt(strings.Fields(string(b))[0], 10, 64)
			sum += n
		}
	}
	return time.Duration(sum)
}

// Bytes counts TCP payload (TLS records included, TCP/IP headers not).
type Bytes struct{ In, Out atomic.Int64 }

type countedConn struct {
	net.Conn
	b *Bytes
}

func (c countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.b.In.Add(int64(n))
	return n, err
}

func (c countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.b.Out.Add(int64(n))
	return n, err
}

// Dial returns a Syncer dial function; b may be nil.
func (c *CP) Dial(b *Bytes) func(context.Context) (*grpc.ClientConn, error) {
	return func(context.Context) (*grpc.ClientConn, error) {
		opts := []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(c.PKI.Client())),
			grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(wire.MaxMsg))}
		if b != nil {
			opts = append(opts, grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
				if err != nil {
					return nil, err
				}
				return countedConn{conn, b}, nil
			}))
		}
		return grpc.NewClient(c.Addr, opts...)
	}
}

// InProcess starts a control plane inside this process, for experiments
// that attach an issuer to it and do not measure its CPU.
func InProcess(p *pki.PKI, cfg controlplane.Config) (*CP, *controlplane.CP, func()) {
	cfg.Signer = Must1(epoch.NewSigner(epoch.AlgMLDSA65, "cp-1", nil))
	cp := Must1(controlplane.New(cfg))
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(p.Server())))
	cp.Register(gs)
	cp.RegisterAdmin(gs)
	lis := Must1(net.Listen("tcp", "127.0.0.1:0"))
	go gs.Serve(lis)
	c := &CP{Addr: lis.Addr().String(), PKI: p, Trust: epoch.TrustStore{"cp-1": cfg.Signer.Public()}}
	c.acc = Must1(c.Dial(nil)(context.Background()))
	c.Admin = qsrmpb.NewAdminClient(c.acc)
	return c, cp, func() { c.acc.Close(); gs.Stop(); cp.Close() }
}

// Follow starts a State that follows the control plane and waits until it
// is fresh.
func (c *CP) Follow(ctx context.Context, cfg interceptor.Config, pull time.Duration) *interceptor.State {
	cfg.Trust = c.Trust
	st := interceptor.NewState(cfg)
	go (&interceptor.Syncer{State: st, Dial: c.Dial(nil), Pull: pull}).Run(ctx)
	WaitFresh(st)
	return st
}

// WaitFresh waits for the first fresh view. A pulling service whose first
// pull comes before epoch 1 is closed gets it one period later, and the
// longest period is 30 s.
func WaitFresh(st *interceptor.State) {
	for end := time.Now().Add(60 * time.Second); st.Check(context.Background(), interceptor.Subject{}) != nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			Must(fmt.Errorf("service never became fresh"))
		}
	}
}
