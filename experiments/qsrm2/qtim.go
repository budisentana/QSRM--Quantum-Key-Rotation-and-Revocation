package qsrm2

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/budisentana/qsrm/controlplane"
	"github.com/budisentana/qsrm/experiments/lab"
	qtimpb "github.com/budisentana/qsrm/experiments/qtimpb"
)

// cluster is a running QTIM issuer: 3-of-5 threshold or single key. It
// implements controlplane.Rotator with QTIM's own keyctl tool.
type cluster struct {
	single  bool
	dir     string
	addr    string
	keyset  string
	signers string
	procs   []*exec.Cmd
	cc      *grpc.ClientConn
	cl      qtimpb.IssuerClient
	hc      *http.Client
}

func bin(name string) string { return filepath.Join(lab.BinDir, name) }

func (c *cluster) spawn(name string, args ...string) {
	cmd := exec.Command(bin(name), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	log := lab.Must1(os.OpenFile(filepath.Join(c.dir, "log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600))
	cmd.Stdout, cmd.Stderr = log, log
	lab.Must(cmd.Start())
	c.procs = append(c.procs, cmd)
}

func waitPort(addr string) {
	for range 400 {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	lab.Must(fmt.Errorf("%s is not up", addr))
}

func startQTIM(single bool) *cluster {
	c := &cluster{single: single, dir: lab.Must1(os.MkdirTemp("", "qsrm2-"))}
	keys := filepath.Join(c.dir, "keys")
	args := []string{"-out", keys, "-t", "3", "-n", "5"}
	if single {
		args = append(args, "-certs-only")
	}
	if b, err := exec.Command(bin("dealer"), args...).CombinedOutput(); err != nil {
		lab.Must(fmt.Errorf("dealer: %w: %s", err, b))
	}
	c.addr, c.keyset = lab.FreePort("127.0.0.1"), lab.FreePort("127.0.0.1")
	is := []string{"-keys", keys, "-listen", c.addr, "-keyset-listen", c.keyset}
	if single {
		is = append(is, "-single", "ML-DSA-65")
	} else {
		var ps []string
		for i := range 5 {
			a := lab.FreePort("127.0.0.1")
			c.spawn("signer", "-keys", keys, "-id", fmt.Sprint(i), "-listen", a)
			waitPort(a)
			ps = append(ps, fmt.Sprintf("%d=%s", i, a))
		}
		c.signers = strings.Join(ps, ",")
		is = append(is, "-signers", c.signers)
	}
	c.spawn("issuer", is...)
	waitPort(c.addr)
	waitPort(c.keyset)

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(lab.Must1(os.ReadFile(filepath.Join(keys, "ca.pem"))))
	cert := lab.Must1(tls.LoadX509KeyPair(filepath.Join(keys, "qtim-client.pem"), filepath.Join(keys, "qtim-client.key")))
	tc := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates: []tls.Certificate{cert}, RootCAs: roots, ServerName: "qtim-issuer"}
	c.cc = lab.Must1(grpc.NewClient(c.addr, grpc.WithTransportCredentials(credentials.NewTLS(tc))))
	c.cl = qtimpb.NewIssuerClient(c.cc)
	c.hc = &http.Client{Transport: &http.Transport{TLSClientConfig: tc}}
	return c
}

func (c *cluster) stop() {
	c.cc.Close()
	for _, p := range c.procs {
		p.Process.Kill()
		p.Wait()
	}
	os.RemoveAll(c.dir)
}

// keys reads the issuer's published key set.
func (c *cluster) keys() []controlplane.KeyInfo {
	r := lab.Must1(c.hc.Get("https://" + c.keyset + "/keyset"))
	defer r.Body.Close()
	var d struct {
		Keys []struct{ Kid, Alg, PK string }
	}
	lab.Must(json.Unmarshal(lab.Must1(io.ReadAll(r.Body)), &d))
	var out []controlplane.KeyInfo
	for _, k := range d.Keys {
		out = append(out, controlplane.KeyInfo{Kid: k.Kid, Alg: k.Alg, PK: lab.Must1(base64.RawURLEncoding.DecodeString(k.PK))})
	}
	return out
}

func (c *cluster) issue(ctx context.Context, sub, aud string, ttl time.Duration) (string, error) {
	r, err := c.cl.Issue(ctx, &qtimpb.IssueRequest{Subject: sub, Audience: aud, TtlSeconds: uint32(ttl / time.Second)})
	return r.GetToken(), err
}

func (c *cluster) keyctl(ctx context.Context, cmd string, args ...string) error {
	args = append([]string{cmd, "-tls", filepath.Join(c.dir, "keys"), "-log", filepath.Join(c.dir, "keyctl.jsonl")}, args...)
	b, err := exec.CommandContext(ctx, bin("keyctl"), args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("keyctl %s: %w: %s", cmd, err, bytes.TrimSpace(b))
	}
	return nil
}

// Generate makes and publishes a new key; QTIM's threshold ceremony also
// hands out the shares.
func (c *cluster) Generate(ctx context.Context) (controlplane.KeyInfo, error) {
	pkf := filepath.Join(c.dir, "new.pk")
	var err error
	if c.single {
		err = c.keyctl(ctx, "generate", "-issuer", c.addr, "-publish", "-pk", pkf)
	} else {
		err = c.keyctl(ctx, "deal", "-params", "65", "-t", "3", "-n", "5", "-signers", c.signers, "-issuer", c.addr, "-publish", "-pk", pkf)
	}
	if err != nil {
		return controlplane.KeyInfo{}, err
	}
	pk, err := os.ReadFile(pkf)
	if err != nil {
		return controlplane.KeyInfo{}, err
	}
	for _, k := range c.keys() {
		if bytes.Equal(k.PK, pk) {
			return k, nil
		}
	}
	return controlplane.KeyInfo{}, fmt.Errorf("new key is not in the issuer's key set")
}

func (c *cluster) Activate(ctx context.Context, kid string) error {
	return c.keyctl(ctx, "activate", "-issuer", c.addr, "-kid", kid)
}

// retire cleans up the old key after a repetition.
func (c *cluster) retire(kid string) {
	args := []string{"-issuer", c.addr, "-kid", kid}
	if !c.single {
		args = append(args, "-signers", c.signers)
	}
	lab.Must(c.keyctl(context.Background(), "retire", args...))
}
