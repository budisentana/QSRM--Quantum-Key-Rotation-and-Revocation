// Command qsrm-cp runs a QSRM control plane: Revocation and KeySet on
// -listen, Admin on -admin (keep that one private to the operator). On
// start it prints the epoch-signing public key as one JSON line.
package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/budisentana/qsrm/controlplane"
	"github.com/budisentana/qsrm/epoch"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:7100", "address of the Revocation and KeySet services")
	admin := flag.String("admin", "127.0.0.1:7101", "address of the Admin service")
	cert := flag.String("cert", "", "TLS certificate (PEM)")
	key := flag.String("key", "", "TLS private key (PEM)")
	plain := flag.Bool("insecure", false, "plaintext gRPC (debugging only)")
	seed := flag.String("seed", "", "file with the 32-byte signing seed in hex; created if missing; empty: a fresh key")
	alg := flag.String("alg", epoch.AlgMLDSA65, "epoch signature: ML-DSA-65, ML-DSA-44 or Ed25519")
	kid := flag.String("kid", "cp-1", "signer_kid")
	var cfg controlplane.Config
	flag.IntVar(&cfg.BMax, "b-max", controlplane.DefaultBMax, "entries per epoch")
	flag.DurationVar(&cfg.TBatch, "t-batch", controlplane.DefaultTBatch, "close an epoch this long after its first entry")
	flag.DurationVar(&cfg.THB, "t-hb", controlplane.DefaultTHB, "heartbeat interval")
	flag.IntVar(&cfg.Retain, "retain", controlplane.DefaultRetain, "epochs kept for Range and Subscribe (G_max)")
	flag.StringVar(&cfg.StorePath, "store", "", "epoch log; empty: memory only, services reject the chain after a restart")
	flag.BoolVar(&cfg.Sync, "fsync", false, "fsync every record")
	flag.Parse()

	var err error
	if cfg.Signer, err = epoch.NewSigner(*alg, *kid, readSeed(*seed)); err != nil {
		log.Fatal(err)
	}
	cp, err := controlplane.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	var opts []grpc.ServerOption
	if *plain {
		log.Print("WARNING: plaintext gRPC (-insecure)")
	} else {
		c, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			log.Fatal(err)
		}
		opts = append(opts, grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{c},
			MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})))
	}
	pub, adm := grpc.NewServer(opts...), grpc.NewServer(opts...)
	cp.Register(pub)
	cp.RegisterAdmin(adm)
	serve := func(gs *grpc.Server, addr string) {
		lis, err := net.Listen("tcp", addr)
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			if err := gs.Serve(lis); err != nil {
				log.Fatal(err)
			}
		}()
	}
	serve(pub, *listen)
	serve(adm, *admin)
	pk := cfg.Signer.Public()
	json.NewEncoder(os.Stdout).Encode(map[string]string{"kid": *kid, "alg": pk.Alg, "pk": base64.RawURLEncoding.EncodeToString(pk.Bytes)})
	log.Printf("control plane on %s, admin on %s, next epoch %d", *listen, *admin, cp.Latest()+1)

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	cp.Close()
	pub.Stop()
	adm.Stop()
}

func readSeed(path string) []byte {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		s := newSeed()
		if err := os.WriteFile(path, []byte(hex.EncodeToString(s)+"\n"), 0o600); err != nil {
			log.Fatal(err)
		}
		return s
	}
	if err != nil {
		log.Fatal(err)
	}
	s, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		log.Fatalf("%s: %v", path, err)
	}
	return s
}
