// Package pki makes the TLS 1.3 configurations of the experiments: hybrid
// (X25519MLKEM768 with ML-DSA-65 certificates, as in QSAM) or classical
// (X25519 with ECDSA P-256).
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"time"
)

const ServerName = "qsrm.test"

// PKI is one root with one server certificate for ServerName.
type PKI struct {
	group tls.CurveID
	cert  tls.Certificate
	roots *x509.CertPool
}

func New(classical bool) (*PKI, error) {
	p := &PKI{group: tls.X25519MLKEM768, roots: x509.NewCertPool()}
	newKey := func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA65()) }
	if classical {
		p.group = tls.X25519
		newKey = func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }
	}
	caKey, err := newKey()
	if err != nil {
		return nil, err
	}
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "qsrm-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: ServerName}, DNSNames: []string{ServerName},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, key.Public(), caKey)
	if err != nil {
		return nil, err
	}
	p.roots.AddCert(caCert)
	p.cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return p, nil
}

func (p *PKI) base() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{p.group}}
}

func (p *PKI) Server() *tls.Config {
	c := p.base()
	c.Certificates = []tls.Certificate{p.cert}
	return c
}

func (p *PKI) Client() *tls.Config {
	c := p.base()
	c.RootCAs, c.ServerName = p.roots, ServerName
	return c
}

// WritePEM writes the server certificate and key for a separate process.
func (p *PKI) WritePEM(certFile, keyFile string) error {
	kb, err := x509.MarshalPKCS8PrivateKey(p.cert.PrivateKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.cert.Certificate[0]}), 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600)
}
