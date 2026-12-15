package controlplane

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"sync"
)

// Key statuses of Section 5.
const (
	StatusPublished = "published"
	StatusActive    = "active"
	StatusRetiring  = "retiring"
	StatusRevoked   = "revoked"
)

// KeyInfo is one issuer key of the key set.
type KeyInfo struct {
	Kid    string
	Alg    string
	PK     []byte
	Status string
}

// Rotator makes the issuer change its signing key (R2).
type Rotator interface {
	// Generate creates a new issuer key that is not yet used for signing.
	Generate(ctx context.Context) (KeyInfo, error)
	// Activate makes the issuer sign with kid from now on.
	Activate(ctx context.Context, kid string) error
}

// Keys is the key-set document: QTIM's {"keys":[{kid,alg,pk}]} plus a
// status per key.
type Keys struct {
	mu      sync.Mutex
	keys    []KeyInfo
	doc     []byte
	version uint64
	notify  chan struct{}
}

func NewKeys() *Keys {
	k := &Keys{notify: make(chan struct{})}
	k.rebuild()
	return k
}

// Put adds a key or replaces the one with the same kid.
func (k *Keys) Put(ki KeyInfo) { k.Update(func(ks []KeyInfo) []KeyInfo { return put(ks, ki) }) }

func put(ks []KeyInfo, ki KeyInfo) []KeyInfo {
	for i := range ks {
		if ks[i].Kid == ki.Kid {
			ks[i] = ki
			return ks
		}
	}
	return append(ks, ki)
}

// Update applies f to the key list as one new version of the document.
func (k *Keys) Update(f func([]KeyInfo) []KeyInfo) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.keys = f(k.keys)
	k.rebuild()
	close(k.notify)
	k.notify = make(chan struct{})
}

func (k *Keys) rebuild() {
	type entry struct {
		Kid    string `json:"kid"`
		Alg    string `json:"alg"`
		PK     string `json:"pk"`
		Status string `json:"status"`
	}
	d := struct {
		Keys []entry `json:"keys"`
	}{Keys: []entry{}}
	for _, ki := range k.keys {
		d.Keys = append(d.Keys, entry{ki.Kid, ki.Alg, base64.RawURLEncoding.EncodeToString(ki.PK), ki.Status})
	}
	k.doc, _ = json.Marshal(d) // strings only: cannot fail
	k.version++
}

// Doc returns the current document and its version.
func (k *Keys) Doc() ([]byte, uint64) {
	d, v, _ := k.state()
	return d, v
}

func (k *Keys) state() ([]byte, uint64, <-chan struct{}) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.doc, k.version, k.notify
}
