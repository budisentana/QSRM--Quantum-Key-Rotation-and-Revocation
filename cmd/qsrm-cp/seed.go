package main

import (
	"crypto/rand"
	"log"

	"github.com/budisentana/qsrm/epoch"
)

func newSeed() []byte {
	s := make([]byte, epoch.SeedSize)
	if _, err := rand.Read(s); err != nil {
		log.Fatal(err)
	}
	return s
}
