package main

import (
	"crypto/ecdsa"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
)

func config() *tls.Config {
	// tls.VersionTLS10 in a comment is ignored
	return &tls.Config{
		MinVersion:       tls.VersionTLS10,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}

func pq() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
}

var _ = ecdsa.Sign
var _ = rsa.GenerateKey
var _ = sha1.Sum
var _ = mlkem.GenerateKey768
