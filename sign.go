package main

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
)

// publicKey decodes a base64-standard X.509 SubjectPublicKeyInfo DER
// P-256 key, as CryptoKit's derRepresentation and Go's
// x509.MarshalPKIXPublicKey produce it.
func publicKey(b64 string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("bad key encoding: %w", err)
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("bad public key: %w", err)
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok || ec.Curve.Params().Name != "P-256" {
		return nil, errors.New("not a P-256 key")
	}
	return ec, nil
}

// verify checks the X-Gorex-Sig header: a base64-standard ASN.1 DER ECDSA
// signature over the raw request body (Go ecdsa.SignASN1, CryptoKit
// derRepresentation).
func verify(pub *ecdsa.PublicKey, sigB64 string, body []byte) error {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return errors.New("bad signature encoding")
	}
	h := sha256.Sum256(body)
	if !ecdsa.VerifyASN1(pub, h[:], sig) {
		return errors.New("bad signature")
	}
	return nil
}
