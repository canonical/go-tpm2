// Copyright 2025 Canonical Ltd.
// Licensed under the LGPLv3 with static-linking exception.
// See LICENCE file for details.

//go:build !go1.20

package policyutil_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"

	. "gopkg.in/check.v1"
)

type legacyECDSASignerSuite struct{}

var _ = Suite(&legacyECDSASignerSuite{})

// testSign checks that legacyECDSASigner produces the same signature as crypto/ecdsa,
// which up to Go 1.19 uses the nonce derivation that legacyECDSASigner reimplements.
func (s *legacyECDSASignerSuite) testSign(c *C, curve elliptic.Curve, digest []byte) {
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	c.Assert(err, IsNil)

	// crypto/ecdsa may read an extra byte before the entropy, so the reader is longer than
	// the 32 bytes of entropy. The bytes are all zero, so the signature is the same
	// whether or not that happens.
	expected, err := key.Sign(bytes.NewReader(make([]byte, 33)), digest, crypto.SHA256)
	c.Assert(err, IsNil)

	sig, err := newLegacyECDSASigner(key).Sign(bytes.NewReader(make([]byte, 33)), digest, crypto.SHA256)
	c.Assert(err, IsNil)
	c.Check(sig, DeepEquals, expected)
}

func (s *legacyECDSASignerSuite) TestSignP256(c *C) {
	digest := sha256.Sum256([]byte("foo"))
	s.testSign(c, elliptic.P256(), digest[:])
}

func (s *legacyECDSASignerSuite) TestSignP256TruncatedDigest(c *C) {
	digest := sha512.Sum512([]byte("foo"))
	s.testSign(c, elliptic.P256(), digest[:])
}

func (s *legacyECDSASignerSuite) TestSignP384(c *C) {
	digest := sha512.Sum512([]byte("foo"))
	s.testSign(c, elliptic.P384(), digest[:])
}

func (s *legacyECDSASignerSuite) TestSignP521(c *C) {
	digest := sha512.Sum512([]byte("foo"))
	s.testSign(c, elliptic.P521(), digest[:])
}
