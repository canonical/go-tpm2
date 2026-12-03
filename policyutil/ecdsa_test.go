// Copyright 2025 Canonical Ltd.
// Licensed under the LGPLv3 with static-linking exception.
// See LICENCE file for details.

package policyutil_test

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/sha512"
	"encoding/asn1"
	"io"
	"math/big"
)

// legacyECDSASigner is a crypto.Signer that produces ECDSA signatures with the nonce
// derivation used by crypto/ecdsa up to Go 1.19, which is deterministic for a given
// private key, digest and sequence of bytes from the supplied reader.
//
// Since Go 1.20, crypto/ecdsa derives its nonce differently, and the derivation has
// changed again since then, so the same inputs produce different signatures on
// different versions of Go. Tests that compare against fixed signatures use this
// to get the same signatures with every version of Go.
//
// This must only be used for testing.
type legacyECDSASigner struct {
	key *ecdsa.PrivateKey
}

func newLegacyECDSASigner(key *ecdsa.PrivateKey) crypto.Signer {
	return &legacyECDSASigner{key: key}
}

func (s *legacyECDSASigner) Public() crypto.PublicKey {
	return s.key.Public()
}

func (s *legacyECDSASigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	// Get 256 bits of entropy from rand.
	entropy := make([]byte, 32)
	if _, err := io.ReadFull(rand, entropy); err != nil {
		return nil, err
	}

	// Use an AES-CTR stream, keyed by SHA2-512(D || entropy || digest)[:32], as the
	// source of nonces.
	h := sha512.New()
	h.Write(s.key.D.Bytes())
	h.Write(entropy)
	h.Write(digest)
	block, err := aes.NewCipher(h.Sum(nil)[:32])
	if err != nil {
		return nil, err
	}
	stream := cipher.NewCTR(block, []byte("IV for ECDSA CTR"))

	curve := s.key.Curve
	n := curve.Params().N
	nMinusOne := new(big.Int).Sub(n, big.NewInt(1))

	// Convert the digest to an integer, truncating it to the size of the order.
	orderBytes := (n.BitLen() + 7) / 8
	if len(digest) > orderBytes {
		digest = digest[:orderBytes]
	}
	e := new(big.Int).SetBytes(digest)
	if excess := len(digest)*8 - n.BitLen(); excess > 0 {
		e.Rsh(e, uint(excess))
	}

	// SEC 1, Version 2.0, Section 4.1.3
	for {
		var kInv, r *big.Int
		for {
			// FIPS 186-4, Appendix B.5.1
			b := make([]byte, n.BitLen()/8+8)
			stream.XORKeyStream(b, b)
			k := new(big.Int).SetBytes(b)
			k.Mod(k, nMinusOne)
			k.Add(k, big.NewInt(1))

			kInv = new(big.Int).ModInverse(k, n)

			r, _ = curve.ScalarBaseMult(k.Bytes())
			r.Mod(r, n)
			if r.Sign() != 0 {
				break
			}
		}

		sig := new(big.Int).Mul(s.key.D, r)
		sig.Add(sig, e)
		sig.Mul(sig, kInv)
		sig.Mod(sig, n)
		if sig.Sign() != 0 {
			return asn1.Marshal(struct{ R, S *big.Int }{r, sig})
		}
	}
}
