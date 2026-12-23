// Package xaes is XAES-256-GCM, https://c2sp.org/XAES-256-GCM: AES-256-GCM
// under a key derived from the main key and the first half of a 24-byte
// nonce, with the second half as the GCM nonce. The derivation is the
// counter KDF of NIST SP 800-108r1 with CMAC-AES256, label "X" and the nonce
// half as context.
package xaes

import (
	"crypto/aes"
	"crypto/cipher"
)

const (
	KeySize   = 32
	NonceSize = 24
	Overhead  = 16
)

type Key struct {
	block cipher.Block
	// CMAC subkey for a message of one whole block
	k1 [aes.BlockSize]byte
}

func New(key [KeySize]byte) *Key {
	block, _ := aes.NewCipher(key[:])
	k := &Key{block: block}
	block.Encrypt(k.k1[:], k.k1[:])
	// doubling in GF(2^128), in constant time
	var msb byte
	for i := len(k.k1) - 1; i >= 0; i-- {
		msb, k.k1[i] = k.k1[i]>>7, k.k1[i]<<1|msb
	}
	k.k1[len(k.k1)-1] ^= msb * 0b10000111
	return k
}

// Derive returns the AES-256-GCM that seals every nonce whose first half is
// context. Its own nonce is the second half.
func (k *Key) Derive(context [NonceSize / 2]byte) cipher.AEAD {
	var derived [KeySize]byte
	for i := range 2 {
		// counter[2] | label | 0x00 | context, as CMAC of one block
		m := derived[i*aes.BlockSize:][:aes.BlockSize]
		m[1], m[2] = byte(i+1), 'X'
		copy(m[4:], context[:])
		for j := range m {
			m[j] ^= k.k1[j]
		}
		k.block.Encrypt(m, m)
	}
	block, _ := aes.NewCipher(derived[:])
	aead, _ := cipher.NewGCM(block)
	return aead
}

func (k *Key) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	return k.Derive([NonceSize / 2]byte(nonce)).Seal(dst, nonce[NonceSize/2:NonceSize], plaintext, additionalData)
}

func (k *Key) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	return k.Derive([NonceSize / 2]byte(nonce)).Open(dst, nonce[NonceSize/2:NonceSize], ciphertext, additionalData)
}
