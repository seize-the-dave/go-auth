package jwe

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
)

// Content encryption algorithms (RFC 7518 section 5.3).
const (
	EncA128GCM = "A128GCM"
	EncA192GCM = "A192GCM"
	EncA256GCM = "A256GCM"
)

type contentEnc struct {
	name   string
	keyLen int
}

var contentAlgs = map[string]contentEnc{
	EncA128GCM: {name: EncA128GCM, keyLen: 16},
	EncA192GCM: {name: EncA192GCM, keyLen: 24},
	EncA256GCM: {name: EncA256GCM, keyLen: 32},
}

func contentKeyLen(enc string) (int, error) {
	c, ok := contentAlgs[enc]
	if !ok {
		return 0, fmt.Errorf("%w: enc %q", ErrAlgorithm, enc)
	}
	return c.keyLen, nil
}

func encryptContent(enc string, cek, aad, plaintext []byte) (iv, ciphertext, tag []byte, err error) {
	if _, err := contentKeyLen(enc); err != nil {
		return nil, nil, nil, err
	}
	if len(cek) != contentAlgs[enc].keyLen {
		return nil, nil, nil, fmt.Errorf("%w: CEK length %d for %s", ErrInvalidKey, len(cek), enc)
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("jwe: aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("jwe: gcm: %w", err)
	}
	iv = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, nil, nil, fmt.Errorf("jwe: iv: %w", err)
	}
	sealed := gcm.Seal(nil, iv, plaintext, aad)
	tagSize := gcm.Overhead()
	if len(sealed) < tagSize {
		return nil, nil, nil, fmt.Errorf("%w: sealed too short", ErrDecrypt)
	}
	ciphertext = sealed[:len(sealed)-tagSize]
	tag = sealed[len(sealed)-tagSize:]
	return iv, ciphertext, tag, nil
}

func decryptContent(enc string, cek, aad, iv, ciphertext, tag []byte) ([]byte, error) {
	if _, err := contentKeyLen(enc); err != nil {
		return nil, err
	}
	if len(cek) != contentAlgs[enc].keyLen {
		return nil, fmt.Errorf("%w: CEK length %d for %s", ErrInvalidKey, len(cek), enc)
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, fmt.Errorf("jwe: aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("jwe: gcm: %w", err)
	}
	if len(iv) != gcm.NonceSize() {
		return nil, fmt.Errorf("%w: iv length %d", ErrDecrypt, len(iv))
	}
	sealed := append(append([]byte{}, ciphertext...), tag...)
	plain, err := gcm.Open(nil, iv, sealed, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}
