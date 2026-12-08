package jwe

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
)

// Encrypt builds a compact JWE over plaintext (RFC 7516 section 5.1).
// header.Algorithm and header.Encryption select key management and content encryption.
// For alg=dir, key is the CEK ([]byte). For RSA-OAEP*, key is an *rsa.PublicKey
// (or *rsa.PrivateKey whose public half is used).
func Encrypt(header Header, plaintext []byte, key any) (string, error) {
	if header.Algorithm == "" {
		return "", fmt.Errorf("%w: missing alg", ErrInvalidHeader)
	}
	if header.Encryption == "" {
		return "", fmt.Errorf("%w: missing enc", ErrInvalidHeader)
	}
	cekLen, err := contentKeyLen(header.Encryption)
	if err != nil {
		return "", err
	}

	var cek []byte
	switch header.Algorithm {
	case AlgDir:
		cek, err = octets(key)
		if err != nil {
			return "", err
		}
		if len(cek) != cekLen {
			return "", fmt.Errorf("%w: dir key length %d want %d", ErrInvalidKey, len(cek), cekLen)
		}
	default:
		cek = make([]byte, cekLen)
		if _, err := io.ReadFull(rand.Reader, cek); err != nil {
			return "", fmt.Errorf("jwe: generate CEK: %w", err)
		}
	}

	encKey, err := wrapKey(header.Algorithm, cek, key)
	if err != nil {
		return "", err
	}

	hb, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("jwe: encode header: %w", err)
	}
	rawHeader := encodeBase64URL(hb)
	aad := []byte(rawHeader)

	iv, ciphertext, tag, err := encryptContent(header.Encryption, cek, aad, plaintext)
	if err != nil {
		return "", err
	}

	return rawHeader + "." +
		encodeBase64URL(encKey) + "." +
		encodeBase64URL(iv) + "." +
		encodeBase64URL(ciphertext) + "." +
		encodeBase64URL(tag), nil
}

// Decrypt parses and decrypts a compact JWE (RFC 7516 section 5.2).
// For alg=dir, key is the CEK ([]byte). For RSA-OAEP*, key is an *rsa.PrivateKey.
func Decrypt(token string, key any) (plaintext []byte, header Header, err error) {
	c, err := ParseCompact(token)
	if err != nil {
		return nil, Header{}, err
	}
	cekLen, err := contentKeyLen(c.Header.Encryption)
	if err != nil {
		return nil, Header{}, err
	}
	cek, err := unwrapKey(c.Header.Algorithm, c.EncryptedKey, key, cekLen)
	if err != nil {
		return nil, Header{}, err
	}
	plain, err := decryptContent(c.Header.Encryption, cek, []byte(c.RawHeader), c.IV, c.Ciphertext, c.Tag)
	if err != nil {
		return nil, Header{}, err
	}
	return plain, c.Header, nil
}
