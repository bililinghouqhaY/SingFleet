package service

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"singfleet/server/internal/db"
)

const (
	vaultKeySetting    = "_vault_key"
	vaultVersionPrefix = "v1:"
)

func loadVaultKey(ctx context.Context, q db.Querier, purpose string) ([]byte, error) {
	var raw string
	if err := q.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key=?", vaultKeySetting).Scan(&raw); err != nil {
		return nil, fmt.Errorf("load vault key: %w", err)
	}
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("missing vault encryption key")
	}
	sum := sha256.Sum256([]byte("singfleet-vault-v1:" + purpose + ":" + raw))
	return sum[:], nil
}

// EncryptVaultSecret encrypts a sensitive secret at rest with AES-256-GCM
// bound to a specific domain-separation purpose via AAD.
func EncryptVaultSecret(ctx context.Context, q db.Querier, purpose, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	key, err := loadVaultKey(ctx, q, purpose)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plaintext), []byte("singfleet-vault-v1:"+purpose))
	return vaultVersionPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// DecryptVaultSecret decrypts a versioned AES-256-GCM vault ciphertext.
func DecryptVaultSecret(ctx context.Context, q db.Querier, purpose, encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if !strings.HasPrefix(encoded, vaultVersionPrefix) {
		return "", errors.New("unsupported vault ciphertext version")
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(encoded, vaultVersionPrefix))
	if err != nil {
		return "", fmt.Errorf("decode vault ciphertext: %w", err)
	}
	key, err := loadVaultKey(ctx, q, purpose)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < aead.NonceSize()+aead.Overhead() {
		return "", errors.New("truncated vault ciphertext")
	}
	nonce, ct := raw[:aead.NonceSize()], raw[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ct, []byte("singfleet-vault-v1:"+purpose))
	if err != nil {
		return "", fmt.Errorf("decrypt vault secret (%s): %w", purpose, err)
	}
	return string(plain), nil
}
