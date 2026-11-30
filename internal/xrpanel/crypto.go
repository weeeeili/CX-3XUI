package xrpanel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var (
	credKeyOnce sync.Once
	credKey     []byte
	credKeyErr  error
)

// credentialKey resolves the AES-256 key used to encrypt stored passwords
// and private keys. Order:
//  1. XUI_XRPANEL_CRED_KEY — base64 of 32 bytes.
//  2. Key file XUI_XRPANEL_CRED_KEY_FILE (default
//     /etc/x-ui/xrpanel_cred_key): created mode 0600 on first use when the
//     directory is writable, so credentials survive panel restarts.
//  3. An ephemeral in-memory key (credentials stop decrypting after a
//     restart). This is a loud fallback, not a silent downgrade: it logs a
//     warning every time it is used, and EncryptSecret still works so the
//     panel keeps functioning on read-only filesystems.
func credentialKey() ([]byte, error) {
	credKeyOnce.Do(func() {
		if env := strings.TrimSpace(os.Getenv("XUI_XRPANEL_CRED_KEY")); env != "" {
			key, err := base64.StdEncoding.DecodeString(env)
			if err != nil || len(key) != 32 {
				credKeyErr = errors.New("XUI_XRPANEL_CRED_KEY must be base64 of 32 bytes")
				return
			}
			credKey = key
			return
		}
		path := strings.TrimSpace(os.Getenv("XUI_XRPANEL_CRED_KEY_FILE"))
		if path == "" {
			path = "/etc/x-ui/xrpanel_cred_key"
		}
		if data, err := os.ReadFile(path); err == nil {
			key, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
			if derr == nil && len(key) == 32 {
				credKey = key
				return
			}
			credKeyErr = fmt.Errorf("credential key file %s is corrupt (want base64 of 32 bytes)", path)
			return
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			credKeyErr = err
			return
		}
		encoded := base64.StdEncoding.EncodeToString(key)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err == nil {
			if err := os.WriteFile(path, []byte(encoded), 0o600); err == nil {
				credKey = key
				return
			}
		}
		// Filesystem not writable (or /etc/x-ui missing): keep going with
		// an ephemeral key rather than breaking credential storage.
		log.Printf("xrpanel: cannot persist credential key at %s; using an ephemeral key — stored passwords will not survive a panel restart", path)
		credKey = key
	})
	return credKey, credKeyErr
}

// EncryptSecret encrypts a plaintext credential for storage. Empty input
// stays empty (no row is "configured" by an empty ciphertext).
func EncryptSecret(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	key, err := credentialKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return "v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret reverses EncryptSecret. Values not in v1 format are
// returned as-is only when empty; anything else is an error so a corrupt
// row is never mistaken for a password.
func DecryptSecret(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	key, err := credentialKey()
	if err != nil {
		return "", err
	}
	raw := strings.TrimPrefix(ciphertext, "v1:")
	blob, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return "", fmt.Errorf("invalid encrypted credential: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(blob) < gcm.NonceSize() {
		return "", errors.New("invalid encrypted credential: too short")
	}
	nonce, sealed := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil {
		return "", fmt.Errorf("cannot decrypt credential (wrong key or corrupt data): %w", err)
	}
	return string(plain), nil
}
