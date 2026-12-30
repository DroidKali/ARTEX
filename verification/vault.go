package verification

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	maxEvidenceFileBytes = 64 << 20
	vaultMagic           = "ARTXV1\x00"
)

// Vault stores encrypted evidence files outside PostgreSQL. Each file has its
// own data key, which is persisted sealed by the application master key.
type Vault struct {
	root string
}

func NewVault(root string) (*Vault, error) {
	if root == "" {
		return nil, errors.New("verification vault root is required")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("create verification vault: %w", err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return nil, fmt.Errorf("protect verification vault: %w", err)
	}
	return &Vault{root: root}, nil
}

func NewDataKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate verification data key: %w", err)
	}
	return key, nil
}

func vaultAAD(id string) []byte {
	return []byte("artex.verification.artifact.v1:" + id)
}

func (v *Vault) relativePath(id string) (string, error) {
	if len(id) < 3 || filepath.Base(id) != id {
		return "", errors.New("invalid verification artifact id")
	}
	return filepath.Join(id[:2], id+".bin"), nil
}

// Put encrypts and atomically writes one artifact. It returns the path relative
// to the vault and the plaintext SHA-256.
func (v *Vault) Put(id string, key, plain []byte) (storageKey string, size int64, digest string, err error) {
	if len(key) != 32 {
		return "", 0, "", errors.New("verification artifact key must be 32 bytes")
	}
	if len(plain) > maxEvidenceFileBytes {
		return "", 0, "", fmt.Errorf("verification evidence file exceeds %d bytes", maxEvidenceFileBytes)
	}
	rel, err := v.relativePath(id)
	if err != nil {
		return "", 0, "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", 0, "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", 0, "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", 0, "", err
	}
	ciphertext := aead.Seal(nil, nonce, plain, vaultAAD(id))
	target := filepath.Join(v.root, rel)
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return "", 0, "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".evidence-*")
	if err != nil {
		return "", 0, "", err
	}
	tmpName := tmp.Name()
	remove := true
	defer func() {
		_ = tmp.Close()
		if remove {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return "", 0, "", err
	}
	if _, err := io.WriteString(tmp, vaultMagic); err != nil {
		return "", 0, "", err
	}
	if _, err := tmp.Write(nonce); err != nil {
		return "", 0, "", err
	}
	if _, err := tmp.Write(ciphertext); err != nil {
		return "", 0, "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", 0, "", err
	}
	if err := tmp.Close(); err != nil {
		return "", 0, "", err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return "", 0, "", err
	}
	remove = false
	sum := sha256.Sum256(plain)
	return filepath.ToSlash(rel), int64(len(plain)), hex.EncodeToString(sum[:]), nil
}

// Open decrypts one vault artifact. The expected plaintext digest, when
// present, is checked against the decrypted bytes.
func (v *Vault) Open(id string, key []byte, storageKey, expectedDigest string) ([]byte, error) {
	rel, err := v.relativePath(id)
	if err != nil {
		return nil, err
	}
	if storageKey != "" && storageKey != filepath.ToSlash(rel) {
		return nil, errors.New("verification artifact storage path does not match its id")
	}
	target := filepath.Join(v.root, rel)
	info, err := os.Lstat(target)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxEvidenceFileBytes+1024 {
		return nil, errors.New("verification artifact is not a regular bounded file")
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		return nil, err
	}
	if len(raw) < len(vaultMagic)+12 || string(raw[:len(vaultMagic)]) != vaultMagic {
		return nil, errors.New("verification artifact has an invalid envelope")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := aead.NonceSize()
	nonceStart := len(vaultMagic)
	nonce := raw[nonceStart : nonceStart+nonceSize]
	plain, err := aead.Open(nil, nonce, raw[nonceStart+nonceSize:], vaultAAD(id))
	if err != nil {
		return nil, errors.New("verification artifact authentication failed")
	}
	if expectedDigest != "" {
		sum := sha256.Sum256(plain)
		if hex.EncodeToString(sum[:]) != expectedDigest {
			return nil, errors.New("verification artifact digest does not match metadata")
		}
	}
	return plain, nil
}

func (v *Vault) Remove(id string) error {
	rel, err := v.relativePath(id)
	if err != nil {
		return err
	}
	err = os.Remove(filepath.Join(v.root, rel))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
