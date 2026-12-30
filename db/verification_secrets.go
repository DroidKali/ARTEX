package db

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
)

// SealVerificationDataKey wraps a per-artifact data key with the active
// ARTEX secret key. The returned value is safe to persist in
// verification_evidence.data_key and is picked up by normal secret rotation.
func SealVerificationDataKey(key []byte) (string, error) {
	if len(key) != 32 {
		return "", fmt.Errorf("verification data key must be 32 bytes")
	}
	return sealSecret(colVerificationDataKey, base64.RawStdEncoding.EncodeToString(key))
}

// OpenVerificationDataKey unwraps a verification artifact data key.
func OpenVerificationDataKey(sealed string) ([]byte, error) {
	plain, err := openSecret(colVerificationDataKey, sealed)
	if err != nil {
		return nil, err
	}
	key, err := base64.RawStdEncoding.DecodeString(plain)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("verification data key is malformed")
	}
	return key, nil
}

// HoldSecretKeyForWrite keeps an in-process rotation from publishing a new
// active key until the caller commits a value it has sealed. Call the returned
// function after the transaction commits or rolls back.
func HoldSecretKeyForWrite() func() {
	secretKeyMu.RLock()
	return secretKeyMu.RUnlock
}

// LockVerificationEvidenceForSecretWrite serializes verification evidence
// imports with rotations in every process. The transaction-scoped table lock
// closes the cross-process race, and the published-key fingerprint rejects a
// long-lived process that still holds the retired key.
func LockVerificationEvidenceForSecretWrite(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `LOCK TABLE verification_evidence IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return fmt.Errorf("lock verification_evidence: %w", err)
	}
	box := activeSecretBox.Load()
	if box == nil {
		return fmt.Errorf("verification secret key is not initialized")
	}
	return checkSecretKeyFingerprint(ctx, tx, box, true)
}
