package db

import (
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
