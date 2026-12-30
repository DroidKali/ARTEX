package db

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerificationSecretWriteRejectsRetiredCrossProcessKey(t *testing.T) {
	prevBox := activeSecretBox.Load()
	prevTrace := trafficTraceKey.Load()
	t.Cleanup(func() {
		activeSecretBox.Store(prevBox)
		trafficTraceKey.Store(prevTrace)
	})

	d := openScratchMigratedDB(t, "verification_key_rotation")
	keyDir := t.TempDir()
	keyA := make([]byte, 32)
	keyB := make([]byte, 32)
	if _, err := rand.Read(keyA); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(keyB); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "secret.key"),
		[]byte(base64.StdEncoding.EncodeToString(keyA)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SECRET_KEY", "")
	if err := d.InitSecrets(keyDir); err != nil {
		t.Fatalf("InitSecrets(keyA): %v", err)
	}
	if _, _, err := d.RotateSecretKey(context.Background(), keyA, keyB, false); err != nil {
		t.Fatalf("RotateSecretKey: %v", err)
	}

	staleBox, err := newSecretBox(keyA)
	if err != nil {
		t.Fatal(err)
	}
	activeSecretBox.Store(staleBox)
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	err = LockVerificationEvidenceForSecretWrite(context.Background(), tx)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("stale key lock error = %v, want published-key mismatch", err)
	}
}
