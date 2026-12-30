package verification

import (
	"bytes"
	"os"
	"testing"
)

func TestVaultRoundTripAndTamperRejection(t *testing.T) {
	t.Parallel()
	vault, err := NewVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewDataKey()
	if err != nil {
		t.Fatal(err)
	}
	const id = "11111111-1111-4111-8111-111111111111"
	plain := []byte("proof material: positive control created a harmless marker")
	storage, size, digest, err := vault.Put(id, key, plain)
	if err != nil {
		t.Fatal(err)
	}
	if size != int64(len(plain)) {
		t.Fatalf("size = %d", size)
	}
	got, err := vault.Open(id, key, storage, digest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("round trip changed evidence")
	}
	other, _ := NewDataKey()
	if _, err := vault.Open(id, other, storage, digest); err == nil {
		t.Fatal("wrong key opened the artifact")
	}
	path := vault.root + "/" + storage
	raw, _ := os.ReadFile(path)
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Open(id, key, storage, digest); err == nil {
		t.Fatal("tampered artifact opened")
	}
}

func TestVaultRejectsEscapingStorageKey(t *testing.T) {
	t.Parallel()
	vault, err := NewVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := NewDataKey()
	if _, err := vault.Open("../../etc/passwd", key, "", ""); err == nil {
		t.Fatal("unsafe artifact id was accepted")
	}
}
