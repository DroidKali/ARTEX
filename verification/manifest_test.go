package verification

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testKeyAndCertificate(t *testing.T) (privatePEM, certPEM, authorized []byte) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	privatePEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "verification fixture"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	sshPub, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	authorized = ssh.MarshalAuthorizedKey(sshPub)
	return privatePEM, certPEM, authorized
}

func TestPrivateKeyCertificateCheckNeverReturnsKeyMaterial(t *testing.T) {
	t.Parallel()
	priv, cert, _ := testKeyAndCertificate(t)
	ev := map[string]loadedEvidence{
		"key":  {entry: ImportEvidence{Key: "key", File: "key.pem"}, plain: priv},
		"cert": {entry: ImportEvidence{Key: "cert", File: "cert.pem"}, plain: cert},
	}
	got := evaluateCheck(ImportCheck{
		Type:   "private_key_matches_certificate",
		Inputs: map[string]string{"private_key": "key", "certificate": "cert"},
	}, ev)
	if got.Status != "passed" {
		t.Fatalf("check = %+v", got)
	}
	if strings.Contains(got.Summary, string(priv)) || strings.Contains(got.Summary, "PRIVATE KEY") {
		t.Fatal("summary leaked private key material")
	}
}

func TestPrivateKeyAuthorizedKeyCheck(t *testing.T) {
	t.Parallel()
	priv, _, authorized := testKeyAndCertificate(t)
	ev := map[string]loadedEvidence{
		"key":  {entry: ImportEvidence{Key: "key", File: "key.pem"}, plain: priv},
		"auth": {entry: ImportEvidence{Key: "auth", File: "authorized_keys"}, plain: authorized},
	}
	got := evaluateCheck(ImportCheck{
		Type:   "private_key_matches_authorized_key",
		Inputs: map[string]string{"private_key": "key", "authorized_key": "auth"},
	}, ev)
	if got.Status != "passed" {
		t.Fatalf("check = %+v", got)
	}
}

func TestPackageRejectsPathTraversal(t *testing.T) {
	t.Parallel()
	pkg := ImportPackage{
		FormatVersion: PackageFormatVersion, TaskID: 1, FindingID: 1,
		Claims: []ImportClaim{{Key: "c", Kind: ClaimDefectExists, Statement: "x"}},
		Evidence: []ImportEvidence{{
			Key: "e", Kind: EvidenceFile, ProofBasis: BasisStaticAnalysis,
			Description: "x", File: "../secret", MediaType: "text/plain", Sensitivity: SensitivityNormal,
		}},
	}
	if err := validatePackageShape(&pkg); err == nil {
		t.Fatal("path traversal was accepted")
	}
}

func TestPackageRejectsIntermediateDirectorySymlink(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "proof.txt"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linked")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	manifest, err := json.Marshal(ImportPackage{
		FormatVersion: PackageFormatVersion, TaskID: 1, FindingID: 1,
		Claims: []ImportClaim{{Key: "claim", Kind: ClaimDefectExists, Statement: "proof"}},
		Evidence: []ImportEvidence{{
			Key: "evidence", Kind: EvidenceFile, ProofBasis: BasisStaticAnalysis,
			Description: "proof", File: "linked/proof.txt",
			MediaType: "text/plain", Sensitivity: SensitivityNormal,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	pkg, err := LoadPackage(dir)
	if err != nil {
		t.Fatalf("LoadPackage(shape) = %v", err)
	}
	if _, err := loadPackage(dir, pkg); err == nil {
		t.Fatal("evidence file behind an intermediate directory symlink was accepted")
	}
}

func TestPackageRejectsSymlinkedManifest(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(outside, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "manifest.json")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := LoadPackage(dir); err == nil {
		t.Fatal("symlinked manifest.json was accepted")
	}
}
