package verification

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	PackageFormatVersion = 1
	maxPackageClaims     = 500
	maxPackageEvidence   = 500
	maxPackageChecks     = 1000
)

type ImportPackage struct {
	FormatVersion int              `json:"format_version"`
	TaskID        int64            `json:"task_id"`
	FindingID     int64            `json:"finding_id"`
	Claims        []ImportClaim    `json:"claims"`
	Evidence      []ImportEvidence `json:"evidence"`
	Links         []ImportLink     `json:"links"`
	Checks        []ImportCheck    `json:"checks"`
}

type ImportClaim struct {
	Key        string    `json:"key"`
	Kind       ClaimKind `json:"kind"`
	Statement  string    `json:"statement"`
	Conditions string    `json:"conditions,omitempty"`
}

type ImportEvidence struct {
	Key          string       `json:"key"`
	Kind         EvidenceKind `json:"kind"`
	ProofBasis   ProofBasis   `json:"proof_basis"`
	Description  string       `json:"description"`
	File         string       `json:"file"`
	MediaType    string       `json:"media_type"`
	OriginalName string       `json:"original_name,omitempty"`
	Sensitivity  Sensitivity  `json:"sensitivity"`
}

type ImportLink struct {
	Claim    string       `json:"claim"`
	Evidence string       `json:"evidence"`
	Role     EvidenceRole `json:"role"`
}

type ImportCheck struct {
	Type   string            `json:"type"`
	Inputs map[string]string `json:"inputs"`
}

type loadedEvidence struct {
	entry ImportEvidence
	plain []byte
	sha   string
}

type importPlan struct {
	manifest ImportPackage
	evidence map[string]loadedEvidence
}

func LoadPackage(dir string) (*ImportPackage, error) {
	manifestPath := filepath.Join(dir, "manifest.json")
	info, err := os.Lstat(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("read manifest.json: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("manifest.json must be a regular non-symlink file")
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("read manifest.json: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p ImportPackage
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("decode manifest.json: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("manifest.json contains trailing data")
	}
	if err := validatePackageShape(&p); err != nil {
		return nil, err
	}
	return &p, nil
}

func validatePackageShape(p *ImportPackage) error {
	if p.FormatVersion != PackageFormatVersion {
		return fmt.Errorf("unsupported manifest format_version %d", p.FormatVersion)
	}
	if p.TaskID <= 0 || p.FindingID <= 0 {
		return errors.New("task_id and finding_id must be positive")
	}
	if len(p.Claims) == 0 {
		return errors.New("manifest must contain at least one claim")
	}
	if len(p.Claims) > maxPackageClaims || len(p.Evidence) > maxPackageEvidence || len(p.Checks) > maxPackageChecks {
		return errors.New("manifest exceeds package limits")
	}
	claims := make(map[string]bool, len(p.Claims))
	for _, c := range p.Claims {
		if err := validateKey("claim", c.Key); err != nil {
			return err
		}
		if claims[c.Key] {
			return fmt.Errorf("duplicate claim key %q", c.Key)
		}
		claims[c.Key] = true
		if err := ValidateClaim(c.Kind, c.Statement, c.Conditions); err != nil {
			return err
		}
	}
	evidence := make(map[string]bool, len(p.Evidence))
	for _, e := range p.Evidence {
		if err := validateKey("evidence", e.Key); err != nil {
			return err
		}
		if evidence[e.Key] {
			return fmt.Errorf("duplicate evidence key %q", e.Key)
		}
		evidence[e.Key] = true
		if !e.Kind.Valid() {
			return fmt.Errorf("evidence %q has invalid kind %q", e.Key, e.Kind)
		}
		if !e.ProofBasis.ValidEvidence() {
			return fmt.Errorf("evidence %q has invalid proof_basis %q", e.Key, e.ProofBasis)
		}
		if !e.Sensitivity.Valid() {
			return fmt.Errorf("evidence %q has invalid sensitivity %q", e.Key, e.Sensitivity)
		}
		if err := validateText("evidence description", e.Description, 4000); err != nil {
			return fmt.Errorf("evidence %q: %w", e.Key, err)
		}
		if err := validateText("evidence media_type", e.MediaType, 200); err != nil {
			return fmt.Errorf("evidence %q: %w", e.Key, err)
		}
		if _, err := safePackagePath(e.File); err != nil {
			return fmt.Errorf("evidence %q: %w", e.Key, err)
		}
	}
	seenLinks := make(map[string]bool, len(p.Links))
	for _, l := range p.Links {
		if !claims[l.Claim] || !evidence[l.Evidence] {
			return fmt.Errorf("link references unknown claim or evidence %q/%q", l.Claim, l.Evidence)
		}
		if !l.Role.Valid() {
			return fmt.Errorf("link has invalid role %q", l.Role)
		}
		key := l.Claim + "\x00" + l.Evidence + "\x00" + string(l.Role)
		if seenLinks[key] {
			return fmt.Errorf("duplicate link %q -> %q (%s)", l.Claim, l.Evidence, l.Role)
		}
		seenLinks[key] = true
	}
	for _, c := range p.Checks {
		if !supportedCheck(c.Type) {
			return fmt.Errorf("unsupported verification check %q", c.Type)
		}
		for _, key := range c.Inputs {
			if !evidence[key] {
				return fmt.Errorf("check %q references unknown evidence %q", c.Type, key)
			}
		}
	}
	return nil
}

func validateKey(kind, key string) error {
	key = strings.TrimSpace(key)
	if key == "" || len(key) > 120 {
		return fmt.Errorf("%s key must be 1-120 characters", kind)
	}
	for _, r := range key {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return fmt.Errorf("%s key %q contains unsupported characters", kind, key)
	}
	return nil
}

func safePackagePath(name string) (string, error) {
	if strings.TrimSpace(name) == "" || filepath.IsAbs(name) {
		return "", errors.New("evidence file must be a relative path")
	}
	clean := filepath.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("evidence file escapes the package")
	}
	return clean, nil
}

func loadPackage(dir string, p *ImportPackage) (*importPlan, error) {
	plan := &importPlan{manifest: *p, evidence: make(map[string]loadedEvidence, len(p.Evidence))}
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve evidence package root: %w", err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("resolve evidence package root: %w", err)
	}
	for _, e := range p.Evidence {
		rel, err := safePackagePath(e.File)
		if err != nil {
			return nil, fmt.Errorf("evidence %q: %w", e.Key, err)
		}
		parts := strings.Split(rel, string(filepath.Separator))
		pathPart := root
		var info os.FileInfo
		for i, part := range parts {
			pathPart = filepath.Join(pathPart, part)
			info, err = os.Lstat(pathPart)
			if err != nil {
				return nil, fmt.Errorf("evidence %q: %w", e.Key, err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("evidence %q path contains symlink %q", e.Key, strings.Join(parts[:i+1], "/"))
			}
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("evidence %q must be a regular non-symlink file", e.Key)
		}
		if info.Size() > maxEvidenceFileBytes {
			return nil, fmt.Errorf("evidence %q exceeds %d bytes", e.Key, maxEvidenceFileBytes)
		}
		plain, err := os.ReadFile(pathPart)
		if err != nil {
			return nil, fmt.Errorf("read evidence %q: %w", e.Key, err)
		}
		sum := sha256.Sum256(plain)
		plan.evidence[e.Key] = loadedEvidence{entry: e, plain: plain, sha: hex.EncodeToString(sum[:])}
	}
	return plan, nil
}

func supportedCheck(name string) bool {
	switch name {
	case "private_key_matches_certificate", "private_key_matches_authorized_key":
		return true
	default:
		return false
	}
}

type checkResult struct {
	Validator string
	InputKeys []string
	Status    string
	Summary   string
}

func evaluateCheck(check ImportCheck, evidence map[string]loadedEvidence) checkResult {
	out := checkResult{Validator: check.Type, InputKeys: mapKeys(check.Inputs), Status: "failed"}
	switch check.Type {
	case "private_key_matches_certificate":
		key, cert, ok := checkInputPair(check, evidence, "private_key", "certificate")
		if !ok {
			out.Summary = "required private key or certificate input is missing"
			return out
		}
		certKey, certFP, err := certificateKeyFingerprint(cert)
		if err != nil {
			out.Summary = "certificate could not be parsed"
			return out
		}
		keyFP, err := privateKeyFingerprint(key)
		if err != nil {
			out.Summary = "private key could not be parsed"
			return out
		}
		if bytes.Equal(certKey, keyFP.pkix) {
			out.Status = "passed"
			out.Summary = "private key matches certificate " + certFP
		} else {
			out.Summary = "private key does not match certificate " + certFP
		}
	case "private_key_matches_authorized_key":
		key, authorized, ok := checkInputPair(check, evidence, "private_key", "authorized_key")
		if !ok {
			out.Summary = "required private key or authorized key input is missing"
			return out
		}
		derived, err := privateKeyFingerprint(key)
		if err != nil {
			out.Summary = "private key could not be parsed"
			return out
		}
		matched := false
		for len(bytes.TrimSpace(authorized)) > 0 {
			pub, _, _, rest, err := ssh.ParseAuthorizedKey(authorized)
			if err != nil {
				break
			}
			if bytes.Equal(derived.ssh, pub.Marshal()) {
				matched = true
				break
			}
			authorized = rest
		}
		if matched {
			out.Status = "passed"
			out.Summary = "private key matches authorized key " + derived.friendly
		} else {
			out.Summary = "private key does not match any authorized key"
		}
	}
	return out
}

func mapKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	// The caller sorts check inputs again before persisting.
	return out
}

func checkInputPair(check ImportCheck, evidence map[string]loadedEvidence, left, right string) ([]byte, []byte, bool) {
	lk, ok := check.Inputs[left]
	if !ok {
		return nil, nil, false
	}
	rk, ok := check.Inputs[right]
	if !ok {
		return nil, nil, false
	}
	l, lok := evidence[lk]
	r, rok := evidence[rk]
	if !lok || !rok {
		return nil, nil, false
	}
	return l.plain, r.plain, true
}

type keyFingerprint struct {
	pkix     []byte
	ssh      []byte
	friendly string
}

func privateKeyFingerprint(raw []byte) (keyFingerprint, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return keyFingerprint{}, errors.New("private key is not PEM")
	}
	var key any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	if err != nil {
		return keyFingerprint{}, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return keyFingerprint{}, errors.New("private key does not implement crypto.Signer")
	}
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return keyFingerprint{}, err
	}
	sshPub, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		return keyFingerprint{}, err
	}
	return keyFingerprint{
		pkix:     der,
		ssh:      sshPub.Marshal(),
		friendly: ssh.FingerprintSHA256(sshPub),
	}, nil
}

func certificateKeyFingerprint(raw []byte) ([]byte, string, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, "", errors.New("certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return cert.RawSubjectPublicKeyInfo, "certificate SHA256:" + hex.EncodeToString(sum[:]), nil
}
