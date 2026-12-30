package verification

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

type SnapshotClaim struct {
	ID         string         `json:"id"`
	LineageID  string         `json:"lineage_id"`
	Version    int            `json:"version"`
	Kind       ClaimKind      `json:"kind"`
	Statement  string         `json:"statement"`
	Conditions string         `json:"conditions,omitempty"`
	Evidence   []EvidenceLink `json:"evidence"`
}

type SnapshotEvidence struct {
	ID           string       `json:"id"`
	SourceKey    string       `json:"source_key"`
	Kind         EvidenceKind `json:"kind"`
	ProofBasis   ProofBasis   `json:"proof_basis"`
	Description  string       `json:"description"`
	MediaType    string       `json:"media_type"`
	OriginalName string       `json:"original_name"`
	SizeBytes    int64        `json:"size_bytes"`
	SHA256       string       `json:"sha256"`
	Sensitivity  Sensitivity  `json:"sensitivity"`
	Checks       []Check      `json:"checks"`
}

type Snapshot struct {
	FindingID int64              `json:"finding_id"`
	Claims    []SnapshotClaim    `json:"claims"`
	Evidence  []SnapshotEvidence `json:"evidence"`
}

// Fingerprint freezes exactly what a verifier saw. Timestamps and operator
// names are excluded because they do not change the proposition or evidence.
func (s Snapshot) Fingerprint() (string, error) {
	sort.Slice(s.Claims, func(i, j int) bool { return s.Claims[i].ID < s.Claims[j].ID })
	for i := range s.Claims {
		sort.Slice(s.Claims[i].Evidence, func(a, b int) bool {
			if s.Claims[i].Evidence[a].EvidenceID == s.Claims[i].Evidence[b].EvidenceID {
				return s.Claims[i].Evidence[a].Role < s.Claims[i].Evidence[b].Role
			}
			return s.Claims[i].Evidence[a].EvidenceID < s.Claims[i].Evidence[b].EvidenceID
		})
	}
	sort.Slice(s.Evidence, func(i, j int) bool { return s.Evidence[i].ID < s.Evidence[j].ID })
	for i := range s.Evidence {
		sort.Slice(s.Evidence[i].Checks, func(a, b int) bool {
			if s.Evidence[i].Checks[a].Validator == s.Evidence[i].Checks[b].Validator {
				return s.Evidence[i].Checks[a].ID < s.Evidence[i].Checks[b].ID
			}
			return s.Evidence[i].Checks[a].Validator < s.Evidence[i].Checks[b].Validator
		})
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ClaimFingerprint covers one current claim and only the evidence and checks
// linked to it. Adding an unrelated claim must not make an existing verdict
// stale.
func ClaimFingerprint(s Snapshot, claimID string) (string, error) {
	var one Snapshot
	one.FindingID = s.FindingID
	ids := make(map[string]bool)
	for _, c := range s.Claims {
		if c.ID != claimID {
			continue
		}
		one.Claims = []SnapshotClaim{c}
		for _, link := range c.Evidence {
			ids[link.EvidenceID] = true
		}
		break
	}
	if len(one.Claims) == 0 {
		return "", errors.New("claim is not present in the snapshot")
	}
	for _, ev := range s.Evidence {
		if ids[ev.ID] {
			one.Evidence = append(one.Evidence, ev)
		}
	}
	return one.Fingerprint()
}

type Gate struct {
	CanConfirm bool
	CanRefute  bool
	Basis      ProofBasis
	Status     Verdict
	Reason     string
}

type ModelAssessment struct {
	ClaimID     string     `json:"claim_id"`
	Verdict     Verdict    `json:"verdict"`
	ProofBasis  ProofBasis `json:"proof_basis"`
	Rationale   string     `json:"rationale"`
	EvidenceIDs []string   `json:"evidence_ids"`
}

type FinalAssessment struct {
	ClaimID     string
	Verdict     Verdict
	ProofBasis  ProofBasis
	Rationale   string
	EvidenceIDs []string
}

type evidenceFacts struct {
	evidence map[string]SnapshotEvidence
	links    map[string]map[string][]EvidenceRole
	checks   map[string][]Check
}

func snapshotFacts(s Snapshot) evidenceFacts {
	f := evidenceFacts{
		evidence: make(map[string]SnapshotEvidence, len(s.Evidence)),
		links:    make(map[string]map[string][]EvidenceRole, len(s.Claims)),
		checks:   make(map[string][]Check, len(s.Evidence)),
	}
	for _, ev := range s.Evidence {
		f.evidence[ev.ID] = ev
		f.checks[ev.ID] = ev.Checks
	}
	for _, c := range s.Claims {
		f.links[c.ID] = make(map[string][]EvidenceRole)
		for _, link := range c.Evidence {
			f.links[c.ID][link.EvidenceID] = append(f.links[c.ID][link.EvidenceID], link.Role)
		}
	}
	return f
}

func (f evidenceFacts) hasRole(claimID, evidenceID string, role EvidenceRole) bool {
	for _, got := range f.links[claimID][evidenceID] {
		if got == role {
			return true
		}
	}
	return false
}

func (f evidenceFacts) integrityPassed(evidenceID string) bool {
	for _, c := range f.checks[evidenceID] {
		if c.Validator == "file_integrity" && c.Status == "passed" {
			return true
		}
	}
	return false
}

func (f evidenceFacts) cryptoPassed(evidenceID string) bool {
	for _, c := range f.checks[evidenceID] {
		if c.Status != "passed" {
			continue
		}
		switch c.Validator {
		case "private_key_matches_certificate", "private_key_matches_authorized_key":
			return true
		}
	}
	return false
}

func (f evidenceFacts) hasFailedCheck(claimID string) bool {
	for evidenceID := range f.links[claimID] {
		for _, c := range f.checks[evidenceID] {
			if c.Status == "failed" {
				return true
			}
		}
	}
	return false
}

func basisAllowed(kind ClaimKind, basis ProofBasis) bool {
	switch kind {
	case ClaimDefectExists:
		return basis == BasisStaticAnalysis || basis == BasisCryptographicCheck || basis == BasisLabExecution
	case ClaimTriggerCondition:
		return basis == BasisStaticAnalysis || basis == BasisCryptographicCheck || basis == BasisLabExecution
	case ClaimEntrypointReach, ClaimDemonstratedImpact:
		// Configuration and static inspection can explain a route, but cannot
		// prove that an external entry point or impact is actually reachable.
		return basis == BasisLabExecution
	default:
		return false
	}
}

func basisRank(b ProofBasis) int {
	switch b {
	case BasisIndependentReproduction:
		return 4
	case BasisLabExecution:
		return 3
	case BasisCryptographicCheck:
		return 2
	case BasisStaticAnalysis:
		return 1
	default:
		return 0
	}
}

// EvaluateGate computes the strongest conclusion the deterministic evidence
// rules permit. It never confirms a claim on its own: confirmation also needs
// the independent model assessment below.
func EvaluateGate(claim SnapshotClaim, facts evidenceFacts) Gate {
	basis := BasisNone
	hasSupport := false
	hasCryptoSupport := false
	for evidenceID, roles := range facts.links[claim.ID] {
		ev, ok := facts.evidence[evidenceID]
		if !ok {
			continue
		}
		basisCounts := false
		hasSupportHere := false
		for _, role := range roles {
			switch role {
			case RoleSupports:
				hasSupportHere = true
			case RoleContradict:
				if facts.integrityPassed(evidenceID) {
					if facts.hasFailedCheck(claim.ID) {
						return Gate{
							Basis:  ev.ProofBasis,
							Status: VerdictInconclusive,
							Reason: "contradictory evidence exists but a deterministic check failed",
						}
					}
					return Gate{
						CanRefute: true,
						Basis:     ev.ProofBasis,
						Status:    VerdictRefuted,
						Reason:    "a linked contradiction passed its integrity check",
					}
				}
			}
		}
		if !hasSupportHere || !facts.integrityPassed(evidenceID) || !basisAllowed(claim.Kind, ev.ProofBasis) {
			continue
		}
		hasSupport = true
		if ev.ProofBasis == BasisCryptographicCheck {
			hasCryptoSupport = true
		}
		if basisAllowed(claim.Kind, ev.ProofBasis) {
			// Cryptographic material only reaches the cryptographic tier after
			// its deterministic pairing/signature check passed.
			if ev.Kind == EvidenceCryptoMaterial && !facts.cryptoPassed(evidenceID) {
				continue
			}
			basisCounts = true
		}
		if basisCounts && basisRank(ev.ProofBasis) > basisRank(basis) {
			basis = ev.ProofBasis
		}
	}
	if !hasSupport {
		return Gate{Status: VerdictBlocked, Basis: BasisNone, Reason: "no supporting evidence satisfies this claim type"}
	}
	if basis == BasisNone {
		if hasCryptoSupport {
			return Gate{Status: VerdictBlocked, Basis: BasisNone, Reason: "cryptographic material exists but its deterministic validation did not pass"}
		}
		if claim.Kind == ClaimEntrypointReach || claim.Kind == ClaimDemonstratedImpact {
			return Gate{Status: VerdictBlocked, Basis: BasisNone, Reason: "this claim requires laboratory execution evidence"}
		}
		return Gate{Status: VerdictInconclusive, Basis: BasisNone, Reason: "supporting evidence exists but does not meet the proof requirement"}
	}
	if facts.hasFailedCheck(claim.ID) {
		return Gate{Status: VerdictInconclusive, Basis: basis, Reason: "a deterministic evidence check failed"}
	}
	return Gate{CanConfirm: true, Basis: basis, Status: VerdictInconclusive, Reason: "deterministic evidence gate passed"}
}

// ApplyAssessment applies the mandatory gates and the isolated model's
// recommendation. The model may withhold confirmation or propose a weaker
// conclusion, but it cannot turn a failed gate into confirmed or claim
// independent reproduction that this verifier did not perform.
func ApplyAssessment(claim SnapshotClaim, gate Gate, proposed ModelAssessment, allowed map[string]bool) FinalAssessment {
	out := FinalAssessment{
		ClaimID:    claim.ID,
		Verdict:    proposed.Verdict,
		ProofBasis: proposed.ProofBasis,
		Rationale:  strings.TrimSpace(proposed.Rationale),
	}
	if out.Verdict == "" || !out.Verdict.Valid() {
		out.Verdict = gate.Status
	}
	if out.Verdict == "" {
		out.Verdict = VerdictInconclusive
	}
	if !out.ProofBasis.ValidVerdict() {
		out.ProofBasis = BasisNone
	}
	for _, id := range proposed.EvidenceIDs {
		if allowed[id] && !containsString(out.EvidenceIDs, id) {
			out.EvidenceIDs = append(out.EvidenceIDs, id)
		}
	}
	if out.Rationale == "" {
		out.Rationale = gate.Reason
	}

	switch out.Verdict {
	case VerdictConfirmed:
		if !gate.CanConfirm {
			out.Verdict = gate.Status
			if out.Verdict == "" || out.Verdict == VerdictConfirmed {
				out.Verdict = VerdictInconclusive
			}
			out.ProofBasis = BasisNone
			out.Rationale = gate.Reason + "; confirmation rejected by the evidence gate"
			return out
		}
		// The verifier does not execute targets in this version. A model can
		// never upgrade an imported record to independent reproduction.
		out.ProofBasis = gate.Basis
	case VerdictRefuted:
		if !gate.CanRefute {
			out.Verdict = gate.Status
			if out.Verdict == "" || out.Verdict == VerdictRefuted {
				out.Verdict = VerdictInconclusive
			}
			out.ProofBasis = BasisNone
			out.Rationale = gate.Reason + "; refutation lacks linked contradictory evidence"
			return out
		}
		out.ProofBasis = gate.Basis
	case VerdictBlocked:
		out.ProofBasis = BasisNone
	case VerdictInconclusive:
		out.ProofBasis = gate.Basis
	}
	return out
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
