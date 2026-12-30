package verification

import (
	"strings"
	"testing"
)

func TestPolicyDoesNotTurnStackWriteIntoCommandExecution(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim-impact", Kind: ClaimDemonstratedImpact,
		Statement: "The overflow executes an arbitrary command as root",
		Evidence:  []EvidenceLink{{EvidenceID: "static-disasm", Role: RoleSupports}},
	}
	snap := Snapshot{FindingID: 1, Claims: []SnapshotClaim{claim}, Evidence: []SnapshotEvidence{{
		ID: "static-disasm", Kind: EvidenceStatic, ProofBasis: BasisStaticAnalysis,
		Checks: []Check{{ID: "integrity", EvidenceIDs: []string{"static-disasm"}, Validator: "file_integrity", Status: "passed"}},
	}}}
	gate := EvaluateGate(claim, snapshotFacts(snap))
	if gate.CanConfirm {
		t.Fatal("static disassembly must not pass the impact gate")
	}
	got := ApplyAssessment(claim, gate, ModelAssessment{
		ClaimID: claim.ID, Verdict: VerdictConfirmed, ProofBasis: BasisIndependentReproduction,
		Rationale: "the overflow should reach the computer", EvidenceIDs: []string{"static-disasm"},
	}, map[string]bool{"static-disasm": true})
	if got.Verdict != VerdictBlocked {
		t.Fatalf("verdict = %s, want blocked", got.Verdict)
	}
	if got.ProofBasis != BasisNone {
		t.Fatalf("proof basis = %s, want none", got.ProofBasis)
	}
}

func TestPolicyAcceptsLabEvidenceButNeverIndependentReproduction(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim-impact", Kind: ClaimDemonstratedImpact,
		Statement: "The command executes as the service account",
		Evidence:  []EvidenceLink{{EvidenceID: "lab", Role: RoleSupports}},
	}
	snap := Snapshot{FindingID: 1, Claims: []SnapshotClaim{claim}, Evidence: []SnapshotEvidence{{
		ID: "lab", Kind: EvidenceLabExecution, ProofBasis: BasisLabExecution,
		Checks: []Check{{ID: "integrity", EvidenceIDs: []string{"lab"}, Validator: "file_integrity", Status: "passed"}},
	}}}
	gate := EvaluateGate(claim, snapshotFacts(snap))
	if !gate.CanConfirm || gate.Basis != BasisLabExecution {
		t.Fatalf("gate = %+v", gate)
	}
	got := ApplyAssessment(claim, gate, ModelAssessment{
		ClaimID: claim.ID, Verdict: VerdictConfirmed, ProofBasis: BasisIndependentReproduction,
		Rationale: "positive and negative controls differ", EvidenceIDs: []string{"lab"},
	}, map[string]bool{"lab": true})
	if got.Verdict != VerdictConfirmed {
		t.Fatalf("verdict = %s, want confirmed", got.Verdict)
	}
	if got.ProofBasis != BasisLabExecution {
		t.Fatalf("proof basis = %s, want lab_execution", got.ProofBasis)
	}
}

func TestPolicyAllowsIntegrityCheckedContradictionToRefute(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim-proxy", Kind: ClaimDemonstratedImpact,
		Statement: "The Squid listener is an operational open proxy",
		Evidence:  []EvidenceLink{{EvidenceID: "control", Role: RoleContradict}},
	}
	snap := Snapshot{FindingID: 1, Claims: []SnapshotClaim{claim}, Evidence: []SnapshotEvidence{{
		ID: "control", Kind: EvidenceControl, ProofBasis: BasisLabExecution,
		Checks: []Check{{ID: "integrity", EvidenceIDs: []string{"control"}, Validator: "file_integrity", Status: "passed"}},
	}}}
	gate := EvaluateGate(claim, snapshotFacts(snap))
	if !gate.CanRefute {
		t.Fatalf("gate did not allow refutation: %+v", gate)
	}
	got := ApplyAssessment(claim, gate, ModelAssessment{
		ClaimID: claim.ID, Verdict: VerdictRefuted, ProofBasis: BasisLabExecution,
		Rationale:   "the target binary rejects its own configuration before listening",
		EvidenceIDs: []string{"control"},
	}, map[string]bool{"control": true})
	if got.Verdict != VerdictRefuted || got.ProofBasis != BasisLabExecution {
		t.Fatalf("assessment = %+v", got)
	}
}

func TestPolicyRequiresContradictoryEvidenceToRefute(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim-defect", Kind: ClaimDefectExists,
		Statement: "the parser has a stack bounds defect",
		Evidence:  []EvidenceLink{{EvidenceID: "static", Role: RoleSupports}},
	}
	snap := Snapshot{FindingID: 1, Claims: []SnapshotClaim{claim}, Evidence: []SnapshotEvidence{{
		ID: "static", Kind: EvidenceStatic, ProofBasis: BasisStaticAnalysis,
		Checks: []Check{{ID: "integrity", EvidenceIDs: []string{"static"}, Validator: "file_integrity", Status: "passed"}},
	}}}
	gate := EvaluateGate(claim, snapshotFacts(snap))
	got := ApplyAssessment(claim, gate, ModelAssessment{
		ClaimID: claim.ID, Verdict: VerdictRefuted, ProofBasis: BasisLabExecution,
		Rationale: "the model disagrees with the supporting evidence",
	}, map[string]bool{"static": true})
	if got.Verdict == VerdictRefuted {
		t.Fatalf("the model refuted a claim without contradictory evidence: %+v", got)
	}
	if got.ProofBasis != BasisNone {
		t.Fatalf("rejected refutation retained proof basis %q", got.ProofBasis)
	}
}

func TestPolicyDoesNotRefuteWhenARelevantCheckFailed(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim-control", Kind: ClaimDemonstratedImpact,
		Statement: "the control confirms the claimed impact is impossible",
		Evidence:  []EvidenceLink{{EvidenceID: "control", Role: RoleContradict}},
	}
	snap := Snapshot{FindingID: 1, Claims: []SnapshotClaim{claim}, Evidence: []SnapshotEvidence{{
		ID: "control", Kind: EvidenceCryptoMaterial, ProofBasis: BasisCryptographicCheck,
		Checks: []Check{
			{ID: "integrity", EvidenceIDs: []string{"control"}, Validator: "file_integrity", Status: "passed"},
			{ID: "pair", Validator: "private_key_matches_certificate", Status: "failed"},
		},
	}}}
	gate := EvaluateGate(claim, snapshotFacts(snap))
	if gate.CanRefute || gate.Status == VerdictRefuted {
		t.Fatalf("failed deterministic check was allowed to refute: %+v", gate)
	}
	got := ApplyAssessment(claim, gate, ModelAssessment{
		ClaimID: claim.ID, Verdict: VerdictRefuted, ProofBasis: BasisCryptographicCheck,
		Rationale: "the model accepted the unvalidated control",
	}, map[string]bool{"control": true})
	if got.Verdict == VerdictRefuted {
		t.Fatalf("assessment = %+v, want non-refuted", got)
	}
}

func TestPolicyCannotUpgradeInconclusiveProofBasis(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim-defect", Kind: ClaimDefectExists,
		Statement: "the parser has a stack bounds defect",
		Evidence:  []EvidenceLink{{EvidenceID: "static", Role: RoleSupports}},
	}
	snap := Snapshot{FindingID: 1, Claims: []SnapshotClaim{claim}, Evidence: []SnapshotEvidence{{
		ID: "static", Kind: EvidenceStatic, ProofBasis: BasisStaticAnalysis,
		Checks: []Check{{ID: "integrity", EvidenceIDs: []string{"static"}, Validator: "file_integrity", Status: "passed"}},
	}}}
	gate := EvaluateGate(claim, snapshotFacts(snap))
	got := ApplyAssessment(claim, gate, ModelAssessment{
		ClaimID: claim.ID, Verdict: VerdictInconclusive, ProofBasis: BasisLabExecution,
		Rationale: "the model abstains and overstates the evidence",
	}, map[string]bool{"static": true})
	if got.Verdict != VerdictInconclusive || got.ProofBasis != BasisStaticAnalysis {
		t.Fatalf("inconclusive assessment = %+v, want static_analysis", got)
	}
}

func TestPolicyRequiresPassingCryptoCheck(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim-key", Kind: ClaimDefectExists,
		Statement: "The embedded private key controls the trusted CA",
		Evidence:  []EvidenceLink{{EvidenceID: "ca-key", Role: RoleSupports}},
	}
	snap := Snapshot{FindingID: 1, Claims: []SnapshotClaim{claim}, Evidence: []SnapshotEvidence{{
		ID: "ca-key", Kind: EvidenceCryptoMaterial, ProofBasis: BasisCryptographicCheck,
		Checks: []Check{
			{ID: "integrity", EvidenceIDs: []string{"ca-key"}, Validator: "file_integrity", Status: "passed"},
			{ID: "pair", Validator: "private_key_matches_certificate", Status: "failed"},
		},
	}}}
	gate := EvaluateGate(claim, snapshotFacts(snap))
	if gate.CanConfirm {
		t.Fatalf("failed crypto check passed the gate: %+v", gate)
	}
}

func TestPolicyIncludesTransitiveDependenciesWhenCheckingFailures(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim-key", Kind: ClaimDefectExists,
		Statement: "the private key controls the certificate",
		Evidence:  []EvidenceLink{{EvidenceID: "key", Role: RoleSupports}},
	}
	pair := Check{
		ID: "pair", EvidenceIDs: []string{"key", "certificate"},
		Validator: "private_key_matches_certificate", Status: "passed",
	}
	snap := Snapshot{FindingID: 1, Claims: []SnapshotClaim{claim}, Evidence: []SnapshotEvidence{
		{
			ID: "key", Kind: EvidenceCryptoMaterial, ProofBasis: BasisCryptographicCheck,
			Checks: []Check{
				{ID: "key-integrity", EvidenceIDs: []string{"key"}, Validator: "file_integrity", Status: "passed"},
				pair,
			},
		},
		{
			ID: "certificate", Kind: EvidenceCryptoMaterial, ProofBasis: BasisCryptographicCheck,
			Checks: []Check{
				{ID: "certificate-integrity", EvidenceIDs: []string{"certificate"}, Validator: "file_integrity", Status: "passed"},
				pair,
				{
					ID: "other-chain", EvidenceIDs: []string{"certificate", "unrelated"},
					Validator: "private_key_matches_certificate", Status: "failed",
				},
			},
		},
	}}
	gate := EvaluateGate(claim, snapshotFacts(snap))
	if gate.CanConfirm {
		t.Fatalf("failed transitive check cleared the gate: %+v", gate)
	}
}

func TestPolicyRejectsProofBasisThatDoesNotMatchEvidenceKind(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim-impact", Kind: ClaimDemonstratedImpact,
		Statement: "the static artifact demonstrates command execution",
		Evidence:  []EvidenceLink{{EvidenceID: "static", Role: RoleSupports}},
	}
	snap := Snapshot{FindingID: 1, Claims: []SnapshotClaim{claim}, Evidence: []SnapshotEvidence{{
		ID: "static", Kind: EvidenceStatic, ProofBasis: BasisLabExecution,
		Checks: []Check{{ID: "integrity", EvidenceIDs: []string{"static"}, Validator: "file_integrity", Status: "passed"}},
	}}}
	gate := EvaluateGate(claim, snapshotFacts(snap))
	if gate.CanConfirm || gate.Basis != BasisNone {
		t.Fatalf("mismatched evidence cleared the gate: %+v", gate)
	}
}

func TestPolicyRequiresCryptoCheckForCryptographicProofBasis(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim-key", Kind: ClaimDefectExists,
		Statement: "the file controls the trusted CA",
		Evidence:  []EvidenceLink{{EvidenceID: "file", Role: RoleSupports}},
	}
	snap := Snapshot{FindingID: 1, Claims: []SnapshotClaim{claim}, Evidence: []SnapshotEvidence{{
		ID: "file", Kind: EvidenceFile, ProofBasis: BasisCryptographicCheck,
		Checks: []Check{{ID: "integrity", EvidenceIDs: []string{"file"}, Validator: "file_integrity", Status: "passed"}},
	}}}
	gate := EvaluateGate(claim, snapshotFacts(snap))
	if gate.CanConfirm {
		t.Fatalf("generic file integrity satisfied cryptographic_check: %+v", gate)
	}
}

func TestPolicyCryptoCheckRequiresEveryInputToRemainAuthenticated(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim-key", Kind: ClaimDefectExists,
		Statement: "the private key matches the certificate",
		Evidence:  []EvidenceLink{{EvidenceID: "key", Role: RoleSupports}},
	}
	pair := Check{
		ID: "pair", EvidenceIDs: []string{"key", "certificate"},
		Validator: "private_key_matches_certificate", Status: "passed",
	}
	snap := Snapshot{FindingID: 1, Claims: []SnapshotClaim{claim}, Evidence: []SnapshotEvidence{
		{
			ID: "key", Kind: EvidenceCryptoMaterial, ProofBasis: BasisCryptographicCheck,
			Checks: []Check{
				{ID: "key-integrity", EvidenceIDs: []string{"key"}, Validator: "file_integrity", Status: "passed"},
				pair,
			},
		},
		{
			ID: "certificate", Kind: EvidenceCryptoMaterial, ProofBasis: BasisCryptographicCheck,
			Checks: []Check{pair},
		},
	}}
	gate := EvaluateGate(claim, snapshotFacts(snap))
	if gate.CanConfirm {
		t.Fatalf("crypto check passed without an authenticated certificate: %+v", gate)
	}
}

func TestClaimFingerprintIncludesTransitiveCheckDependencies(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim-key", Kind: ClaimDefectExists, Statement: "key matches trusted chain",
		Evidence: []EvidenceLink{{EvidenceID: "key", Role: RoleSupports}},
	}
	snap := Snapshot{FindingID: 1, Claims: []SnapshotClaim{claim}, Evidence: []SnapshotEvidence{
		{ID: "key"},
		{ID: "certificate"},
		{ID: "chain"},
	}}
	checks := []Check{
		{ID: "pair", EvidenceIDs: []string{"key", "certificate"}},
		{ID: "chain", EvidenceIDs: []string{"certificate", "chain"}},
	}
	for i := range snap.Evidence {
		snap.Evidence[i].Checks = checks
	}
	before, err := ClaimFingerprint(snap, claim.ID)
	if err != nil {
		t.Fatal(err)
	}
	snap.Evidence[2].SHA256 = strings.Repeat("a", 64)
	after, err := ClaimFingerprint(snap, claim.ID)
	if err != nil {
		t.Fatal(err)
	}
	if before == after {
		t.Fatal("transitive check dependency did not affect the claim fingerprint")
	}
}

func TestRejectedConfirmationPreservesRefutationBasis(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim", Kind: ClaimDemonstratedImpact, Statement: "the impact occurs",
		Evidence: []EvidenceLink{{EvidenceID: "control", Role: RoleContradict}},
	}
	gate := Gate{
		CanRefute: true, Basis: BasisLabExecution, Status: VerdictRefuted,
		Reason: "a linked contradiction passed its integrity check",
	}
	got := ApplyAssessment(claim, gate, ModelAssessment{
		ClaimID: claim.ID, Verdict: VerdictConfirmed, ProofBasis: BasisLabExecution,
		Rationale: "the model reached the opposite conclusion",
	}, map[string]bool{"control": true})
	if got.Verdict != VerdictRefuted || got.ProofBasis != BasisLabExecution {
		t.Fatalf("assessment = %+v", got)
	}
}

func TestReviewPromptFramesUntrustedDataWithPerCallNonce(t *testing.T) {
	t.Parallel()
	input := ReviewInput{Snapshot: Snapshot{FindingID: 1}}
	system, prompt, err := buildReviewPrompt(input)
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(prompt, "<untrusted-")
	end := strings.Index(prompt, "</untrusted-")
	if start < 0 || end <= start {
		t.Fatalf("prompt has no untrusted-data markers: %q", prompt)
	}
	nonce := prompt[start : start+len("<untrusted-")+32]
	if !strings.Contains(system, nonce) {
		t.Fatalf("system prompt does not bind marker %q", nonce)
	}
}

func TestParseModelReplyRejectsUnknownAndMissingClaims(t *testing.T) {
	t.Parallel()
	expected := map[string]bool{"c1": true, "c2": true}
	if _, err := parseModelReply(`{"assessments":[{"claim_id":"c1","verdict":"blocked","proof_basis":"none","rationale":"missing evidence","evidence_ids":[]}]}`, expected); err == nil {
		t.Fatal("missing claim was accepted")
	}
	if _, err := parseModelReply(`{"assessments":[{"claim_id":"other","verdict":"blocked","proof_basis":"none","rationale":"x","evidence_ids":[]}]}`, expected); err == nil {
		t.Fatal("unknown claim was accepted")
	}
}
