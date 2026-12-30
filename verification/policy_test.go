package verification

import "testing"

func TestPolicyDoesNotTurnStackWriteIntoCommandExecution(t *testing.T) {
	t.Parallel()
	claim := SnapshotClaim{
		ID: "claim-impact", Kind: ClaimDemonstratedImpact,
		Statement: "The overflow executes an arbitrary command as root",
		Evidence:  []EvidenceLink{{EvidenceID: "static-disasm", Role: RoleSupports}},
	}
	snap := Snapshot{FindingID: 1, Claims: []SnapshotClaim{claim}, Evidence: []SnapshotEvidence{{
		ID: "static-disasm", ProofBasis: BasisStaticAnalysis,
		Checks: []Check{{ID: "integrity", Validator: "file_integrity", Status: "passed"}},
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
		ID: "lab", ProofBasis: BasisLabExecution,
		Checks: []Check{{ID: "integrity", Validator: "file_integrity", Status: "passed"}},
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
		ID: "control", ProofBasis: BasisLabExecution,
		Checks: []Check{{ID: "integrity", Validator: "file_integrity", Status: "passed"}},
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
		ID: "static", ProofBasis: BasisStaticAnalysis,
		Checks: []Check{{ID: "integrity", Validator: "file_integrity", Status: "passed"}},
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
			{ID: "integrity", Validator: "file_integrity", Status: "passed"},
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
		ID: "static", ProofBasis: BasisStaticAnalysis,
		Checks: []Check{{ID: "integrity", Validator: "file_integrity", Status: "passed"}},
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
			{ID: "integrity", Validator: "file_integrity", Status: "passed"},
			{ID: "pair", Validator: "private_key_matches_certificate", Status: "failed"},
		},
	}}}
	gate := EvaluateGate(claim, snapshotFacts(snap))
	if gate.CanConfirm {
		t.Fatalf("failed crypto check passed the gate: %+v", gate)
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
