package verification

import "testing"

func TestEffectiveDecisionUsesHumanDecisionBeforeMachineVerdict(t *testing.T) {
	claim := ClaimView{
		MachineVerdict: &MachineVerdict{
			Verdict:    VerdictBlocked,
			ProofBasis: BasisNone,
		},
		HumanDecision: &HumanDecision{
			Decision:   VerdictConfirmed,
			ProofBasis: BasisIndependentReproduction,
		},
	}

	got := claim.EffectiveDecision()
	if got == nil || got.Verdict != VerdictConfirmed ||
		got.ProofBasis != BasisIndependentReproduction {
		t.Fatalf("EffectiveDecision() = %#v, want the human decision", got)
	}
}

func TestEffectiveDecisionFallsBackToMachineVerdict(t *testing.T) {
	claim := ClaimView{MachineVerdict: &MachineVerdict{
		Verdict:    VerdictRefuted,
		ProofBasis: BasisStaticAnalysis,
	}}

	got := claim.EffectiveDecision()
	if got == nil || got.Verdict != VerdictRefuted || got.ProofBasis != BasisStaticAnalysis {
		t.Fatalf("EffectiveDecision() = %#v, want the machine verdict", got)
	}
}
